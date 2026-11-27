mod demo;
mod view;

use crate::{
    Error, Result, auth,
    cli::{Auth, Cli, Command, Format, Page, Tui},
    config, workflows,
};
use crossterm::{
    cursor::Show,
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    future::Future,
    io::{self, IsTerminal},
    pin::Pin,
    time::Duration,
};

const PAGE_SIZE: u32 = 40;
const MAX_DRAFT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Section {
    Results,
    Jobs,
    Saved,
}

impl Section {
    fn title(self) -> &'static str {
        match self {
            Self::Results => "Results",
            Self::Jobs => "Jobs",
            Self::Saved => "Saved searches",
        }
    }
}

#[derive(Clone, Copy)]
enum Field {
    Query,
    Earliest,
    Latest,
}

#[derive(Clone, Copy)]
enum Mode {
    Browse,
    Edit(Field),
    Confirm,
    Inspect,
    Help,
}

#[derive(Default)]
struct DataPage {
    rows: Vec<Value>,
    offset: u64,
    next: Option<u64>,
    total: Option<u64>,
    truncated: bool,
}

impl DataPage {
    fn decode(mut value: Value) -> Result<Self> {
        let rows = match value["items"].take() {
            Value::Array(rows) if rows.iter().all(Value::is_object) => rows,
            _ => return Err(Error::invalid_response()),
        };
        Ok(Self {
            rows,
            offset: value["offset"]
                .as_u64()
                .ok_or_else(Error::invalid_response)?,
            next: value["next_offset"].as_u64(),
            total: value["total"].as_u64(),
            truncated: value["truncated"] == true,
        })
    }
}

struct Editor {
    value: String,
    cursor: usize,
}

impl Editor {
    fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        Self {
            cursor: value.len(),
            value,
        }
    }

    fn previous(&self) -> usize {
        self.value[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }

    fn next(&self) -> usize {
        self.value[self.cursor..]
            .chars()
            .next()
            .map_or(self.cursor, |c| self.cursor + c.len_utf8())
    }

    fn insert(&mut self, text: &str, multiline: bool) {
        let remaining = MAX_DRAFT_BYTES.saturating_sub(self.value.len());
        let mut inserted = String::new();
        for ch in text
            .chars()
            .filter(|c| !c.is_control() || (multiline && *c == '\n'))
        {
            if inserted.len() + ch.len_utf8() > remaining {
                break;
            }
            inserted.push(ch);
        }
        self.value.insert_str(self.cursor, &inserted);
        self.cursor += inserted.len();
    }

    fn key(&mut self, key: KeyEvent, multiline: bool) {
        match key.code {
            KeyCode::Left => self.cursor = self.previous(),
            KeyCode::Right => self.cursor = self.next(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.value.len(),
            KeyCode::Backspace => {
                let previous = self.previous();
                self.value.drain(previous..self.cursor);
                self.cursor = previous;
            }
            KeyCode::Delete => {
                self.value.drain(self.cursor..self.next());
            }
            KeyCode::Char(ch)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.insert(ch.encode_utf8(&mut [0; 4]), multiline);
            }
            _ => {}
        }
    }
}

struct App {
    demo: bool,
    mono: bool,
    profile: String,
    namespace: Option<String>,
    target: Option<String>,
    connected: bool,
    can_sign_in: bool,
    section: Section,
    mode: Mode,
    query: Editor,
    earliest: Editor,
    latest: Editor,
    job: Option<String>,
    job_state: String,
    data: Option<DataPage>,
    visited_offsets: BTreeSet<u64>,
    selected: usize,
    table_offset: usize,
    detail_scroll: u16,
    review_scroll: u16,
    notice: String,
    error: Option<Error>,
}

impl App {
    fn new(cli: &Cli, options: &Tui) -> Self {
        let mut app = Self {
            demo: options.demo,
            mono: cli.no_color || std::env::var_os("NO_COLOR").is_some(),
            profile: if options.demo {
                "Demo".into()
            } else {
                cli.connection
                    .profile
                    .clone()
                    .unwrap_or_else(|| "Splunk".into())
            },
            namespace: None,
            target: None,
            connected: options.demo,
            can_sign_in: false,
            section: Section::Results,
            mode: Mode::Browse,
            query: Editor::new(""),
            earliest: Editor::new("-24h"),
            latest: Editor::new("now"),
            job: options.job.clone(),
            job_state: String::new(),
            data: None,
            visited_offsets: BTreeSet::new(),
            selected: 0,
            table_offset: 0,
            detail_scroll: 0,
            review_scroll: 0,
            notice: String::new(),
            error: None,
        };
        if options.demo {
            demo::seed(&mut app);
            app.visited_offsets.insert(0);
        }
        app
    }

    fn editor(&mut self, field: Field) -> &mut Editor {
        match field {
            Field::Query => &mut self.query,
            Field::Earliest => &mut self.earliest,
            Field::Latest => &mut self.latest,
        }
    }

    fn clear_selection(&mut self) {
        self.selected = 0;
        self.table_offset = 0;
        self.detail_scroll = 0;
    }

    fn fail(&mut self, error: Error) {
        self.error = Some(error);
    }

    fn results(&self, offset: u64) -> Option<Operation> {
        self.job.as_ref().map(|job| Operation::Read {
            job: job.clone(),
            offset,
        })
    }

    fn read_section(&mut self, section: Section, offset: u64) -> Option<Operation> {
        if self.section != section {
            self.section = section;
            self.data = None;
            self.visited_offsets.clear();
            self.notice.clear();
            self.clear_selection();
        }
        match section {
            Section::Results => self.results(offset),
            Section::Jobs | Section::Saved => Some(Operation::List { section, offset }),
        }
    }

    fn input(&mut self, key: KeyEvent, busy: bool) -> Action {
        use KeyCode::*;
        if key.kind == KeyEventKind::Release
            || (key.kind == KeyEventKind::Repeat
                && matches!(self.mode, Mode::Browse)
                && !matches!(key.code, Down | Up | Char('j' | 'k')))
        {
            return Action::None;
        }
        if key.code == Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Interrupt;
        }
        if !matches!(self.mode, Mode::Edit(_))
            && key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return Action::None;
        }
        match self.mode {
            Mode::Edit(field) => match key.code {
                Esc | Enter => self.mode = Mode::Browse,
                Tab => {
                    self.mode = Mode::Edit(match field {
                        Field::Query => Field::Earliest,
                        Field::Earliest => Field::Latest,
                        Field::Latest => Field::Query,
                    })
                }
                _ => self.editor(field).key(key, matches!(field, Field::Query)),
            },
            Mode::Confirm => match key.code {
                Esc => self.mode = Mode::Browse,
                Down | Char('j') => self.review_scroll = self.review_scroll.saturating_add(1),
                Up | Char('k') => self.review_scroll = self.review_scroll.saturating_sub(1),
                PageDown => self.review_scroll = self.review_scroll.saturating_add(10),
                PageUp => self.review_scroll = self.review_scroll.saturating_sub(10),
                Home => self.review_scroll = 0,
                Enter if key.kind == KeyEventKind::Press && !busy => {
                    self.mode = Mode::Browse;
                    return Action::Run(Operation::Submit {
                        query: self.query.value.clone(),
                        earliest: self.earliest.value.clone(),
                        latest: self.latest.value.clone(),
                    });
                }
                _ => {}
            },
            Mode::Help => {
                if matches!(key.code, Esc | Char('?') | Char('q')) {
                    self.mode = Mode::Browse;
                }
            }
            Mode::Inspect => match key.code {
                Esc | Enter | Char('q') | Char('i') => self.mode = Mode::Browse,
                Down | Char('j') => self.detail_scroll = self.detail_scroll.saturating_add(1),
                Up | Char('k') => self.detail_scroll = self.detail_scroll.saturating_sub(1),
                PageDown => self.detail_scroll = self.detail_scroll.saturating_add(10),
                PageUp => self.detail_scroll = self.detail_scroll.saturating_sub(10),
                Home => self.detail_scroll = 0,
                _ => {}
            },
            Mode::Browse => {
                if matches!(key.code, Esc | Char('q')) {
                    return Action::Quit;
                }
                if key.code == Char('?') {
                    self.mode = Mode::Help;
                    return Action::None;
                }
                if !self.connected {
                    return match key.code {
                        Enter | Char('a') if self.can_sign_in && !busy => Action::Login,
                        Char('r') if !busy => Action::Run(Operation::Connect),
                        _ => Action::None,
                    };
                }
                if busy {
                    return Action::None;
                }
                let offset = self.data.as_ref().map_or(0, |page| page.offset);
                let len = self.data.as_ref().map_or(0, |page| page.rows.len());
                match key.code {
                    Char('/') => self.mode = Mode::Edit(Field::Query),
                    Char('t') => self.mode = Mode::Edit(Field::Earliest),
                    Char('x')
                        if key.kind == KeyEventKind::Press && self.section == Section::Results =>
                    {
                        match workflows::normalize_query(&self.query.value) {
                            Ok(_)
                                if !self.earliest.value.trim().is_empty()
                                    && !self.latest.value.trim().is_empty() =>
                            {
                                self.error = None;
                                self.review_scroll = 0;
                                self.mode = Mode::Confirm;
                            }
                            Ok(_) => self.fail(Error::usage("Enter both time bounds with t.")),
                            Err(error) => self.fail(error),
                        }
                    }
                    Char('1') if self.section != Section::Results => {
                        return self.read_section(Section::Results, 0).into();
                    }
                    Char('2') if self.section != Section::Jobs => {
                        return self.read_section(Section::Jobs, 0).into();
                    }
                    Char('3') if self.section != Section::Saved => {
                        return self.read_section(Section::Saved, 0).into();
                    }
                    Char('r') => return self.read_section(self.section, offset).into(),
                    Char('n') => {
                        if let Some(next) = self.data.as_ref().and_then(|page| page.next) {
                            return self.read_section(self.section, next).into();
                        }
                    }
                    Char('p') => {
                        if let Some(&previous) = self.visited_offsets.range(..offset).next_back() {
                            return self.read_section(self.section, previous).into();
                        }
                    }
                    Down | Char('j') if len > 0 => {
                        self.selected = (self.selected + 1).min(len - 1);
                        self.detail_scroll = 0;
                    }
                    Up | Char('k') => {
                        self.selected = self.selected.saturating_sub(1);
                        self.detail_scroll = 0;
                    }
                    Enter | Char('i') if len > 0 && self.section == Section::Results => {
                        self.mode = Mode::Inspect
                    }
                    Enter if len > 0 => {
                        let row = &self.data.as_ref().expect("rows exist").rows[self.selected];
                        if self.section == Section::Jobs {
                            let id = row["sid"].as_str().or_else(|| row["name"].as_str());
                            if let Some(id) = id {
                                self.job = Some(id.to_owned());
                                self.job_state.clear();
                                return self.read_section(Section::Results, 0).into();
                            }
                            self.fail(Error::invalid_response());
                        } else if let Some(query) = row["search"]
                            .as_str()
                            .filter(|q| q.len() <= MAX_DRAFT_BYTES)
                        {
                            self.query = Editor::new(query);
                            if let Some(earliest) = row["dispatch.earliest_time"]
                                .as_str()
                                .filter(|t| !t.is_empty())
                            {
                                self.earliest = Editor::new(earliest);
                            }
                            if let Some(latest) = row["dispatch.latest_time"]
                                .as_str()
                                .filter(|t| !t.is_empty())
                            {
                                self.latest = Editor::new(latest);
                            }
                            self.notice = "Saved SPL loaded into the editor. Review its time range before running.".into();
                            self.section = Section::Results;
                            self.job = None;
                            self.job_state.clear();
                            self.data = None;
                            self.visited_offsets.clear();
                            self.clear_selection();
                            self.mode = Mode::Edit(Field::Query);
                        } else {
                            self.fail(Error::new(
                                "invalid_response",
                                "This saved search has no available SPL.",
                            ));
                        }
                    }
                    _ => {}
                };
            }
        }
        Action::None
    }
}

enum Action {
    None,
    Quit,
    Interrupt,
    Login,
    Run(Operation),
}

impl From<Option<Operation>> for Action {
    fn from(operation: Option<Operation>) -> Self {
        operation.map_or(Self::None, Self::Run)
    }
}

enum Operation {
    Connect,
    Submit {
        query: String,
        earliest: String,
        latest: String,
    },
    Read {
        job: String,
        offset: u64,
    },
    List {
        section: Section,
        offset: u64,
    },
}

impl Operation {
    fn label(&self) -> &'static str {
        match self {
            Self::Connect => "Checking connection",
            Self::Submit { .. } => "Submitting SPL",
            Self::Read { .. } => "Reading job",
            Self::List {
                section: Section::Saved,
                ..
            } => "Loading saved searches",
            Self::List { .. } => "Loading jobs",
        }
    }

    fn is_submission(&self) -> bool {
        matches!(self, Self::Submit { .. })
    }
}

enum Response {
    Connected {
        profile: String,
        url: String,
        owner: String,
        app: String,
    },
    Submitted(String),
    Job {
        state: String,
        data: Option<DataPage>,
    },
    Listing(DataPage),
}

fn page(offset: u64) -> Page {
    Page {
        limit: PAGE_SIZE,
        offset,
        fields: vec![],
    }
}

async fn perform(cli: &Cli, operation: Operation) -> Result<Response> {
    match operation {
        Operation::Connect => {
            let connection = &cli.connection;
            let profile = config::profile_name(connection)?;
            if config::configured_url(connection)?.is_none() {
                if auth::environment_credentials() {
                    return Err(Error::usage("No Splunk management URL configured.").hint(
                        "Set SPLUNK_URL or pass --url to use your environment credentials.",
                    ));
                }
                return Err(Error::new(
                    "auth",
                    "Set up a Splunk connection for this profile.",
                ));
            }
            let settings = config::resolve(connection)?;
            let mut candidate = invocation(cli, Command::Auth(Auth::Status { offline: false }));
            // Verify the same target and namespace that subsequent requests will use.
            candidate.connection.url = Some(settings.url.to_string());
            candidate.connection.owner = Some(settings.owner.clone());
            candidate.connection.app = Some(settings.app.clone());
            workflows::workspace_connect(&candidate).await?;
            Ok(Response::Connected {
                profile,
                url: settings.url.to_string(),
                owner: settings.owner,
                app: settings.app,
            })
        }
        Operation::Read { job, offset } => {
            let mut response = workflows::workspace_job(cli, &job, &page(offset)).await?;
            let mut state = response["state"]
                .as_str()
                .unwrap_or("Unknown state")
                .to_owned();
            if let Some(progress) = response["progress"]
                .as_f64()
                .or_else(|| response["progress"].as_str()?.parse().ok())
                .filter(|progress| (0.0..=1.0).contains(progress))
            {
                state.push_str(&format!("  {:.0}%", progress * 100.0));
            }
            let data = response
                .get_mut("page")
                .map(|value| DataPage::decode(value.take()))
                .transpose()?;
            Ok(Response::Job { state, data })
        }
        Operation::Submit {
            query,
            earliest,
            latest,
        } => workflows::workspace_submit(cli, &query, &earliest, &latest)
            .await
            .map(Response::Submitted),
        Operation::List { section, offset } => {
            let result =
                workflows::workspace_list(cli, section == Section::Saved, &page(offset)).await?;
            Ok(Response::Listing(DataPage::decode(result)?))
        }
    }
}

fn invocation(cli: &Cli, command: Command) -> Cli {
    Cli {
        command,
        connection: cli.connection.clone(),
        quiet: true,
        output: Format::Auto,
        no_color: cli.no_color,
    }
}

struct Screen(Terminal<CrosstermBackend<io::Stdout>>);

impl Screen {
    fn open() -> Result<Self> {
        let terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        enable_raw_mode()?;
        let screen = Self(terminal);
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            self.0.backend_mut(),
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
    }
}

async fn terminal_event() -> io::Result<Event> {
    // Keep terminal reads on this task so the wizard can take over stdin.
    loop {
        if event::poll(Duration::ZERO)? {
            return event::read();
        }
        tokio::time::sleep(Duration::from_millis(16)).await;
    }
}

fn discard_pending_input() -> Result<()> {
    while event::poll(Duration::from_millis(1))? {
        event::read()?;
    }
    Ok(())
}

fn interrupted(submitting: bool) -> Error {
    let error = Error::new("interrupted", "Workspace interrupted");
    if submitting {
        error.hint("The job may exist. Check Jobs before submitting again.")
    } else {
        error
    }
}

type Request = Pin<Box<dyn Future<Output = Result<Response>>>>;

fn request(cli: &Cli, demo: bool, operation: Operation) -> Request {
    if demo {
        Box::pin(async move { demo::perform(operation) })
    } else {
        let cli = invocation(cli, Command::Auth(Auth::Status { offline: false }));
        Box::pin(async move { perform(&cli, operation).await })
    }
}

pub async fn run(cli: &Cli, options: &Tui) -> Result<()> {
    if !matches!(cli.output, Format::Auto | Format::Text) {
        return Err(Error::usage(
            "The workspace uses terminal output. Use search or jobs for structured data.",
        ));
    }
    let mut app = App::new(cli, options);
    if options.snapshot {
        return view::snapshot(&mut app);
    }
    if !(io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal()) {
        return Err(
            Error::usage("The workspace requires terminal stdin, stdout, and stderr.")
                .hint("Use splunk-cli tui --demo --snapshot for an offline preview."),
        );
    }

    // Pin the active profile for the entire workspace, including sign-in.
    let mut session = invocation(cli, Command::Auth(Auth::Status { offline: false }));
    if !options.demo {
        let profile = config::profile_name(&session.connection)?;
        session.connection.profile = Some(profile.clone());
        app.profile = profile;
    }
    let login_connection = session.connection.clone();
    let mut screen = Screen::open()?;
    let mut pending = (!options.demo).then(|| request(&session, false, Operation::Connect));
    let mut label = "Checking connection";
    let mut submitting = false;

    loop {
        let usable = view::usable(
            screen
                .0
                .draw(|frame| view::draw(frame, &mut app, pending.as_ref().map(|_| label)))?
                .area,
        );
        tokio::select! {
            _ = crate::interrupt::signal() => return Err(interrupted(submitting)),
            result = async { pending.as_mut().expect("pending request").as_mut().await }, if pending.is_some() => {
                pending = None;
                let was_submitting = std::mem::take(&mut submitting);
                match result {
                    Ok(Response::Connected { profile, url, owner, app: namespace_app }) => {
                        app.profile = profile;
                        app.namespace = Some(format!("{owner}/{namespace_app}"));
                        app.target = Some(url.clone());
                        session.connection.url = Some(url);
                        session.connection.owner = Some(owner);
                        session.connection.app = Some(namespace_app);
                        app.connected = true;
                        app.can_sign_in = false;
                        let offset = app.data.as_ref().map_or(0, |data| data.offset);
                        if let Some(operation) = app.read_section(app.section, offset) {
                            label = operation.label();
                            pending = Some(request(&session, options.demo, operation));
                        }
                    }
                    Ok(Response::Submitted(job)) => {
                        app.job = Some(job);
                        app.job_state = "Submitted".into();
                        app.data = None;
                        app.visited_offsets.clear();
                        app.clear_selection();
                        app.notice = "Press r to check progress and fetch results.".into();
                    }
                    Ok(Response::Job { state, data }) => {
                        app.job_state = state;
                        if let Some(page) = &data {
                            app.visited_offsets.insert(page.offset);
                        }
                        app.data = data;
                        app.clear_selection();
                        app.notice = if app.data.is_none() { "Press r to refresh this job.".into() } else { String::new() };
                    }
                    Ok(Response::Listing(data)) => {
                        app.visited_offsets.insert(data.offset);
                        app.data = Some(data);
                        app.clear_selection();
                        app.notice.clear();
                    }
                    Err(mut error) => {
                        if error.kind == "auth" && error.details["http_status"] != 403 {
                            app.connected = false;
                            app.can_sign_in = !auth::environment_credentials();
                            if !app.can_sign_in {
                                error.hint = Some("Update the environment credentials in your shell, then reopen the workspace.".into());
                            }
                        }
                        if was_submitting && matches!(error.kind, "transport" | "timeout" | "invalid_response" | "interrupted" | "api") {
                            error.hint = Some("The job may exist. Check Jobs before submitting again.".into());
                        }
                        app.fail(error);
                    }
                }
            }
            event = terminal_event() => {
                match event? {
                    Event::Paste(text) if usable => {
                        if let Mode::Edit(field) = app.mode {
                            app.editor(field).insert(&text.replace("\r\n", "\n").replace('\r', "\n"), matches!(field, Field::Query));
                        }
                    }
                    Event::Key(key) => match if usable {
                        app.input(key, pending.is_some())
                    } else if key.kind == KeyEventKind::Press
                        && key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        Action::Interrupt
                    } else if key.kind == KeyEventKind::Press && matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                        Action::Quit
                    } else {
                        Action::None
                    } {
                        Action::None => {}
                        Action::Quit if submitting => {
                            app.notice = "Waiting for the submission response so the job ID can be recorded.".into();
                        }
                        Action::Quit => return Ok(()),
                        Action::Interrupt => return Err(interrupted(submitting)),
                        Action::Run(operation) => {
                            app.error = None;
                            label = operation.label();
                            submitting = operation.is_submission();
                            pending = Some(request(&session, options.demo, operation));
                        }
                        Action::Login => {
                            let mut login_cli = invocation(&session, Command::Auth(Auth::Status { offline: false }));
                            login_cli.connection = login_connection.clone();
                            login_cli.quiet = cli.quiet;
                            if let Some(target) = &app.target {
                                let configured = config::configured_url(&login_cli.connection)?
                                    .map(|url| config::validate_url(&url)).transpose()?;
                                if configured.as_ref().map(reqwest::Url::as_str) != Some(target) {
                                    app.fail(Error::new("conflict", "This profile now points to a different management endpoint.")
                                        .hint("Reopen the workspace to connect to the updated profile."));
                                    continue;
                                }
                            }
                            // Discard keystrokes queued for the workspace before the wizard owns stdin.
                            discard_pending_input()?;
                            drop(screen);
                            let signed_in = auth::login(&login_cli, auth::LoginRequest {
                                method: None, username: None, token_stdin: false,
                                browser: std::env::var_os("SPLUNK_BROWSER"), insecure_storage: false,
                            }).await;
                            screen = Screen::open()?;
                            discard_pending_input()?;
                            match signed_in {
                                Ok(_) => {
                                    app.error = None;
                                    label = Operation::Connect.label();
                                    pending = Some(request(&session, false, Operation::Connect));
                                }
                                Err(error) => app.fail(error),
                            }
                        }
                    },
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn demo() -> (Cli, Tui) {
        (
            Cli::parse_from(["splunk-cli", "tui", "--demo", "--no-color"]),
            Tui {
                demo: true,
                snapshot: false,
                job: None,
            },
        )
    }

    #[test]
    fn running_spl_requires_a_fresh_confirmation_and_refresh_only_reads() {
        let (cli, options) = demo();
        let mut app = App::new(&cli, &options);
        let press = |code| KeyEvent::new(code, KeyModifiers::NONE);
        assert!(matches!(
            app.input(press(KeyCode::Char('x')), false),
            Action::None
        ));
        assert!(matches!(app.mode, Mode::Confirm));
        let held =
            KeyEvent::new_with_kind(KeyCode::Enter, KeyModifiers::NONE, KeyEventKind::Repeat);
        assert!(matches!(app.input(held, false), Action::None));
        assert!(matches!(
            app.input(press(KeyCode::Enter), false),
            Action::Run(Operation::Submit { .. })
        ));
        assert!(matches!(
            app.input(press(KeyCode::Char('r')), false),
            Action::Run(Operation::Read { .. })
        ));
        app.connected = false;
        app.can_sign_in = true;
        assert!(matches!(
            app.input(press(KeyCode::Enter), true),
            Action::None
        ));
        assert!(matches!(
            app.input(press(KeyCode::Enter), false),
            Action::Login
        ));
        assert_eq!(app.job.as_deref(), Some("demo-1842"));
        assert!(app.query.value.starts_with("index=payments"));
    }

    #[test]
    fn previous_page_uses_observed_offsets_after_short_pages() {
        let (cli, options) = demo();
        let mut app = App::new(&cli, &options);
        app.visited_offsets.extend([0, 7, 14]);
        app.data.as_mut().unwrap().offset = 14;
        let previous = KeyEvent::new(KeyCode::Char('p'), KeyModifiers::NONE);
        assert!(matches!(
            app.input(previous, false),
            Action::Run(Operation::Read { offset: 7, .. })
        ));
    }

    #[test]
    fn editor_preserves_utf8_and_pasted_spl_lines() {
        let mut editor = Editor::new("中");
        editor.insert("\n| eval sample=\"🙂\"\x1b", true);
        editor.key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE), true);
        editor.key(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE), true);
        assert_eq!(editor.value, "\n| eval sample=\"🙂\"");
    }
}
