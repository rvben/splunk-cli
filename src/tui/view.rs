use super::{App, DataPage, Editor, Field, Mode, Section};
use crate::{Result, output};
use ratatui::{
    Frame, Terminal,
    backend::TestBackend,
    layout::{Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Padding, Paragraph, Row, Table, TableState, Wrap},
};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct Theme {
    accent: Style,
    secondary: Style,
    heading: Style,
    selected: Style,
    warning: Style,
}

impl Theme {
    fn new(mono: bool) -> Self {
        let strong = Style::default().add_modifier(Modifier::BOLD);
        let selected = strong.add_modifier(Modifier::REVERSED);
        if mono {
            return Self {
                accent: strong,
                secondary: Style::default(),
                heading: strong,
                selected,
                warning: strong,
            };
        }
        Self {
            accent: strong.fg(Color::LightCyan),
            secondary: Style::default().fg(Color::Gray),
            heading: strong,
            selected,
            warning: strong.fg(Color::LightYellow),
        }
    }
}

fn title(text: impl Into<String>, theme: Theme) -> Line<'static> {
    Line::styled(text.into(), theme.heading)
}

fn label(text: impl Into<String>, theme: Theme) -> Span<'static> {
    Span::styled(text.into(), theme.secondary)
}

pub(super) fn usable(area: Rect) -> bool {
    area.width >= 36 && area.height >= 17
}

pub(super) fn draw(frame: &mut Frame, app: &mut App, busy: Option<&str>) {
    let theme = Theme::new(app.mono);
    let area = frame.area();
    if !usable(area) {
        frame.render_widget(
            Paragraph::new("Splunk workspace\nResize to continue. q quits.")
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let area = area.inner(ratatui::layout::Margin {
        horizontal: 1,
        vertical: 0,
    });
    let [header, main, status, keys] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(5),
        Constraint::Length(if app.error.is_some() { 3 } else { 1 }),
        Constraint::Length(if area.width < 72 { 2 } else { 1 }),
    ])
    .areas(area);
    let mut heading = vec![
        Span::styled("SPLUNK", theme.accent),
        label("  /  ", theme),
        Span::raw(output::terminal(&app.profile)),
    ];
    if let Some(namespace) = &app.namespace {
        heading.push(label(
            format!("  /  {}", output::terminal(namespace)),
            theme,
        ));
    }
    if app.demo {
        heading.push(label("  /  Offline sample", theme));
    }
    frame.render_widget(Paragraph::new(Line::from(heading)), header);

    if let Mode::Help = app.mode {
        frame.render_widget(
            Paragraph::new(vec![
                title("Keyboard shortcuts", theme),
                Line::default(),
                Line::raw("1 Results    2 Jobs    3 Saved searches"),
                Line::raw("/ Edit SPL    t Edit time bounds    x Review and run"),
                Line::raw("Tab cycles editor fields. Enter finishes editing."),
                Line::raw("↑/↓ or j/k Select    Enter Open    Esc Back"),
                Line::raw("n Next page    p Previous page    r Refresh"),
                Line::raw("q Quit    ? Close help"),
            ])
            .wrap(Wrap { trim: false }),
            main,
        );
    } else if !app.connected {
        frame.render_widget(
            Paragraph::new(vec![
                title(
                    if app.can_sign_in {
                        "Sign in to Splunk"
                    } else {
                        "Splunk connection"
                    },
                    theme,
                ),
                Line::default(),
                Line::raw(if app.can_sign_in {
                    "Press Enter to open guided sign-in for this profile."
                } else if busy.is_some() {
                    "Checking this profile's connection…"
                } else {
                    "Press r to check the connection again."
                }),
                Line::raw(if app.job.is_some() {
                    "Your selected job will reopen after connecting."
                } else {
                    "Your SPL draft stays here while you connect."
                }),
            ])
            .wrap(Wrap { trim: false }),
            main,
        );
    } else {
        workspace(frame, app, main, theme);
    }
    let status_lines = if let Some(error) = &app.error {
        vec![
            Line::styled(output::terminal(&error.message), theme.warning),
            Line::raw(
                error
                    .hint
                    .as_deref()
                    .map(output::terminal)
                    .unwrap_or_default(),
            ),
        ]
    } else if let Some(busy) = busy {
        vec![Line::styled(format!("{busy}…"), theme.accent)]
    } else {
        vec![Line::styled(&app.notice, theme.secondary)]
    };
    frame.render_widget(
        Paragraph::new(status_lines).wrap(Wrap { trim: false }),
        status,
    );

    let shortcuts = match app.mode {
        Mode::Confirm => "Enter run SPL  ·  ↑/↓ scroll  ·  Esc back",
        Mode::Edit(_) => "Tab next field  ·  Enter done  ·  Esc close editor",
        Mode::Inspect => "↑/↓ scroll  ·  Esc back",
        Mode::Help => "? / Esc close",
        Mode::Browse if !app.connected && app.can_sign_in => "Enter sign in  ·  q quit",
        Mode::Browse if !app.connected => "r reconnect  ·  q quit",
        Mode::Browse if app.section == Section::Results && area.width < 72 => {
            "/ edit  t time  x run  r refresh\nEnter inspect  n/p page  ? help"
        }
        Mode::Browse if app.section == Section::Results => {
            "/ edit  t time  x run  r refresh  Enter inspect  n/p page  ? help"
        }
        Mode::Browse => "↑/↓ select  Enter open  r refresh  n/p page  ? help",
    };
    frame.render_widget(Paragraph::new(shortcuts).style(theme.secondary), keys);
}

fn workspace(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) {
    if matches!(app.mode, Mode::Inspect) {
        inspector(frame, app, area, theme, true);
        return;
    }

    if matches!(app.mode, Mode::Confirm) {
        review(frame, app, area, theme);
        return;
    }
    let editing = matches!(app.mode, Mode::Edit(_));
    let show_editor = app.section == Section::Results || editing;
    let [tabs, editor, content] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(if show_editor { 5 } else { 0 }),
        Constraint::Min(1),
    ])
    .areas(area);
    let mut tab_line = Vec::new();
    for (number, section) in [
        (1, Section::Results),
        (2, Section::Jobs),
        (3, Section::Saved),
    ] {
        let style = if section == app.section {
            theme.selected
        } else {
            theme.secondary
        };
        tab_line.push(Span::styled(
            format!(" {number} {} ", section.title()),
            style,
        ));
        tab_line.push(Span::raw("  "));
    }
    frame.render_widget(Paragraph::new(Line::from(tab_line)), tabs);
    if show_editor {
        let [query, bounds, _] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
        ])
        .areas(editor);
        let [earliest, latest] =
            Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
                .areas(bounds);
        edit_field(
            frame,
            query,
            "SPL",
            &app.query,
            matches!(app.mode, Mode::Edit(Field::Query)),
            theme,
        );
        edit_field(
            frame,
            earliest,
            "Earliest",
            &app.earliest,
            matches!(app.mode, Mode::Edit(Field::Earliest)),
            theme,
        );
        edit_field(
            frame,
            latest,
            "Latest",
            &app.latest,
            matches!(app.mode, Mode::Edit(Field::Latest)),
            theme,
        );
    }
    let wide = content.width >= 95
        && app.section == Section::Results
        && app.data.as_ref().is_some_and(|data| !data.rows.is_empty());
    if wide {
        let [table_area, detail_area] =
            Layout::horizontal([Constraint::Percentage(64), Constraint::Percentage(36)])
                .areas(content);
        table(frame, app, table_area, theme);
        inspector(frame, app, detail_area, theme, false);
    } else {
        table(frame, app, content, theme);
    }
}

fn review(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) {
    let [intro, query] = Layout::vertical([Constraint::Length(5), Constraint::Min(1)]).areas(area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled("Run this SPL?", theme.warning),
            Line::raw("This creates a search job. SPL can write data."),
            Line::from(vec![
                label("Target  ", theme),
                Span::raw(
                    app.target
                        .as_deref()
                        .map_or_else(|| "Offline sample".into(), output::terminal),
                ),
            ]),
            Line::from(vec![
                label("Earliest  ", theme),
                Span::raw(output::terminal(&app.earliest.value)),
                label("    Latest  ", theme),
                Span::raw(output::terminal(&app.latest.value)),
            ]),
        ])
        .wrap(Wrap { trim: false }),
        intro,
    );
    let widget =
        Paragraph::new(output::terminal_lines(&app.query.value)).wrap(Wrap { trim: false });
    app.review_scroll = app.review_scroll.min(bottom_scroll(&widget, query));
    frame.render_widget(widget.scroll((app.review_scroll, 0)), query);
}

fn bottom_scroll(widget: &Paragraph<'_>, area: Rect) -> u16 {
    widget
        .line_count(area.width)
        .saturating_sub(usize::from(area.height))
        .min(usize::from(u16::MAX)) as u16
}

fn edit_field(
    frame: &mut Frame,
    area: Rect,
    name: &str,
    editor: &Editor,
    active: bool,
    theme: Theme,
) {
    let [label_area, value_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    frame.render_widget(
        Line::styled(name, if active { theme.accent } else { theme.heading }),
        label_area,
    );
    if value_area.is_empty() {
        return;
    }
    let visible = |text: &str| output::terminal(&text.replace('\n', "↵"));
    let (text, cursor) = if active {
        let head = visible(&editor.value[..editor.cursor]);
        let tail = visible(&editor.value[editor.cursor..]);
        let width = usize::from(value_area.width.saturating_sub(1));
        let mut start = head.len();
        let mut used = 0;
        for (index, ch) in head.char_indices().rev() {
            let ch_width = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
            if used + ch_width > width {
                break;
            }
            used += ch_width;
            start = index;
        }
        (format!("{}{tail}", &head[start..]), Some(used as u16))
    } else if editor.value.is_empty() {
        (
            if name == "SPL" {
                "Press / to write a search".into()
            } else {
                "Required".into()
            },
            None,
        )
    } else {
        (visible(&editor.value), None)
    };
    let style = if active {
        theme.accent
    } else if editor.value.is_empty() {
        theme.secondary
    } else {
        Style::default()
    };
    frame.render_widget(Paragraph::new(text).style(style), value_area);
    if let Some(cursor) = cursor {
        frame.set_cursor_position(Position::new(value_area.x + cursor, value_area.y));
    }
}

fn tablespec(section: Section, rows: &[Value], width: u16) -> Vec<(String, u16)> {
    let columns: BTreeSet<&str> = rows
        .iter()
        .filter_map(Value::as_object)
        .flat_map(|row| row.keys().map(String::as_str))
        .collect();
    let preferred: &[&str] = match section {
        Section::Jobs => &["sid", "dispatchState", "resultCount", "search"],
        Section::Saved => &["name", "search", "disabled"],
        Section::Results if columns.contains("_raw") && width >= 70 => {
            &["_time", "host", "status", "_raw"]
        }
        Section::Results if columns.contains("_raw") && width >= 52 => &["host", "status", "_raw"],
        Section::Results if columns.contains("_raw") => &["host", "_raw"],
        Section::Results => &["_time", "host"],
    };
    let max = if width < 52 {
        2
    } else if width < 70 {
        3
    } else {
        4
    };
    let mut keys = preferred
        .iter()
        .copied()
        .filter(|key| columns.contains(key))
        .take(max)
        .collect::<Vec<_>>();
    if section != Section::Results || !columns.contains("_raw") {
        keys.extend(
            columns
                .iter()
                .copied()
                .filter(|key| !preferred.contains(key) && !key.starts_with('_'))
                .take(max - keys.len()),
        );
    }
    if keys.is_empty() {
        keys.extend(columns.into_iter().take(max));
    }
    let reserved = (keys.len() * 2) as u16; // Selection marker and two spaces between columns.
    let mut remaining = width.saturating_sub(reserved);
    let weights: Vec<_> = keys
        .iter()
        .map(|key| match *key {
            "_raw" | "search" => 6,
            "_time" => 5,
            "sid" | "name" => 4,
            "status" | "resultCount" => 2,
            _ => 3,
        })
        .collect();
    let mut total_weight = weights.iter().sum::<u16>();
    keys.into_iter()
        .zip(weights)
        .map(|(key, weight)| {
            let length =
                (u32::from(remaining) * u32::from(weight) / u32::from(total_weight)) as u16;
            remaining -= length;
            total_weight -= weight;
            (key.to_owned(), length)
        })
        .collect()
}

fn fit_cell(text: String, width: u16) -> String {
    use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
    let width = usize::from(width);
    if UnicodeWidthStr::width(text.as_str()) <= width {
        return text;
    }
    let mut used = 0;
    for (index, ch) in text.char_indices() {
        used += ch.width().unwrap_or(0);
        if used >= width {
            return format!("{}…", &text[..index]);
        }
    }
    text
}

fn table(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme) {
    let [header, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    let data = app.data.as_ref();
    let mut caption = match app.section {
        Section::Results => match &app.job {
            Some(job) => format!(
                "{}  ·  {}",
                output::terminal(job),
                if app.job_state.is_empty() {
                    "Job"
                } else {
                    &app.job_state
                }
            ),
            None => "No search job".into(),
        },
        _ => app.section.title().into(),
    };
    if let Some(data) = data {
        caption.push_str(&format!("  ·  {}", page_label(data)));
    }
    frame.render_widget(
        Line::styled(output::terminal(&caption), theme.accent),
        header,
    );
    let Some(data) = data.filter(|data| !data.rows.is_empty()) else {
        let message = match data {
            Some(data) if data.truncated => {
                "Splunk returned an empty page before the reported total."
            }
            Some(_) => "No records on this page.",
            None if app.section == Section::Results && app.job.is_none() => {
                "Write SPL above or open a job from the Jobs tab."
            }
            None => "Press r to refresh.",
        };
        frame.render_widget(
            Paragraph::new(message)
                .style(theme.secondary)
                .wrap(Wrap { trim: true }),
            body,
        );
        return;
    };
    let columns = tablespec(app.section, &data.rows, body.width);
    if columns.is_empty() {
        frame.render_widget(
            Paragraph::new("These records have no fields. Press Enter to inspect."),
            body,
        );
        return;
    }
    let header = Row::new(columns.iter().map(|(key, width)| {
        let label = match key.as_str() {
            "_time" => "Time",
            "_raw" => "Event",
            "dispatchState" => "State",
            "resultCount" => "Results",
            other => other,
        };
        fit_cell(output::terminal(label), *width)
    }))
    .style(theme.heading);
    let rows = data.rows.iter().map(|row| {
        Row::new(
            columns
                .iter()
                .map(|(key, width)| fit_cell(field_value(key, row.get(key), 240), *width)),
        )
    });
    let widths = columns.iter().map(|(_, width)| Constraint::Length(*width));
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(2)
        .highlight_symbol("› ")
        .row_highlight_style(theme.selected);
    let mut state = TableState::default()
        .with_selected(Some(app.selected))
        .with_offset(app.table_offset);
    frame.render_stateful_widget(table, body, &mut state);
    app.table_offset = state.offset();
}

fn page_label(data: &DataPage) -> String {
    let rows = if data.rows.is_empty() {
        "0 rows".into()
    } else {
        format!(
            "{}–{}",
            data.offset + 1,
            data.offset + data.rows.len() as u64
        )
    };
    match data.total {
        Some(total) => format!("{rows} of {total}"),
        None if data.next.is_some() => format!("{rows} · more"),
        None => rows,
    }
}

fn inspector(frame: &mut Frame, app: &mut App, area: Rect, theme: Theme, expanded: bool) {
    let Some(row) = app
        .data
        .as_ref()
        .and_then(|data| data.rows.get(app.selected))
        .and_then(Value::as_object)
    else {
        return;
    };
    let mut lines = vec![
        title(
            if expanded {
                "Selected record".into()
            } else {
                format!(
                    "Row {}  ·  Enter to expand",
                    app.data.as_ref().map_or(0, |data| data.offset) + app.selected as u64 + 1
                )
            },
            theme,
        ),
        Line::default(),
    ];
    for key in ["_raw", "_time", "host"]
        .into_iter()
        .filter(|key| row.contains_key(*key))
        .chain(
            row.keys()
                .map(String::as_str)
                .filter(|key| !matches!(*key, "_raw" | "_time" | "host")),
        )
    {
        lines.push(Line::styled(output::terminal(key), theme.accent));
        lines.push(Line::raw(field_value(key, row.get(key), 4096)));
        lines.push(Line::default());
    }
    let inset = if expanded { 0 } else { 2 };
    let widget = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().padding(Padding::left(inset)));
    app.detail_scroll = app.detail_scroll.min(bottom_scroll(&widget, area));
    frame.render_widget(widget.scroll((app.detail_scroll, 0)), area);
}

fn field_value(key: &str, value: Option<&Value>, limit: usize) -> String {
    let lowercase = key.to_ascii_lowercase();
    let parts: Vec<_> = lowercase
        .split(|c: char| !c.is_ascii_alphanumeric())
        .collect();
    if parts.iter().any(|word| {
        matches!(
            *word,
            "token"
                | "password"
                | "passwd"
                | "cookie"
                | "authorization"
                | "credential"
                | "secret"
                | "sessionkey"
                | "apikey"
                | "privatekey"
        )
    }) || [
        "password",
        "token",
        "secret",
        "credential",
        "cookie",
        "privatekey",
        "apikey",
        "sessionkey",
    ]
    .iter()
    .any(|suffix| lowercase.ends_with(suffix))
    {
        return "[REDACTED]".into();
    }
    let raw = match value {
        None | Some(Value::Null) => return "n/a".into(),
        Some(Value::String(text)) => std::borrow::Cow::Borrowed(text.as_str()),
        Some(value) => std::borrow::Cow::Owned(value.to_string()),
    };
    let cutoff = raw.char_indices().nth(limit).map(|(offset, _)| offset);
    let mut text = output::terminal(&raw[..cutoff.unwrap_or(raw.len())]);
    if cutoff.is_some() {
        text.push('…');
    }
    text
}

pub(super) fn snapshot(app: &mut App) -> Result<()> {
    output::write_bytes(snapshot_at(app, 112, 30).as_bytes())
}

fn snapshot_at(app: &mut App, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("in-memory terminal");
    terminal
        .draw(|frame| draw(frame, app, None))
        .expect("in-memory render");
    let buffer = terminal.backend().buffer();
    let mut text = String::new();
    for y in 0..height {
        let line: String = (0..width).map(|x| buffer[(x, y)].symbol()).collect();
        text.push_str(line.trim_end());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Tui};
    use clap::Parser;

    #[test]
    fn layouts_keep_search_and_results_visible_and_offer_compact_inspection() {
        let cli = Cli::parse_from(["splunk-cli", "tui", "--demo", "--no-color"]);
        let mut app = App::new(
            &cli,
            &Tui {
                demo: true,
                snapshot: false,
                job: None,
            },
        );
        let wide = snapshot_at(&mut app, 112, 30);
        assert!(wide.contains("index=payments"));
        assert!(wide.contains("Row 1"));
        assert!(wide.contains("trace_id=demo-0000"));
        let narrow = snapshot_at(&mut app, 64, 20);
        assert!(narrow.contains("1 Results"));
        assert!(narrow.contains("Enter inspect"));
        assert!(!narrow.contains("Row 1"));
        app.mode = Mode::Inspect;
        let inspector = snapshot_at(&mut app, 64, 20);
        assert!(inspector.contains("Selected record"));
        assert!(inspector.contains("trace_id=demo-0000"));
        assert!(snapshot_at(&mut app, 30, 10).contains("Resize to continue"));
    }

    #[test]
    fn renders_absence_and_redacts_sensitive_fields_and_controls() {
        let secret = Value::String("sensitive".into());
        assert_eq!(field_value("apiToken", Some(&secret), 100), "[REDACTED]");
        assert_eq!(field_value("status", None, 100), "n/a");
        assert_eq!(field_value("status", Some(&Value::from(0)), 100), "0");
        let unsafe_text = Value::String("hello\x1b[31m".into());
        assert_eq!(
            field_value("message", Some(&unsafe_text), 100),
            "hello\\u{1b}[31m"
        );
    }
}
