//! Native browser sign-in on Unix: Chromium-family browsers over the
//! DevTools pipe and Firefox over WebDriver BiDi.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use super::{
    BrowserBackend, BrowserProgress, LOGIN_TIMEOUT, ProgressReporter, find_in_path,
    validate_session,
};
use crate::{Error, Result, config::Settings};

const BROWSER_START_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION_CHECK_INTERVAL: Duration = Duration::from_millis(750);

pub(super) async fn native_browser_session(
    settings: &Settings,
    browser: PathBuf,
    progress: &mut ProgressReporter<'_>,
) -> Result<String> {
    if is_firefox(&browser) {
        firefox_browser_session(settings, &browser, progress).await
    } else {
        chromium_browser_session(settings, &browser, progress).await
    }
}

async fn chromium_browser_session(
    settings: &Settings,
    browser: &Path,
    progress: &mut ProgressReporter<'_>,
) -> Result<String> {
    let private_mode = private_browsing_argument(browser);
    let profile = tempfile::tempdir().map_err(profile_error)?;
    progress.report(BrowserProgress::StartingPrivateBrowser);
    let arguments = DEVTOOLS_ARGUMENTS
        .iter()
        .map(|argument| argument.to_string())
        .chain([
            format!("--user-data-dir={}", profile.path().display()),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-sync".into(),
            private_mode.into(),
            "--new-window".into(),
            settings.web_url.to_string(),
        ]);
    let (child, pipe) = spawn_chromium(browser, arguments)?;
    progress.report(BrowserProgress::PrivateBrowserOpened);
    let mut process = NativeBrowser { child, profile };
    progress.report(BrowserProgress::WaitingForBrowserChannel);
    let channel = Channel::Pipe(pipe);
    let mut probe = CdpProbe { channel, id: 0 };
    let session = async {
        tokio::time::timeout(
            BROWSER_START_TIMEOUT,
            probe.command("Browser.getVersion", json!({}), None),
        )
        .await
        .map_err(|_| browser_channel_timeout())??;
        progress.report(BrowserProgress::BrowserChannelReady);
        wait_for_browser_session(&mut probe, settings, None, progress).await
    };
    let result = tokio::select! {
        result = session => result,
        exited = browser_exit(&mut process) => return Err(exited),
    };
    match result {
        // A channel that fails as the browser exits failed because it exited.
        Err(error) if error.kind == "transport" => {
            match tokio::time::timeout(BROWSER_EXIT_GRACE, browser_exit(&mut process)).await {
                Ok(exited) => Err(exited),
                Err(_) => Err(error),
            }
        }
        result => result,
    }
}

/// The browser reads DevTools commands from fd 3 and writes replies to fd 4,
/// which no other local process can reach.
const DEVTOOLS_ARGUMENTS: &[&str] = &["--remote-debugging-pipe"];

/// How long a failed browser channel waits for the browser's exit, which is
/// then the reported cause.
const BROWSER_EXIT_GRACE: Duration = Duration::from_secs(2);

/// Resolves once the browser process has exited, with the error to report.
async fn browser_exit(process: &mut NativeBrowser) -> Error {
    loop {
        if let Err(error) = process.ensure_running() {
            return error;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn browser_channel_timeout() -> Error {
    Error::new(
        "transport",
        "browser started but its private sign-in channel did not become available; set --browser (or SPLUNK_BROWSER) to Chrome, Edge, Chromium, or Firefox",
    )
}

/// Firefox exposes WebDriver BiDi instead of CDP. Its BiDi server cannot read
/// cookies from private windows, so the sign-in runs in a normal window of a
/// throwaway profile that is deleted afterwards.
async fn firefox_browser_session(
    settings: &Settings,
    browser: &Path,
    progress: &mut ProgressReporter<'_>,
) -> Result<String> {
    let profile = firefox_profile().map_err(profile_error)?;
    std::fs::write(profile.path().join("user.js"), FIREFOX_PREFERENCES).map_err(profile_error)?;
    progress.report(BrowserProgress::StartingPrivateBrowser);
    let child = spawn_browser(
        browser,
        [
            "--remote-debugging-port=0".into(),
            "--profile".into(),
            profile.path().display().to_string(),
            "--no-remote".into(),
            settings.web_url.to_string(),
        ],
    )?;
    progress.report(BrowserProgress::PrivateBrowserOpened);
    let mut process = NativeBrowser { child, profile };
    progress.report(BrowserProgress::WaitingForBrowserChannel);
    let socket = wait_for_bidi_socket(&mut process).await?;
    let mut probe = BidiProbe::start(socket).await?;
    progress.report(BrowserProgress::BrowserChannelReady);
    let session =
        wait_for_browser_session(&mut probe, settings, Some(&mut process), progress).await;
    probe.close().await;
    session
}

fn profile_error(error: std::io::Error) -> Error {
    Error::new(
        "transport",
        format!("failed to create browser profile: {error}"),
    )
}

const FIREFOX_PREFERENCES: &str = r#"user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("signon.rememberSignons", false);
"#;

/// Snap-packaged Firefox has a private `/tmp`, so its profile must live in the
/// snap's own home directory to be visible to both processes.
fn firefox_profile() -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("splunk-cli-browser-");
    match dirs::home_dir()
        .map(|home| home.join("snap/firefox/common"))
        .filter(|directory| directory.is_dir())
    {
        Some(directory) => builder.tempdir_in(directory),
        None => builder.tempdir(),
    }
}

fn browser_process(
    browser: &Path,
    arguments: impl IntoIterator<Item = String>,
) -> std::process::Command {
    let mut command = std::process::Command::new(browser);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn launch_error(browser: &Path, error: std::io::Error) -> Error {
    Error::new(
        "transport",
        format!("failed to start browser {}: {error}", browser.display()),
    )
}

fn spawn_browser(browser: &Path, arguments: impl IntoIterator<Item = String>) -> Result<Child> {
    browser_process(browser, arguments)
        .spawn()
        .map_err(|error| launch_error(browser, error))
}

/// Start a Chromium-family browser with fds 3 and 4 wired to a fresh pair of
/// pipes for `--remote-debugging-pipe`.
fn spawn_chromium(
    browser: &Path,
    arguments: impl IntoIterator<Item = String>,
) -> Result<(Child, DevToolsPipe)> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let (command_read, command_write) = std::io::pipe().map_err(pipe_error)?;
    let (reply_read, reply_write) = std::io::pipe().map_err(pipe_error)?;
    let (command_fd, reply_fd) = (command_read.as_raw_fd(), reply_write.as_raw_fd());
    let pipe = DevToolsPipe::new(command_write, reply_read)?;
    let mut command = browser_process(browser, arguments);
    // SAFETY: the closure runs in the child between fork and exec and calls
    // only fcntl, dup2 and close, which are async-signal-safe, on descriptors
    // this process owns.
    unsafe {
        command.pre_exec(move || {
            // Copy both ends above fd 4 first, so neither dup2 overwrites the
            // other's source; the copies also lack the close-on-exec flag the
            // pipes were created with, which a dup2 onto the descriptor a
            // source already occupies would keep.
            let command_copy = libc::fcntl(command_fd, libc::F_DUPFD, 5);
            let reply_copy = libc::fcntl(reply_fd, libc::F_DUPFD, 5);
            if command_copy < 0
                || reply_copy < 0
                || libc::dup2(command_copy, 3) < 0
                || libc::dup2(reply_copy, 4) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(command_copy);
            libc::close(reply_copy);
            Ok(())
        });
    }
    let child = command
        .spawn()
        .map_err(|error| launch_error(browser, error))?;
    // The browser has its own copies; with ours closed, its exit ends the
    // stream the CLI reads.
    drop((command_read, reply_write));
    Ok((child, pipe))
}

fn pipe_error(error: std::io::Error) -> Error {
    Error::new(
        "transport",
        format!("failed to open the browser DevTools pipe: {error}"),
    )
}

fn executable_name(browser: &Path) -> String {
    browser
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn is_firefox(browser: &Path) -> bool {
    executable_name(browser).contains("firefox")
}

fn private_browsing_argument(browser: &Path) -> &'static str {
    let executable = executable_name(browser);
    if executable.contains("msedge") || executable.contains("microsoft-edge") {
        "--inprivate"
    } else {
        "--incognito"
    }
}

struct NativeBrowser {
    child: Child,
    profile: tempfile::TempDir,
}

impl NativeBrowser {
    fn ensure_running(&mut self) -> Result<()> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(Error::new(
                "auth",
                format!("browser closed before Splunk sign-in completed ({status})"),
            )),
            Err(error) => Err(Error::new(
                "transport",
                format!("failed to inspect browser process: {error}"),
            )),
        }
    }
}

impl Drop for NativeBrowser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for_bidi_socket(process: &mut NativeBrowser) -> Result<BrowserSocket> {
    let started = Instant::now();
    loop {
        process.ensure_running()?;
        if let Ok(server) =
            std::fs::read_to_string(process.profile.path().join("WebDriverBiDiServer.json"))
            && let Ok(server) = serde_json::from_str::<Value>(&server)
            && let Some(port) = server
                .get("ws_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
            && let Ok((socket, _)) = connect_async(format!("ws://127.0.0.1:{port}/session")).await
        {
            return Ok(socket);
        }
        if started.elapsed() >= BROWSER_START_TIMEOUT {
            return Err(Error::new(
                "transport",
                "Firefox started but its WebDriver BiDi sign-in channel did not become available; update Firefox or set --browser (or SPLUNK_BROWSER) to Chrome, Edge, or Chromium",
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

type BrowserSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// The browser control channel: a WebSocket on 127.0.0.1, or on Unix the
/// DevTools pipe a Chromium-family browser was started with.
enum Channel {
    Socket(Box<BrowserSocket>),
    Pipe(DevToolsPipe),
}

impl Channel {
    async fn send(&mut self, text: String) -> Result<()> {
        let sent = match self {
            Self::Socket(socket) => socket
                .send(Message::Text(text.into()))
                .await
                .map_err(|error| error.to_string()),
            Self::Pipe(pipe) => match pipe.send(text).await {
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                    return Err(channel_closed());
                }
                sent => sent.map_err(|error| error.to_string()),
            },
        };
        sent.map_err(|error| {
            Error::new(
                "transport",
                format!("failed to query browser session: {error}"),
            )
        })
    }

    /// The next message; `None` once the browser has closed the channel.
    async fn recv(&mut self) -> Result<Option<String>> {
        match self {
            Self::Socket(socket) => {
                while let Some(message) = socket.next().await {
                    match message.map_err(channel_error)? {
                        Message::Text(text) => return Ok(Some(text.as_str().into())),
                        Message::Ping(data) => socket
                            .send(Message::Pong(data))
                            .await
                            .map_err(channel_error)?,
                        Message::Close(_) => return Ok(None),
                        _ => {}
                    }
                }
                Ok(None)
            }
            Self::Pipe(pipe) => pipe.recv().await.map_err(channel_error),
        }
    }
}

/// DevTools over `--remote-debugging-pipe`: NUL-terminated JSON messages.
struct DevToolsPipe {
    sender: tokio::net::unix::pipe::Sender,
    receiver: tokio::net::unix::pipe::Receiver,
    buffer: Vec<u8>,
}

impl DevToolsPipe {
    fn new(writer: std::io::PipeWriter, reader: std::io::PipeReader) -> Result<Self> {
        Ok(Self {
            sender: tokio::net::unix::pipe::Sender::from_owned_fd(writer.into())
                .map_err(pipe_error)?,
            receiver: tokio::net::unix::pipe::Receiver::from_owned_fd(reader.into())
                .map_err(pipe_error)?,
            buffer: Vec::new(),
        })
    }

    async fn send(&mut self, text: String) -> std::io::Result<()> {
        let mut framed = text.into_bytes();
        framed.push(0);
        self.sender.write_all(&framed).await
    }

    /// The next message; `None` once the browser has closed its end.
    async fn recv(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(end) = self.buffer.iter().position(|&byte| byte == 0) {
                let mut message: Vec<u8> = self.buffer.drain(..=end).collect();
                message.pop();
                return String::from_utf8(message)
                    .map(Some)
                    .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error));
            }
            let mut chunk = [0_u8; 4096];
            let read = self.receiver.read(&mut chunk).await?;
            if read == 0 {
                return Ok(None);
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Browser-protocol operations the sign-in loop needs from an open browser.
trait SessionProbe {
    type Page;

    /// Find a top-level page on the Splunk Web host and open it for inspection.
    async fn find_page(&mut self, host: &str) -> Result<Option<Self::Page>>;

    /// Cookies in the CDP `Network.getCookies` result shape.
    async fn cookies(&mut self, page: &Self::Page, web_url: &str) -> Result<Value>;

    async fn release(&mut self, page: Self::Page);
}

async fn wait_for_browser_session<P: SessionProbe>(
    probe: &mut P,
    settings: &Settings,
    mut process: Option<&mut NativeBrowser>,
    progress: &mut ProgressReporter<'_>,
) -> Result<String> {
    let web_url = &settings.web_url;
    let host = web_url
        .host_str()
        .ok_or_else(|| Error::usage("Splunk Web URL has no hostname"))?;
    let is_https = web_url.scheme() == "https";
    let started = Instant::now();
    let mut last_stage = "the authenticated Splunk page";
    progress.report(BrowserProgress::WaitingForSplunkPage);

    loop {
        if let Some(process) = process.as_deref_mut() {
            process.ensure_running()?;
        }
        let Some(page) = probe.find_page(host).await? else {
            if started.elapsed() >= LOGIN_TIMEOUT {
                return Err(Error::new("auth", browser_timeout_message(last_stage)));
            }
            tokio::time::sleep(SESSION_CHECK_INTERVAL).await;
            continue;
        };
        progress.report(BrowserProgress::SplunkPageDetected);
        last_stage = "Splunk session cookies";
        progress.report(BrowserProgress::ReadingSessionCookies);
        let completed_session: Result<Option<String>> = async {
            let cookies = probe.cookies(&page, web_url.as_str()).await?;
            let Some(key) = splunk_session_key(&cookies, host, web_url.path(), is_https) else {
                return Ok(None);
            };
            progress.report(BrowserProgress::SessionCookiesDetected);
            last_stage = "Splunk management API session validation";
            progress.report(BrowserProgress::ValidatingSession);
            match validate_session(settings, &key).await {
                Ok(()) => {
                    progress.report(BrowserProgress::SessionValidated);
                    Ok(Some(key))
                }
                Err(error) if error.kind == "auth" => {
                    let status = error.details["http_status"]
                        .as_u64()
                        .and_then(|status| u16::try_from(status).ok())
                        .unwrap_or(401);
                    progress.report(BrowserProgress::ValidationResponse(status));
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        }
        .await;
        probe.release(page).await;
        if let Some(key) = completed_session? {
            return Ok(key);
        }
        if started.elapsed() >= LOGIN_TIMEOUT {
            return Err(Error::new("auth", browser_timeout_message(last_stage)));
        }
        tokio::time::sleep(SESSION_CHECK_INTERVAL).await;
    }
}

fn browser_timeout_message(stage: &str) -> String {
    format!(
        "browser sign-in timed out after five minutes while waiting for {stage}; no credential was stored"
    )
}

struct CdpProbe {
    channel: Channel,
    id: u64,
}

impl CdpProbe {
    async fn command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value> {
        self.id += 1;
        let mut request = json!({"id": self.id, "method": method, "params": params});
        if let Some(session_id) = session_id {
            request["sessionId"] = Value::String(session_id.into());
        }
        browser_command(&mut self.channel, self.id, request).await
    }
}

impl SessionProbe for CdpProbe {
    /// The flattened CDP session attached to the Splunk page.
    type Page = String;

    async fn find_page(&mut self, host: &str) -> Result<Option<String>> {
        let targets = self.command("Target.getTargets", json!({}), None).await?;
        let Some(target_id) = splunk_page_target(&targets, host) else {
            return Ok(None);
        };
        let attached = self
            .command(
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
                None,
            )
            .await?;
        attached
            .pointer("/result/sessionId")
            .and_then(Value::as_str)
            .map(|session_id| Some(session_id.to_string()))
            .ok_or_else(|| {
                Error::new(
                    "transport",
                    "browser did not open the private Splunk page session",
                )
            })
    }

    async fn cookies(&mut self, page: &String, web_url: &str) -> Result<Value> {
        let origin = reqwest::Url::parse(web_url)
            .map(|url| url.origin().ascii_serialization())
            .map_err(|_| Error::usage("Invalid Splunk Web URL"))?;
        self.command(
            "Network.getCookies",
            json!({"urls": [web_url, format!("{origin}/")]}),
            Some(page),
        )
        .await
    }

    async fn release(&mut self, page: String) {
        let _ = self
            .command("Target.detachFromTarget", json!({"sessionId": page}), None)
            .await;
    }
}

struct BidiProbe {
    channel: Channel,
    id: u64,
}

impl BidiProbe {
    async fn start(socket: BrowserSocket) -> Result<Self> {
        let mut probe = Self {
            channel: Channel::Socket(Box::new(socket)),
            id: 0,
        };
        probe
            .command("session.new", json!({"capabilities": {}}))
            .await?;
        Ok(probe)
    }

    async fn command(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        let request = json!({"id": self.id, "method": method, "params": params});
        browser_command(&mut self.channel, self.id, request).await
    }

    async fn close(mut self) {
        let _ = self.command("browser.close", json!({})).await;
    }
}

impl SessionProbe for BidiProbe {
    /// The top-level browsing context showing the Splunk page.
    type Page = String;

    async fn find_page(&mut self, host: &str) -> Result<Option<String>> {
        let tree = self.command("browsingContext.getTree", json!({})).await?;
        Ok(splunk_browsing_context(&tree, host))
    }

    async fn cookies(&mut self, page: &String, _web_url: &str) -> Result<Value> {
        let response = self
            .command(
                "storage.getCookies",
                json!({"partition": {"type": "context", "context": page}}),
            )
            .await?;
        Ok(bidi_cookie_document(&response))
    }

    async fn release(&mut self, _page: String) {}
}

fn splunk_page_target(document: &Value, host: &str) -> Option<String> {
    document
        .pointer("/result/targetInfos")?
        .as_array()?
        .iter()
        .find_map(|target| {
            let is_page = target.get("type").and_then(Value::as_str) == Some("page");
            let target_id = target.get("targetId").and_then(Value::as_str)?;
            let url = target.get("url").and_then(Value::as_str)?;
            (is_page && !target_id.is_empty() && url_has_host(url, host))
                .then(|| target_id.to_string())
        })
}

fn splunk_browsing_context(document: &Value, host: &str) -> Option<String> {
    document
        .pointer("/result/contexts")?
        .as_array()?
        .iter()
        .find_map(|context| {
            let id = context.get("context").and_then(Value::as_str)?;
            let url = context.get("url").and_then(Value::as_str)?;
            (!id.is_empty() && url_has_host(url, host)).then(|| id.to_string())
        })
}

fn url_has_host(url: &str, host: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(|value| value.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

/// Map a WebDriver BiDi `storage.getCookies` reply onto the CDP cookie shape.
fn bidi_cookie_document(response: &Value) -> Value {
    let cookies = response
        .pointer("/result/cookies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|cookie| {
            let value = cookie.get("value")?;
            if value.get("type").and_then(Value::as_str) != Some("string") {
                return None;
            }
            Some(json!({
                "name": cookie.get("name")?,
                "value": value.get("value")?,
                "domain": cookie.get("domain")?,
                "path": cookie.get("path").cloned().unwrap_or_else(|| json!("/")),
                "secure": cookie.get("secure").cloned().unwrap_or(Value::Bool(false)),
                "expires": cookie.get("expiry").cloned().unwrap_or_else(|| json!(-1)),
            }))
        })
        .collect::<Vec<_>>();
    json!({"result": {"cookies": cookies}})
}

fn channel_error(error: impl std::fmt::Display) -> Error {
    Error::new(
        "transport",
        format!("browser session channel failed: {error}"),
    )
}

fn channel_closed() -> Error {
    Error::new("transport", "browser closed its sign-in channel")
}

async fn browser_command(channel: &mut Channel, id: u64, request: Value) -> Result<Value> {
    channel.send(request.to_string()).await?;
    while let Some(text) = channel.recv().await? {
        let value: Value = serde_json::from_str(&text).map_err(|error| {
            Error::new(
                "transport",
                format!("browser returned invalid session data: {error}"),
            )
        })?;
        if value.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if value.get("error").and_then(Value::as_str) == Some("unknown command") {
            return Err(Error::new(
                "transport",
                format!(
                    "this browser version does not support `{}`, which browser sign-in needs; update the browser or set --browser to another installed browser",
                    request["method"].as_str().unwrap_or("a required command")
                ),
            ));
        }
        if let Some(error) = value.get("error") {
            let detail = match value.get("message").and_then(Value::as_str) {
                Some(message) => format!("{error}: {message}"),
                None => error.to_string(),
            };
            return Err(Error::new(
                "transport",
                format!("browser rejected the session query: {detail}"),
            ));
        }
        return Ok(value);
    }
    Err(channel_closed())
}

/// The Splunk Web session key, from the `splunkd_<port>` cookie, once the
/// matching `splunkweb_csrf_token_<port>` cookie shows the sign-in finished.
fn splunk_session_key(
    document: &Value,
    host: &str,
    web_path: &str,
    is_https: bool,
) -> Option<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let cookies = document
        .pointer("/result/cookies")?
        .as_array()?
        .iter()
        .filter_map(|cookie| {
            let name = cookie.get("name")?.as_str()?;
            let value = cookie.get("value")?.as_str()?;
            let domain = cookie.get("domain")?.as_str()?.trim_start_matches('.');
            let path = cookie.get("path").and_then(Value::as_str).unwrap_or("/");
            let secure = cookie
                .get("secure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let expires = cookie
                .get("expires")
                .and_then(Value::as_f64)
                .unwrap_or(-1.0);
            let domain_matches = host.eq_ignore_ascii_case(domain)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", domain.to_ascii_lowercase()));
            let usable = !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b';')
                && domain_matches
                && web_path.starts_with(path)
                && (!secure || is_https)
                && (expires <= 0.0 || expires > now);
            usable.then_some((path.len(), name, value))
        })
        .collect::<Vec<_>>();
    if !cookies
        .iter()
        .any(|(_, name, _)| name.starts_with("splunkweb_csrf_token_"))
    {
        return None;
    }
    let mut keys = cookies
        .into_iter()
        .filter(|(_, name, _)| name.starts_with("splunkd_"))
        .collect::<Vec<_>>();
    keys.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    keys.into_iter().next().map(|(_, _, value)| value.into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BrowserAlias {
    Auto,
    Chrome,
    Edge,
    Chromium,
    Firefox,
    WindowsChrome,
    WindowsEdge,
    WindowsChromium,
}

impl BrowserAlias {
    fn parse(value: &OsStr) -> Option<Self> {
        match value.to_str()?.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "chrome" => Some(Self::Chrome),
            "edge" => Some(Self::Edge),
            "chromium" => Some(Self::Chromium),
            "firefox" => Some(Self::Firefox),
            "windows-chrome" => Some(Self::WindowsChrome),
            "windows-edge" => Some(Self::WindowsEdge),
            "windows-chromium" => Some(Self::WindowsChromium),
            _ => None,
        }
    }

    fn native_variant(self) -> Option<Self> {
        match self {
            Self::Auto | Self::Chrome | Self::Edge | Self::Chromium | Self::Firefox => Some(self),
            Self::WindowsChrome | Self::WindowsEdge | Self::WindowsChromium => None,
        }
    }
}

pub(super) fn select_wsl_browser_backend(preference: Option<OsString>) -> Result<BrowserBackend> {
    select_wsl_browser_backend_with(preference, find_native_browser)
}

fn select_wsl_browser_backend_with(
    preference: Option<OsString>,
    find_native: impl FnOnce(Option<&OsStr>) -> Result<PathBuf>,
) -> Result<BrowserBackend> {
    if preference
        .as_deref()
        .is_some_and(looks_like_windows_browser_preference)
    {
        return Ok(BrowserBackend::WindowsBridge(preference));
    }
    match find_native(preference.as_deref()) {
        Ok(browser) => Ok(BrowserBackend::Native(browser)),
        Err(_error)
            if preference.is_none()
                || preference
                    .as_deref()
                    .and_then(BrowserAlias::parse)
                    .is_some_and(|alias| alias != BrowserAlias::Firefox) =>
        {
            Ok(BrowserBackend::WindowsBridge(preference))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn find_native_browser(preference: Option<&OsStr>) -> Result<PathBuf> {
    if let Some(preference) = preference {
        if let Some(alias) = BrowserAlias::parse(preference) {
            let Some(alias) = alias.native_variant() else {
                return Err(Error::usage(format!(
                    "--browser {} selects a Windows browser and can only be used on Windows or WSL",
                    preference.to_string_lossy()
                )));
            };
            return find_native_browser_alias(alias).ok_or_else(|| {
                Error::usage(format!(
                    "--browser {} was requested, but no matching browser is installed; use chrome, edge, chromium, firefox, windows-chrome, windows-edge, or an executable path",
                    preference.to_string_lossy()
                ))
            });
        }
        return resolve_program(Path::new(preference)).ok_or_else(|| {
            Error::usage(format!(
                "--browser does not identify an executable or friendly browser name: {}",
                Path::new(preference).display()
            ))
        });
    }

    default_browser_alias()
        .and_then(find_native_browser_alias)
        .or_else(|| find_native_browser_alias(BrowserAlias::Auto))
        .ok_or_else(|| {
            Error::usage(
                "browser sign-in needs Chrome, Edge, Chromium, or Firefox; install one or set --browser (or SPLUNK_BROWSER) to chrome, edge, chromium, firefox, or an executable path",
            )
        })
}

#[cfg(target_os = "linux")]
fn default_browser_alias() -> Option<BrowserAlias> {
    command_output("xdg-settings", &["get", "default-web-browser"])
        .and_then(|desktop_id| default_browser_from_desktop_id(&desktop_id))
}

#[cfg(target_os = "macos")]
fn default_browser_alias() -> Option<BrowserAlias> {
    command_output(
        "defaults",
        &[
            "read",
            "com.apple.LaunchServices/com.apple.launchservices.secure",
            "LSHandlers",
        ],
    )
    .and_then(|handlers| default_browser_from_launch_services(&handlers))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn default_browser_alias() -> Option<BrowserAlias> {
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Map an XDG desktop entry such as `firefox_firefox.desktop` to a browser.
#[cfg(any(target_os = "linux", test))]
fn default_browser_from_desktop_id(desktop_id: &str) -> Option<BrowserAlias> {
    let desktop_id = desktop_id.trim().to_ascii_lowercase();
    if desktop_id.contains("firefox") {
        Some(BrowserAlias::Firefox)
    } else if desktop_id.contains("microsoft-edge") || desktop_id.contains("msedge") {
        Some(BrowserAlias::Edge)
    } else if desktop_id.contains("chromium") {
        Some(BrowserAlias::Chromium)
    } else if desktop_id.contains("google-chrome") {
        Some(BrowserAlias::Chrome)
    } else {
        None
    }
}

/// Find the `https` handler in the LaunchServices `LSHandlers` plist dump.
#[cfg(any(target_os = "macos", test))]
fn default_browser_from_launch_services(handlers: &str) -> Option<BrowserAlias> {
    let mut depth = 0_usize;
    let mut handles_https = false;
    let mut bundle_id = None;
    for line in handlers.lines().map(str::trim) {
        if depth == 2
            && let Some((key, value)) = line.strip_suffix(';').and_then(|line| line.split_once('='))
        {
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "LSHandlerURLScheme" => handles_https = value.eq_ignore_ascii_case("https"),
                "LSHandlerRoleAll" => bundle_id = Some(value.to_ascii_lowercase()),
                _ => {}
            }
        }
        let closes = line.matches(['}', ')']).count();
        depth = (depth + line.matches(['{', '(']).count()).saturating_sub(closes);
        if depth == 1 && closes > 0 {
            if handles_https {
                return match bundle_id.as_deref()? {
                    "com.google.chrome" => Some(BrowserAlias::Chrome),
                    "com.microsoft.edgemac" => Some(BrowserAlias::Edge),
                    "org.chromium.chromium" => Some(BrowserAlias::Chromium),
                    "org.mozilla.firefox" => Some(BrowserAlias::Firefox),
                    _ => None,
                };
            }
            handles_https = false;
            bundle_id = None;
        }
    }
    None
}

fn find_native_browser_alias(alias: BrowserAlias) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let absolute = [
        (
            BrowserAlias::Chrome,
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ),
        (
            BrowserAlias::Edge,
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ),
        (
            BrowserAlias::Chromium,
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ),
        (
            BrowserAlias::Firefox,
            "/Applications/Firefox.app/Contents/MacOS/firefox",
        ),
    ];
    #[cfg(not(target_os = "macos"))]
    let absolute: [(BrowserAlias, &str); 0] = [];
    for (kind, candidate) in absolute {
        if (matches!(alias, BrowserAlias::Auto) || alias == kind)
            && let Some(path) = resolve_program(Path::new(candidate))
        {
            return Some(path);
        }
    }

    let candidates: &[&str] = match alias {
        BrowserAlias::Auto => &[
            "google-chrome",
            "google-chrome-stable",
            "microsoft-edge",
            "microsoft-edge-stable",
            "chromium",
            "chromium-browser",
            "firefox",
            "firefox-esr",
        ],
        BrowserAlias::Chrome => &["google-chrome", "google-chrome-stable", "chrome"],
        BrowserAlias::Edge => &["microsoft-edge", "microsoft-edge-stable", "msedge"],
        BrowserAlias::Chromium => &["chromium", "chromium-browser"],
        BrowserAlias::Firefox => &["firefox", "firefox-esr"],
        BrowserAlias::WindowsChrome | BrowserAlias::WindowsEdge | BrowserAlias::WindowsChromium => {
            return None;
        }
    };
    candidates.iter().find_map(find_in_path)
}

fn resolve_program(candidate: &Path) -> Option<PathBuf> {
    if candidate.components().count() > 1 {
        candidate.is_file().then(|| candidate.to_path_buf())
    } else {
        find_in_path(candidate.as_os_str())
    }
}

pub(super) fn is_wsl() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WSL_INTEROP").is_some()
            || std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .is_ok_and(|value| value.to_ascii_lowercase().contains("microsoft")))
}

fn looks_like_windows_browser_preference(preference: &OsStr) -> bool {
    if matches!(
        BrowserAlias::parse(preference),
        Some(
            BrowserAlias::WindowsChrome | BrowserAlias::WindowsEdge | BrowserAlias::WindowsChromium
        )
    ) {
        return true;
    }
    let value = preference.to_string_lossy();
    let bytes = value.as_bytes();
    value.to_ascii_lowercase().ends_with(".exe")
        || value.starts_with(r"\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use tokio_tungstenite::accept_async;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn cookies(cookies: Value) -> Value {
        json!({"result": {"cookies": cookies}})
    }

    #[test]
    fn session_key_is_scoped_to_the_splunk_host_and_web_path() {
        let document = cookies(json!([
            {"name": "splunkd_443", "value": "root-key", "domain": "analytics.example.com", "path": "/", "secure": true, "expires": -1},
            {"name": "splunkd_8000", "value": "web-key", "domain": "analytics.example.com", "path": "/splunk", "secure": true, "expires": -1},
            {"name": "splunkweb_csrf_token_8000", "value": "csrf", "domain": "analytics.example.com", "path": "/splunk", "secure": true, "expires": -1},
            {"name": "splunkd_9000", "value": "other-app", "domain": "analytics.example.com", "path": "/other", "secure": true, "expires": -1},
            {"name": "splunkd_1", "value": "must-not-leak", "domain": ".microsoftonline.com", "path": "/", "secure": true, "expires": -1},
            {"name": "splunkd_2", "value": "expired", "domain": "analytics.example.com", "path": "/splunk/en-US", "secure": true, "expires": 1}
        ]));
        assert_eq!(
            splunk_session_key(&document, "analytics.example.com", "/splunk/", true).as_deref(),
            Some("web-key")
        );
        assert_eq!(
            splunk_session_key(&document, "analytics.example.com", "/splunk/", false),
            None,
            "secure cookies must not be used for plain HTTP"
        );
    }

    #[test]
    fn session_key_waits_for_the_csrf_cookie() {
        let document = cookies(json!([
            {"name": "splunkd_443", "value": "key", "domain": "analytics.example.com", "path": "/", "secure": true, "expires": -1}
        ]));
        assert_eq!(
            splunk_session_key(&document, "analytics.example.com", "/", true),
            None
        );
    }

    #[test]
    fn unsafe_session_key_values_are_never_returned() {
        let document = cookies(json!([
            {"name": "splunkd_443", "value": "key\r\nX-Evil: yes", "domain": "analytics.example.com", "path": "/", "secure": true, "expires": -1},
            {"name": "splunkweb_csrf_token_443", "value": "csrf", "domain": "analytics.example.com", "path": "/", "secure": true, "expires": -1}
        ]));
        assert_eq!(
            splunk_session_key(&document, "analytics.example.com", "/", true),
            None
        );
    }

    #[test]
    fn private_browsing_flag_matches_the_browser() {
        assert_eq!(
            private_browsing_argument(Path::new("/usr/bin/google-chrome")),
            "--incognito"
        );
        assert_eq!(
            private_browsing_argument(Path::new("/usr/bin/chromium")),
            "--incognito"
        );
        assert_eq!(
            private_browsing_argument(Path::new(
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
            )),
            "--inprivate"
        );
    }

    #[test]
    fn friendly_browser_names_are_case_insensitive_and_platform_aware() {
        assert_eq!(
            BrowserAlias::parse(OsStr::new("chrome")),
            Some(BrowserAlias::Chrome)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("EDGE")),
            Some(BrowserAlias::Edge)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new(" Chromium ")),
            Some(BrowserAlias::Chromium)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("windows-edge")),
            Some(BrowserAlias::WindowsEdge)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("Firefox")),
            Some(BrowserAlias::Firefox)
        );
        assert_eq!(BrowserAlias::parse(OsStr::new("safari")), None);
        assert!(is_firefox(Path::new("/usr/bin/firefox")));
        assert!(is_firefox(Path::new(
            "/Applications/Firefox.app/Contents/MacOS/firefox"
        )));
        assert!(!is_firefox(Path::new("/usr/bin/google-chrome")));
        assert!(looks_like_windows_browser_preference(OsStr::new(
            "windows-chrome"
        )));
        assert!(looks_like_windows_browser_preference(OsStr::new(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        assert!(!looks_like_windows_browser_preference(OsStr::new(
            "/usr/bin/google-chrome"
        )));
    }

    #[test]
    fn wsl_prefers_a_native_linux_browser_and_falls_back_to_windows() {
        let native =
            select_wsl_browser_backend_with(None, |_| Ok(PathBuf::from("/usr/bin/chromium")))
                .unwrap();
        assert!(
            matches!(native, BrowserBackend::Native(path) if path == Path::new("/usr/bin/chromium"))
        );

        let fallback = select_wsl_browser_backend_with(Some(OsString::from("chrome")), |_| {
            Err(Error::usage("not installed in WSL"))
        })
        .unwrap();
        assert!(matches!(
            fallback,
            BrowserBackend::WindowsBridge(Some(value)) if value == OsStr::new("chrome")
        ));

        let forced_windows =
            select_wsl_browser_backend_with(Some(OsString::from("windows-edge")), |_| {
                panic!("a forced Windows alias must not probe Linux browsers")
            })
            .unwrap();
        assert!(matches!(
            forced_windows,
            BrowserBackend::WindowsBridge(Some(value)) if value == OsStr::new("windows-edge")
        ));
    }

    #[test]
    fn wsl_never_hands_a_firefox_request_to_the_windows_bridge() {
        let result = select_wsl_browser_backend_with(Some(OsString::from("firefox")), |_| {
            Err(Error::usage("firefox is not installed"))
        });
        assert!(
            matches!(result, Err(error) if error.kind == "usage" && error.message == "firefox is not installed")
        );
    }

    #[test]
    fn default_browser_is_read_from_xdg_desktop_ids() {
        for (desktop_id, expected) in [
            ("firefox.desktop\n", Some(BrowserAlias::Firefox)),
            ("firefox_firefox.desktop", Some(BrowserAlias::Firefox)),
            ("google-chrome.desktop", Some(BrowserAlias::Chrome)),
            ("microsoft-edge.desktop", Some(BrowserAlias::Edge)),
            ("chromium_chromium.desktop", Some(BrowserAlias::Chromium)),
            ("chromium-browser.desktop", Some(BrowserAlias::Chromium)),
            ("wslview.desktop", None),
            ("", None),
        ] {
            assert_eq!(
                default_browser_from_desktop_id(desktop_id),
                expected,
                "{desktop_id}"
            );
        }
    }

    #[test]
    fn default_browser_is_read_from_the_launch_services_https_handler() {
        let handlers = r#"(
        {
        LSHandlerContentType = "public.html";
        LSHandlerRoleAll = "com.apple.safari";
    },
        {
        LSHandlerPreferredVersions =         {
            LSHandlerRoleAll = "-";
        };
        LSHandlerRoleAll = "org.mozilla.firefox";
        LSHandlerURLScheme = https;
    },
        {
        LSHandlerRoleAll = "com.google.chrome";
        LSHandlerURLScheme = http;
    }
)"#;
        assert_eq!(
            default_browser_from_launch_services(handlers),
            Some(BrowserAlias::Firefox)
        );
        assert_eq!(
            default_browser_from_launch_services(
                &handlers.replace("org.mozilla.firefox", "com.microsoft.edgemac")
            ),
            Some(BrowserAlias::Edge)
        );
        assert_eq!(
            default_browser_from_launch_services(
                &handlers.replace("org.mozilla.firefox", "com.apple.safari")
            ),
            None
        );
        assert_eq!(default_browser_from_launch_services(""), None);
    }

    #[test]
    fn bidi_cookies_are_mapped_to_the_cdp_cookie_shape() {
        let response = json!({"type": "success", "id": 3, "result": {"cookies": [
            {"name": "splunkd_443", "value": {"type": "string", "value": "bidi-key"}, "domain": "analytics.example.com", "path": "/", "secure": true, "httpOnly": true, "size": 20},
            {"name": "splunkweb_csrf_token_443", "value": {"type": "string", "value": "csrf"}, "domain": "analytics.example.com", "path": "/", "secure": true},
            {"name": "splunkd_8000", "value": {"type": "string", "value": "old"}, "domain": "analytics.example.com", "path": "/splunk", "secure": true, "expiry": 1},
            {"name": "splunkd_9000", "value": {"type": "base64", "value": "AAE="}, "domain": "analytics.example.com", "path": "/splunk", "secure": true},
            {"name": "idp", "value": {"type": "string", "value": "must-not-leak"}, "domain": "login.microsoftonline.com", "path": "/", "secure": true}
        ]}});
        let document = bidi_cookie_document(&response);
        assert_eq!(
            document.pointer("/result/cookies/0/expires"),
            Some(&json!(-1))
        );
        assert_eq!(
            splunk_session_key(&document, "analytics.example.com", "/splunk/", true).as_deref(),
            Some("bidi-key")
        );
        assert_eq!(
            splunk_browsing_context(
                &json!({"result": {"contexts": [
                    {"context": "blank", "url": "about:blank", "children": []},
                    {"context": "splunk", "url": "https://Analytics.example.com/splunk/en-US/app/search", "children": []}
                ]}}),
                "analytics.example.com"
            )
            .as_deref(),
            Some("splunk")
        );
    }

    fn mock_settings(server: &MockServer) -> Settings {
        Settings {
            url: crate::config::validate_url(&server.uri()).unwrap(),
            web_url: reqwest::Url::parse(&format!(
                "http://127.0.0.1:{}/splunk/",
                server.address().port()
            ))
            .unwrap(),
            app: "search".into(),
            owner: "nobody".into(),
            timeout: 5,
            ca_cert: None,
            insecure: false,
            allow_http: false,
        }
    }

    async fn mock_current_context(key: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/services/authentication/current-context"))
            .and(header("authorization", format!("Splunk {key}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "entry": [{"content": {"username": "jane"}}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn cdp_session_is_validated_before_returning() {
        let server = mock_current_context("validated-key").await;
        let settings = mock_settings(&server);
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let port = server.address().port();
        let cdp = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(request) = socket.next().await {
                let request = request.unwrap();
                let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "Network.getCookies" => {
                        assert_eq!(request["sessionId"], "attached-page");
                        assert_eq!(
                            request["params"]["urls"][0],
                            format!("http://127.0.0.1:{port}/splunk/")
                        );
                        json!({"cookies": [
                            {"name": "splunkd_8000", "value": "validated-key", "domain": "127.0.0.1", "path": "/splunk", "secure": false, "expires": -1},
                            {"name": "splunkweb_csrf_token_8000", "value": "csrf", "domain": "127.0.0.1", "path": "/splunk", "secure": false, "expires": -1}
                        ]})
                    }
                    "Target.getTargets" => json!({"targetInfos": [{
                        "type": "page",
                        "url": format!("http://127.0.0.1:{port}/splunk/en-US/app/search"),
                        "targetId": "splunk-page"
                    }]}),
                    "Target.attachToTarget" => json!({"sessionId": "attached-page"}),
                    "Target.detachFromTarget" => json!({}),
                    method => panic!("unexpected CDP method: {method}"),
                };
                socket
                    .send(Message::Text(
                        json!({"id": request["id"], "result": result})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                if request["method"] == "Target.detachFromTarget" {
                    break;
                }
            }
        });

        let mut events = Vec::new();
        let mut callback = |progress| events.push(progress);
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let mut probe = CdpProbe {
            channel: Channel::Socket(Box::new(socket)),
            id: 0,
        };
        let key = wait_for_browser_session(&mut probe, &settings, None, &mut progress)
            .await
            .unwrap();
        drop(progress);
        assert_eq!(key, "validated-key");
        assert_eq!(
            events,
            vec![
                BrowserProgress::WaitingForSplunkPage,
                BrowserProgress::SplunkPageDetected,
                BrowserProgress::ReadingSessionCookies,
                BrowserProgress::SessionCookiesDetected,
                BrowserProgress::ValidatingSession,
                BrowserProgress::SessionValidated,
            ]
        );
        cdp.await.unwrap();
    }

    #[tokio::test]
    async fn bidi_session_is_validated_and_the_browser_is_closed() {
        let server = mock_current_context("bidi-key").await;
        let settings = mock_settings(&server);
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let port = server.address().port();
        let bidi = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let mut methods = Vec::new();
            while let Some(request) = socket.next().await {
                let request = request.unwrap();
                let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
                let method = request["method"].as_str().unwrap().to_string();
                let result = match method.as_str() {
                    "session.new" => json!({"sessionId": "bidi", "capabilities": {}}),
                    "browsingContext.getTree" => json!({"contexts": [{
                        "context": "splunk-context",
                        "url": format!("http://127.0.0.1:{port}/splunk/en-US/"),
                        "children": []
                    }]}),
                    "storage.getCookies" => {
                        assert_eq!(
                            request["params"]["partition"],
                            json!({"type": "context", "context": "splunk-context"})
                        );
                        json!({"cookies": [
                            {"name": "splunkd_8000", "value": {"type": "string", "value": "bidi-key"}, "domain": "127.0.0.1", "path": "/", "secure": false},
                            {"name": "splunkweb_csrf_token_8000", "value": {"type": "string", "value": "csrf"}, "domain": "127.0.0.1", "path": "/", "secure": false}
                        ], "partitionKey": {}})
                    }
                    "browser.close" => json!({}),
                    method => panic!("unexpected BiDi method: {method}"),
                };
                socket
                    .send(Message::Text(
                        json!({"type": "success", "id": request["id"], "result": result})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                methods.push(method);
                if methods.last().map(String::as_str) == Some("browser.close") {
                    break;
                }
            }
            methods
        });

        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let mut probe = BidiProbe::start(socket).await.unwrap();
        let mut callback = |_| {};
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let key = wait_for_browser_session(&mut probe, &settings, None, &mut progress)
            .await
            .unwrap();
        probe.close().await;
        assert_eq!(key, "bidi-key");
        assert_eq!(
            bidi.await.unwrap(),
            [
                "session.new",
                "browsingContext.getTree",
                "storage.getCookies",
                "browser.close"
            ]
        );
    }

    #[tokio::test]
    async fn outdated_bidi_browsers_get_an_actionable_error() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let request = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            let reply = json!({
                "type": "error",
                "id": request["id"],
                "error": "unknown command",
                "message": "session.new"
            });
            socket
                .send(Message::Text(reply.to_string().into()))
                .await
                .unwrap();
        });

        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let Err(error) = BidiProbe::start(socket).await else {
            panic!("an unknown command must be rejected");
        };
        let message = error.message;
        assert!(
            message.contains("does not support `session.new`"),
            "{message}"
        );
        assert!(message.contains("update the browser"), "{message}");
    }
}
