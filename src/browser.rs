use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    Error, Result,
    client::{Client, Credentials},
    config::Settings,
};

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

#[cfg(unix)]
mod native;
#[cfg(unix)]
use native::{find_native_browser, is_wsl, native_browser_session, select_wsl_browser_backend};

/// A secret-free milestone reached during browser-session sign-in.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BrowserProgress {
    StartingPrivateBrowser,
    PrivateBrowserOpened,
    WaitingForBrowserChannel,
    BrowserChannelReady,
    WaitingForSplunkPage,
    SplunkPageDetected,
    ReadingSessionCookies,
    SessionCookiesDetected,
    ValidatingSession,
    ValidationResponse(u16),
    SessionValidated,
}

impl BrowserProgress {
    /// Human-readable text that never contains browser or Splunk secrets.
    pub fn message(self) -> String {
        match self {
            Self::StartingPrivateBrowser => "starting a private browser".into(),
            Self::PrivateBrowserOpened => "private browser opened".into(),
            Self::WaitingForBrowserChannel => {
                "waiting for the private browser sign-in channel".into()
            }
            Self::BrowserChannelReady => "browser sign-in channel is ready".into(),
            Self::WaitingForSplunkPage => "waiting for an authenticated Splunk page".into(),
            Self::SplunkPageDetected => "authenticated Splunk page detected".into(),
            Self::ReadingSessionCookies => "checking Splunk-scoped session cookies".into(),
            Self::SessionCookiesDetected => "Splunk session cookies detected".into(),
            Self::ValidatingSession => {
                "validating the session with the Splunk management API".into()
            }
            Self::ValidationResponse(status) => {
                format!("management API validation returned HTTP {status}; continuing to wait")
            }
            Self::SessionValidated => "Splunk browser session validated".into(),
        }
    }
}

struct ProgressReporter<'a> {
    callback: &'a mut dyn FnMut(BrowserProgress),
    reported: HashSet<BrowserProgress>,
}

impl ProgressReporter<'_> {
    fn report(&mut self, progress: BrowserProgress) {
        if self.reported.insert(progress) {
            (self.callback)(progress);
        }
    }
}

/// Sign in through an isolated browser profile and return the Splunk session
/// key, validated against the management API.
pub async fn browser_login(
    settings: &Settings,
    preference: Option<OsString>,
    mut callback: impl FnMut(BrowserProgress),
) -> Result<String> {
    let mut progress = ProgressReporter {
        callback: &mut callback,
        reported: HashSet::new(),
    };
    let operation = async {
        match select_browser_backend(preference)? {
            #[cfg(unix)]
            BrowserBackend::Native(browser) => {
                native_browser_session(settings, browser, &mut progress).await
            }
            BrowserBackend::WindowsBridge(browser) => {
                let key = windows_browser_session(
                    settings.web_url.as_str(),
                    browser.as_deref(),
                    &mut progress,
                )
                .await?;
                progress.report(BrowserProgress::ValidatingSession);
                validate_session(settings, &key).await?;
                progress.report(BrowserProgress::SessionValidated);
                Ok(key)
            }
        }
    };
    tokio::time::timeout(LOGIN_TIMEOUT, operation)
        .await
        .map_err(|_| {
            Error::new("timeout", "Browser sign-in timed out after five minutes")
                .hint("Run auth login again to open a fresh private browser")
        })?
}

/// Confirm that the management API accepts the session key.
async fn validate_session(settings: &Settings, key: &str) -> Result<()> {
    Client::new(settings.clone(), Credentials::Session(key.into()))?
        .request(
            Method::GET,
            false,
            &["authentication", "current-context"],
            &[],
        )
        .await
        .map(drop)
}

#[derive(serde::Deserialize)]
struct BrowserSession {
    session_key: String,
}

enum BrowserBackend {
    #[cfg(unix)]
    Native(PathBuf),
    WindowsBridge(Option<OsString>),
}

pub(crate) fn browser_available(preference: Option<OsString>) -> bool {
    match select_browser_backend(preference) {
        #[cfg(unix)]
        Ok(BrowserBackend::Native(_)) => {
            !cfg!(target_os = "linux")
                || std::env::var_os("DISPLAY").is_some_and(|display| !display.is_empty())
                || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|display| !display.is_empty())
        }
        Ok(BrowserBackend::WindowsBridge(_)) => powershell_program().is_some(),
        Err(_) => false,
    }
}

/// Native Windows signs in through the PowerShell bridge only.
#[cfg(not(unix))]
fn select_browser_backend(preference: Option<OsString>) -> Result<BrowserBackend> {
    Ok(BrowserBackend::WindowsBridge(preference))
}

#[cfg(unix)]
fn select_browser_backend(preference: Option<OsString>) -> Result<BrowserBackend> {
    if !is_wsl() {
        return find_native_browser(preference.as_deref()).map(BrowserBackend::Native);
    }
    select_wsl_browser_backend(preference)
}

fn find_in_path(candidate: impl AsRef<OsStr>) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|path| path.join(candidate.as_ref()))
            .find(|path| path.is_file())
    })
}

fn powershell_program() -> Option<PathBuf> {
    ["powershell.exe", "pwsh.exe"]
        .into_iter()
        .find_map(find_in_path)
}

async fn windows_browser_session(
    web_url: &str,
    browser_override: Option<&OsStr>,
    progress: &mut ProgressReporter<'_>,
) -> Result<String> {
    let powershell = powershell_program().ok_or_else(|| {
            Error::usage(
                "WSL browser sign-in needs Windows PowerShell interop; ensure powershell.exe is available on PATH",
            )
        })?;
    let bridge = render_windows_bridge(web_url, browser_override);
    let mut child = tokio::process::Command::new(powershell)
        .args(POWERSHELL_ARGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // EOF on stdin lets the bridge run its browser/profile cleanup, including
        // when this future is cancelled or the CLI is forcibly terminated.
        .kill_on_drop(false)
        .spawn()
        .map_err(|error| Error::new("transport", format!("failed to start PowerShell: {error}")))?;
    let mut stdin = child
        .stdin
        .take()
        .expect("PowerShell stdin was configured as piped");
    let encoded = base64::engine::general_purpose::STANDARD.encode(bridge.as_bytes());
    stdin
        .write_all(format!("{encoded}\n").as_bytes())
        .await
        .map_err(|error| {
            Error::new(
                "transport",
                format!("failed to send browser bridge to PowerShell: {error}"),
            )
        })?;
    stdin.flush().await.map_err(bridge_error)?;
    let stdout = child
        .stdout
        .take()
        .expect("PowerShell stdout was configured as piped");
    let mut stderr = child
        .stderr
        .take()
        .expect("PowerShell stderr was configured as piped");
    let stderr_task = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stderr.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<_, std::io::Error>(bytes);
            }
            let keep = read.min((64 * 1024usize).saturating_sub(bytes.len()));
            bytes.extend_from_slice(&chunk[..keep]);
        }
    });
    let mut stdout = stdout;
    let mut stdout_bytes = Vec::new();
    loop {
        let mut chunk = [0_u8; 4096];
        let read = stdout.read(&mut chunk).await.map_err(bridge_error)?;
        if read == 0 {
            break;
        }
        if stdout_bytes.len() + read > 1024 * 1024 {
            return Err(bridge_error("browser response exceeds 1 MiB"));
        }
        stdout_bytes.extend_from_slice(&chunk[..read]);
        let decoded = decode_powershell_output(&stdout_bytes);
        for output_line in decoded.lines() {
            if let Some(stage) = powershell_progress(output_line) {
                progress.report(stage);
            }
        }
    }
    child.wait().await.map_err(bridge_error)?;
    let stderr = stderr_task
        .await
        .map_err(bridge_error)?
        .map_err(bridge_error)?;

    let stdout = decode_powershell_output(&stdout_bytes);
    if let Some(encoded) = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SPLUNK_RESULT:"))
    {
        return serde_json::from_str::<BrowserSession>(encoded)
            .map(|session| session.session_key)
            .map_err(|error| {
                Error::new(
                    "transport",
                    format!("browser returned invalid session data: {error}"),
                )
            });
    }
    if let Some(detail) = powershell_bridge_error(&stdout) {
        return Err(Error::new(
            "auth",
            format!("browser sign-in failed: {detail}"),
        ));
    }
    let detail = powershell_error_detail(&stderr);
    Err(Error::new(
        "auth",
        if !detail.is_empty() {
            format!("browser sign-in failed: {detail}")
        } else if stdout.lines().any(|line| line == "SPLUNK_BRIDGE_READY") {
            "browser sign-in ended before a Splunk session was returned; try again or set --browser to windows-edge or windows-chrome"
                .into()
        } else {
            "Windows PowerShell exited before starting the browser sign-in bridge; ensure WSL Windows interop is enabled and try again"
                .into()
        },
    ))
}

fn bridge_error(error: impl std::fmt::Display) -> Error {
    Error::new("transport", format!("browser bridge failed: {error}"))
}

fn powershell_progress(line: &str) -> Option<BrowserProgress> {
    let stage = line.trim().strip_prefix("SPLUNK_STAGE:")?;
    match stage {
        "starting-private-browser" => Some(BrowserProgress::StartingPrivateBrowser),
        "private-browser-opened" => Some(BrowserProgress::PrivateBrowserOpened),
        "waiting-browser-channel" => Some(BrowserProgress::WaitingForBrowserChannel),
        "browser-channel-ready" => Some(BrowserProgress::BrowserChannelReady),
        "waiting-splunk-page" => Some(BrowserProgress::WaitingForSplunkPage),
        "splunk-page-detected" => Some(BrowserProgress::SplunkPageDetected),
        "reading-session-cookies" => Some(BrowserProgress::ReadingSessionCookies),
        "session-cookies-detected" => Some(BrowserProgress::SessionCookiesDetected),
        "validating-session" => Some(BrowserProgress::ValidatingSession),
        "session-validated" => Some(BrowserProgress::SessionValidated),
        value => value
            .strip_prefix("validation-http-")
            .and_then(|status| status.parse::<u16>().ok())
            .filter(|status| (100..=599).contains(status))
            .map(BrowserProgress::ValidationResponse),
    }
}

const POWERSHELL_STDIN_BOOTSTRAP: &str = "$s = [Console]::In.ReadLine(); & ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))";
const POWERSHELL_ARGS: [&str; 7] = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
    POWERSHELL_STDIN_BOOTSTRAP,
];

fn decode_powershell_output(bytes: &[u8]) -> String {
    let has_utf16_le_bom = bytes.starts_with(&[0xff, 0xfe]);
    let looks_like_utf16_le = bytes.len() >= 4
        && bytes
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|byte| **byte == 0)
            .count()
            * 4
            >= bytes.len();
    if has_utf16_le_bom || looks_like_utf16_le {
        let start = usize::from(has_utf16_le_bom) * 2;
        let (pairs, _) = bytes[start..].as_chunks::<2>();
        let units = pairs
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn bounded_error_detail(detail: &str) -> String {
    detail.trim().chars().take(500).collect()
}

fn powershell_bridge_error(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("SPLUNK_ERROR:"))
        .map(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map(|detail| bounded_error_detail(&detail))
                .filter(|detail| !detail.is_empty())
                .unwrap_or_else(|| "the Windows browser bridge returned an unreadable error".into())
        })
}

fn powershell_error_detail(bytes: &[u8]) -> String {
    let output = decode_powershell_output(bytes);
    if !output.trim_start().starts_with("#< CLIXML") {
        return bounded_error_detail(&output);
    }

    let mut errors = Vec::new();
    let mut remaining = output.as_str();
    const ERROR_NODE: &str = "<S S=\"Error\"";
    while let Some(start) = remaining.find(ERROR_NODE) {
        remaining = &remaining[start + ERROR_NODE.len()..];
        let Some(content_start) = remaining.find('>') else {
            break;
        };
        remaining = &remaining[content_start + 1..];
        let Some(content_end) = remaining.find("</S>") else {
            break;
        };
        let error = decode_clixml_text(&remaining[..content_end]);
        if !error.trim().is_empty() {
            errors.push(error);
        }
        remaining = &remaining[content_end + 4..];
    }
    bounded_error_detail(&errors.join("\n"))
}

fn decode_clixml_text(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    let mut decoded = String::with_capacity(value.len());
    let mut index = 0;
    while index < characters.len() {
        if index + 6 < characters.len()
            && characters[index] == '_'
            && characters[index + 1] == 'x'
            && characters[index + 6] == '_'
        {
            let hex = characters[index + 2..index + 6].iter().collect::<String>();
            if let Ok(codepoint) = u32::from_str_radix(&hex, 16)
                && let Some(character) = char::from_u32(codepoint)
            {
                decoded.push(character);
                index += 7;
                continue;
            }
        }
        decoded.push(characters[index]);
        index += 1;
    }
    decoded
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn powershell_hex(value: &[u8]) -> String {
    use std::fmt::Write as _;

    value.iter().fold(
        String::with_capacity(value.len() * 2),
        |mut encoded, byte| {
            write!(encoded, "{byte:02x}").expect("writing to a string cannot fail");
            encoded
        },
    )
}

fn render_windows_bridge(web_url: &str, browser: Option<&std::ffi::OsStr>) -> String {
    WINDOWS_BROWSER_BRIDGE
        .replacen("__WEB_URL_HEX__", &powershell_hex(web_url.as_bytes()), 1)
        .replacen(
            "__BROWSER_HEX__",
            &browser
                .map(|value| powershell_hex(value.to_string_lossy().as_bytes()))
                .unwrap_or_default(),
            1,
        )
}

const WINDOWS_BROWSER_BRIDGE: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
Write-Output 'SPLUNK_BRIDGE_READY'
$script:reportedStages = @{}
$script:lifelineBuffer = New-Object byte[] 1
$script:lifeline = [Console]::OpenStandardInput().ReadAsync($script:lifelineBuffer, 0, 1)
function Assert-Lifeline {
    if ($script:lifeline.IsCompleted) { throw 'splunk-cli stopped waiting; sign-in cancelled.' }
}
function Write-Stage {
    param([string]$Stage)
    if (-not $script:reportedStages.ContainsKey($Stage)) {
        $script:reportedStages[$Stage] = $true
        Write-Output ('SPLUNK_STAGE:' + $Stage)
    }
}
function ConvertFrom-HexUtf8 {
    param([string]$Hex)
    if (-not $Hex) { return '' }
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Hex.Substring($index * 2, 2), 16)
    }
    return [Text.Encoding]::UTF8.GetString($bytes)
}
$webUrl = [Uri](ConvertFrom-HexUtf8 '__WEB_URL_HEX__')
$origin = $webUrl.GetLeftPart([UriPartial]::Authority)
$loginUrl = "$webUrl"
$browserPreference = ConvertFrom-HexUtf8 '__BROWSER_HEX__'
function Test-RemoteDebuggingBlocked {
    param([string]$Kind)
    $policySubkey = if ($Kind -eq 'edge') {
        'SOFTWARE\Policies\Microsoft\Edge'
    } elseif ($Kind -eq 'chromium') {
        'SOFTWARE\Policies\Chromium'
    } else {
        'SOFTWARE\Policies\Google\Chrome'
    }
    foreach ($registryRoot in @('HKLM:', 'HKCU:')) {
        $policy = Get-ItemProperty -LiteralPath ($registryRoot + '\' + $policySubkey) -Name 'RemoteDebuggingAllowed' -ErrorAction SilentlyContinue
        if ($policy -and $policy.PSObject.Properties['RemoteDebuggingAllowed'] -and [int]$policy.RemoteDebuggingAllowed -eq 0) {
            return $true
        }
    }
    return $false
}
function Get-DefaultBrowserKind {
    $choice = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' -Name 'ProgId' -ErrorAction SilentlyContinue
    if (-not $choice) { return $null }
    $progId = [string]$choice.ProgId
    if ($progId -match '^MSEdgeHTM') { return 'edge' }
    if ($progId -match '^ChromeHTML') { return 'chrome' }
    if ($progId -match '^Chromium') { return 'chromium' }
    return $null
}
$browser = $null
$browserKind = $null
$browserName = $null
$remoteDebuggingBlocked = $false
if ($browserPreference -and (Test-Path -LiteralPath $browserPreference)) {
    $browser = $browserPreference
    if ($browser -match '(?i)firefox') {
        throw 'Firefox browser sign-in uses WebDriver BiDi and is only supported for Firefox installed on Linux, macOS, or inside WSL. Set --browser to edge or chrome.'
    } elseif ($browser -match '(?i)edge') {
        $browserKind = 'edge'
        $browserName = 'Microsoft Edge'
    } elseif ($browser -match '(?i)chromium') {
        $browserKind = 'chromium'
        $browserName = 'Chromium'
    } else {
        $browserKind = 'chrome'
        $browserName = 'Google Chrome'
    }
    $remoteDebuggingBlocked = Test-RemoteDebuggingBlocked $browserKind
}
if (-not $browser) {
    $requestedBrowser = if ($browserPreference) { $browserPreference.Trim().ToLowerInvariant() } else { 'auto' }
    switch -Regex ($requestedBrowser) {
        '^(auto)?$' { $candidateKinds = @('edge', 'chrome', 'chromium'); break }
        '^(edge|msedge|microsoft-edge|windows-edge)$' { $candidateKinds = @('edge'); break }
        '^(chrome|google-chrome|windows-chrome)$' { $candidateKinds = @('chrome'); break }
        '^(chromium|windows-chromium)$' { $candidateKinds = @('chromium'); break }
        '^firefox$' { throw 'Firefox browser sign-in uses WebDriver BiDi and is only supported for Firefox installed on Linux, macOS, or inside WSL. Set --browser to edge or chrome.' }
        default { throw "--browser '$browserPreference' is not a Windows browser path or friendly name. Use chrome, edge, chromium, windows-chrome, or windows-edge." }
    }
    if ($candidateKinds.Count -gt 1) {
        $defaultKind = Get-DefaultBrowserKind
        if ($defaultKind) {
            $candidateKinds = @($defaultKind) + @($candidateKinds | Where-Object { $_ -ne $defaultKind })
        }
    }
    $candidates = foreach ($kind in $candidateKinds) {
        if ($kind -eq 'edge') {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
        } elseif ($kind -eq 'chrome') {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
        } else {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
        }
    }
    # Auto mode moves past browsers whose remote debugging is disabled by policy.
    foreach ($candidate in @($candidates | Where-Object { $_.Path -and (Test-Path -LiteralPath $_.Path) })) {
        if (Test-RemoteDebuggingBlocked $candidate.Kind) {
            if (-not $remoteDebuggingBlocked) { $browserName = $candidate.Name }
            $remoteDebuggingBlocked = $true
            continue
        }
        $browser = $candidate.Path
        $browserKind = $candidate.Kind
        $browserName = $candidate.Name
        $remoteDebuggingBlocked = $false
        break
    }
}
if ($remoteDebuggingBlocked) {
    throw "$browserName browser sign-in is blocked by the managed RemoteDebuggingAllowed policy. Install Chrome, Edge, Chromium, or Firefox inside WSL, or set --browser to another installed browser."
}
if (-not $browser) { throw 'Chrome, Edge, or Chromium was not found on Windows. Set --browser to chrome, edge, chromium, or a Windows executable path.' }

$profile = Join-Path $env:TEMP ("splunk-cli-browser-" + [Guid]::NewGuid().ToString('N'))
$process = $null
$socket = $null
$bridgeExitCode = 0
$requestId = 0
function Invoke-CdpCommand {
    param($Socket, [ref]$RequestId, [string]$Method, $Params, [string]$SessionId)
    $RequestId.Value++
    $requestObject = @{ id = $RequestId.Value; method = $Method; params = $Params }
    if ($SessionId) { $requestObject.sessionId = $SessionId }
    $request = $requestObject | ConvertTo-Json -Compress -Depth 6
    $requestBytes = [Text.Encoding]::UTF8.GetBytes($request)
    $timeout = [Threading.CancellationTokenSource]::new(5000)
    try {
        $Socket.SendAsync([ArraySegment[byte]]::new($requestBytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, $timeout.Token).GetAwaiter().GetResult()
        while ($true) {
            $stream = [IO.MemoryStream]::new()
            try {
                do {
                    $buffer = New-Object byte[] 65536
                    $result = $Socket.ReceiveAsync([ArraySegment[byte]]::new($buffer), $timeout.Token).GetAwaiter().GetResult()
                    if ($result.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw 'The private browser sign-in channel closed.' }
                    if ($stream.Length + $result.Count -gt 1048576) { throw 'The private browser response exceeded 1 MiB.' }
                    $stream.Write($buffer, 0, $result.Count)
                } while (-not $result.EndOfMessage)
                $candidate = [Text.Encoding]::UTF8.GetString($stream.ToArray()) | ConvertFrom-Json
            } finally { $stream.Dispose() }
            if ($candidate.id -eq $RequestId.Value) {
                if ($candidate.error) { throw "Browser rejected ${Method}: $($candidate.error.message)" }
                return $candidate
            }
        }
    } finally { $timeout.Dispose() }
}
try {
    $portProbe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try {
        $portProbe.Start()
        $debugPort = ([Net.IPEndPoint]$portProbe.LocalEndpoint).Port
    } finally {
        $portProbe.Stop()
    }
    $quotedProfile = '"' + $profile + '"'
    $quotedUrl = '"' + $loginUrl + '"'
    $privateMode = if ($browserKind -eq 'edge') { '--inprivate' } else { '--incognito' }
    $arguments = "--remote-debugging-port=$debugPort --remote-debugging-address=127.0.0.1 --user-data-dir=$quotedProfile --no-first-run --no-default-browser-check --disable-sync $privateMode --new-window $quotedUrl"
    Write-Stage 'starting-private-browser'
    $process = Start-Process -FilePath $browser -ArgumentList $arguments -PassThru
    Write-Stage 'private-browser-opened'
    Write-Stage 'waiting-browser-channel'
    $channelDeadline = [DateTime]::UtcNow.AddSeconds(20)
    $version = $null
    while (-not $version -and [DateTime]::UtcNow -lt $channelDeadline) {
        Assert-Lifeline
        if ($process.HasExited) { throw "Browser closed before sign-in completed ($($process.ExitCode))." }
        try {
            # The DevTools endpoint is on loopback and must never go through a
            # configured proxy: PowerShell 7 sends even 127.0.0.1 to HTTP_PROXY.
            $request = [Net.WebRequest]::Create("http://127.0.0.1:$debugPort/json/version")
            $request.Proxy = $null
            $request.Timeout = 2000
            $response = $request.GetResponse()
            try {
                $reader = [IO.StreamReader]::new($response.GetResponseStream())
                $version = $reader.ReadToEnd() | ConvertFrom-Json
            } finally { $response.Dispose() }
        } catch {}
        if (-not $version) { Start-Sleep -Milliseconds 200 }
    }
    if (-not $version.webSocketDebuggerUrl) {
        throw 'The private browser opened, but its localhost sign-in channel did not become available within 20 seconds. Edge or Chrome may have ignored its isolated debugging options, or an enterprise browser policy may block browser automation. Set --browser to the other Windows browser and retry; progress milestones on stderr identify the failing stage.'
    }

    Write-Stage 'browser-channel-ready'
    $socket = [Net.WebSockets.ClientWebSocket]::new()
    $socket.Options.Proxy = $null
    $connectTimeout = [Threading.CancellationTokenSource]::new(5000)
    try { $socket.ConnectAsync([Uri]$version.webSocketDebuggerUrl, $connectTimeout.Token).GetAwaiter().GetResult() }
    finally { $connectTimeout.Dispose() }
    $deadline = [DateTime]::UtcNow.AddMinutes(5)
    $lastStage = 'the authenticated Splunk page'
    Write-Stage 'waiting-splunk-page'
    while ([DateTime]::UtcNow -lt $deadline) {
        Assert-Lifeline
        if ($process.HasExited) { throw "Browser closed before sign-in completed ($($process.ExitCode))." }
        $targets = Invoke-CdpCommand $socket ([ref]$requestId) 'Target.getTargets' @{} $null
        $target = $targets.result.targetInfos | Where-Object {
            $_.type -eq 'page' -and ($_.url -eq $origin -or $_.url.StartsWith($origin + '/'))
        } | Select-Object -First 1
        if (-not $target) {
            Start-Sleep -Milliseconds 750
            continue
        }
        Write-Stage 'splunk-page-detected'
        $lastStage = 'Splunk session cookies'
        Write-Stage 'reading-session-cookies'
        $attached = Invoke-CdpCommand $socket ([ref]$requestId) 'Target.attachToTarget' @{ targetId = $target.targetId; flatten = $true } $null
        $sessionId = $attached.result.sessionId
        try {
            $document = Invoke-CdpCommand $socket ([ref]$requestId) 'Network.getCookies' @{ urls = @("$webUrl", "$origin/") } $sessionId
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $cookies = @($document.result.cookies | Where-Object {
                $nameIsSafe = $_.name -and $_.name -notmatch '[;=\r\n]'
                $valueIsSafe = $_.value -notmatch '[;\r\n]'
                $domain = $_.domain.TrimStart('.').ToLowerInvariant()
                $hostMatches = $webUrl.Host.ToLowerInvariant() -eq $domain -or $webUrl.Host.ToLowerInvariant().EndsWith('.' + $domain)
                $cookiePath = if ($_.path) { $_.path } else { '/' }
                $pathMatches = $webUrl.AbsolutePath.StartsWith($cookiePath)
                $notExpired = $_.expires -le 0 -or $_.expires -gt $now
                $nameIsSafe -and $valueIsSafe -and $hostMatches -and $pathMatches -and $notExpired -and (-not $_.secure -or $webUrl.Scheme -eq 'https')
            } | Sort-Object { $_.path.Length } -Descending)
            $key = $cookies | Where-Object { $_.name.StartsWith('splunkd_') -and $_.value } | Select-Object -First 1
            $csrf = $cookies | Where-Object { $_.name.StartsWith('splunkweb_csrf_token_') } | Select-Object -First 1
            if ($key -and $csrf) {
                Write-Stage 'session-cookies-detected'
                $session = @{ session_key = $key.value }
                Write-Output ('SPLUNK_RESULT:' + ($session | ConvertTo-Json -Compress))
                exit 0
            }
        } finally {
            if ($sessionId) { try { Invoke-CdpCommand $socket ([ref]$requestId) 'Target.detachFromTarget' @{ sessionId = $sessionId } $null | Out-Null } catch {} }
        }
        Start-Sleep -Milliseconds 750
    }
    throw "Browser sign-in timed out after five minutes while waiting for $lastStage; no credential was stored."
} catch {
    $message = $_.Exception.Message
    if (-not $message) { $message = [string]$_ }
    $errorBytes = [Text.Encoding]::UTF8.GetBytes($message)
    Write-Output ('SPLUNK_ERROR:' + [Convert]::ToBase64String($errorBytes))
    $bridgeExitCode = 1
} finally {
    if ($socket) {
        try { Invoke-CdpCommand $socket ([ref]$requestId) 'Browser.close' @{} $null | Out-Null } catch {}
        try { $socket.Dispose() } catch {}
    }
    if ($process -and -not $process.HasExited) {
        try { & "$env:SystemRoot\System32\taskkill.exe" /PID $process.Id /T /F 2>$null | Out-Null } catch {}
        try { $process.WaitForExit(1000) | Out-Null } catch {}
    }
    for ($cleanupAttempt = 0; $cleanupAttempt -lt 10 -and (Test-Path -LiteralPath $profile); $cleanupAttempt++) {
        try { Remove-Item -LiteralPath $profile -Recurse -Force } catch { Start-Sleep -Milliseconds 300 }
    }
}
if ($bridgeExitCode -ne 0) { exit $bridgeExitCode }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_bridge_uses_an_isolated_profile_and_splunk_scope() {
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--user-data-dir="));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--remote-debugging-port=$debugPort"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("[Net.IPAddress]::Loopback, 0"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("AddSeconds(20)"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("AddMinutes(5)"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("DevToolsActivePort"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--inprivate"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--incognito"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("$ProgressPreference = 'SilentlyContinue'"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SPLUNK_STAGE:"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SPLUNK_ERROR:"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SPLUNK_RESULT:"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("Network.getCookies"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("splunkd_"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("splunkweb_csrf_token_"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("$webUrl.Host"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("__WEB_URL_HEX__"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("X-UserToken"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("-WebSession"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("SERVICENOW"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("login.microsoftonline.com"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("RemoteDebuggingAllowed"));
        let policy_check = WINDOWS_BROWSER_BRIDGE
            .find("$remoteDebuggingBlocked")
            .unwrap();
        let browser_start = WINDOWS_BROWSER_BRIDGE.find("Start-Process").unwrap();
        assert!(policy_check < browser_start);
        assert_eq!(
            powershell_hex(b"https://analytics.example.com/"),
            "68747470733a2f2f616e616c79746963732e6578616d706c652e636f6d2f"
        );
        let rendered = render_windows_bridge("https://analytics.example.com/", None);
        assert!(!rendered.contains("__WEB_URL_HEX__"));
        assert!(!rendered.contains("__BROWSER_HEX__"));
    }

    #[test]
    fn powershell_bridge_prefers_the_default_browser_and_skips_blocked_ones() {
        assert!(WINDOWS_BROWSER_BRIDGE.contains("UrlAssociations\\https\\UserChoice"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^MSEdgeHTM'"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^ChromeHTML'"));
        let skip = WINDOWS_BROWSER_BRIDGE
            .find("if (Test-RemoteDebuggingBlocked $candidate.Kind)")
            .unwrap();
        let next = WINDOWS_BROWSER_BRIDGE[skip..].find("continue").unwrap();
        assert!(next < WINDOWS_BROWSER_BRIDGE[skip..].find("break").unwrap());
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^firefox$'"));
    }

    #[test]
    fn powershell_bridge_is_sent_over_stdin_instead_of_the_command_line() {
        assert_eq!(
            POWERSHELL_STDIN_BOOTSTRAP,
            "$s = [Console]::In.ReadLine(); & ([ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))))"
        );
        assert!(!POWERSHELL_STDIN_BOOTSTRAP.contains("WINDOWS_BROWSER_BRIDGE"));
        assert!(!POWERSHELL_STDIN_BOOTSTRAP.contains("EncodedCommand"));
        assert!(POWERSHELL_ARGS.iter().all(|argument| argument.len() < 256));
        let bridge = render_windows_bridge("https://analytics.example.com/", None);
        assert!(
            POWERSHELL_ARGS
                .iter()
                .all(|argument| !argument.contains(&bridge))
        );
    }

    #[test]
    fn powershell_output_accepts_utf8_and_utf16_le() {
        let output = "SPLUNK_RESULT:{\"session_key\":\"safe\"}\r\n";
        let utf16 = output
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(decode_powershell_output(output.as_bytes()), output);
        assert_eq!(decode_powershell_output(&utf16), output);
    }

    #[test]
    fn powershell_progress_accepts_only_allowlisted_secret_free_stages() {
        assert_eq!(
            powershell_progress("SPLUNK_STAGE:waiting-splunk-page"),
            Some(BrowserProgress::WaitingForSplunkPage)
        );
        assert_eq!(
            powershell_progress("SPLUNK_STAGE:validation-http-401"),
            Some(BrowserProgress::ValidationResponse(401))
        );
        assert_eq!(
            powershell_progress("SPLUNK_STAGE:validation-http-999"),
            None
        );
        assert_eq!(powershell_progress("SPLUNK_STAGE:secret-value"), None);
        assert_eq!(
            powershell_progress("SPLUNK_RESULT:{\"session_key\":\"secret\"}"),
            None
        );
    }

    #[test]
    fn progress_reporter_emits_each_milestone_once() {
        let mut events = Vec::new();
        let mut callback = |progress| events.push(progress);
        let mut reporter = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        reporter.report(BrowserProgress::ReadingSessionCookies);
        reporter.report(BrowserProgress::ReadingSessionCookies);
        reporter.report(BrowserProgress::ValidationResponse(401));
        reporter.report(BrowserProgress::ValidationResponse(401));
        drop(reporter);
        assert_eq!(
            events,
            vec![
                BrowserProgress::ReadingSessionCookies,
                BrowserProgress::ValidationResponse(401)
            ]
        );
    }

    #[test]
    fn powershell_progress_clixml_is_not_presented_as_an_error() {
        let progress = br#"#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress"><MS><PR N="Record"><AV>Preparing modules for first use.</AV></PR></MS></Obj></Objs>"#;
        assert_eq!(powershell_error_detail(progress), "");
    }

    #[test]
    fn powershell_bridge_error_protocol_preserves_plain_text() {
        use base64::engine::general_purpose::STANDARD;

        let encoded =
            STANDARD.encode("Browser sign-in timed out while waiting for Splunk session cookies.");
        assert_eq!(
            powershell_bridge_error(&format!(
                "SPLUNK_BRIDGE_READY\r\nSPLUNK_ERROR:{encoded}\r\n"
            ))
            .as_deref(),
            Some("Browser sign-in timed out while waiting for Splunk session cookies.")
        );
    }

    #[test]
    fn powershell_clixml_errors_are_rendered_as_plain_text() {
        let error = br#"#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">Browser rejected &quot;Target.getTargets&quot;._x000D__x000A_</S></Objs>"#;
        assert_eq!(
            powershell_error_detail(error),
            "Browser rejected \"Target.getTargets\"."
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn stdin_powershell_command_executes_and_returns_output() {
        use std::io::Write as _;

        let powershell = find_in_path("powershell.exe").expect("powershell.exe on Windows");
        let mut child = std::process::Command::new(powershell)
            .args(POWERSHELL_ARGS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(
                format!(
                    "{}\n",
                    base64::engine::general_purpose::STANDARD
                        .encode(b"Write-Output 'SPLUNK_BRIDGE_READY'")
                )
                .as_bytes(),
            )
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            decode_powershell_output(&output.stderr)
        );
        assert_eq!(
            decode_powershell_output(&output.stdout).trim(),
            "SPLUNK_BRIDGE_READY"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn powershell_bridge_has_valid_windows_powershell_syntax() {
        use std::io::Write as _;

        let powershell = find_in_path("powershell.exe").expect("powershell.exe on Windows");
        let parser = r#"$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$tokens, [ref]$errors); if ($errors.Count) { $errors | ForEach-Object { [Console]::Error.WriteLine($_.Message) }; exit 1 }"#;
        let mut child = std::process::Command::new(powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                parser,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(render_windows_bridge("https://analytics.example.com/", None).as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
