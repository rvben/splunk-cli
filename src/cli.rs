use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{io::IsTerminal, path::PathBuf};

/// Use one command tree for parsing, help, completion and the machine contract.
pub fn command() -> clap::Command {
    use clap::CommandFactory;
    fn examples(mut command: clap::Command, prefix: &str) -> clap::Command {
        let name = format!("{prefix}{}", command.get_name());
        let suffix = match name.as_str() {
            "splunk-cli search" | "splunk-cli jobs create" | "splunk-cli search check" => {
                " 'index=main error | stats count by host'"
            }
            "splunk-cli jobs export" => {
                " JOB_ID --stream --output-file results.jsonl --page-size 1000"
            }
            "splunk-cli jobs results" => " JOB_ID --limit 100 --fields _time,host,_raw",
            "splunk-cli jobs show"
            | "splunk-cli jobs logs"
            | "splunk-cli jobs wait"
            | "splunk-cli jobs watch" => " JOB_ID",
            "splunk-cli jobs cancel" | "splunk-cli jobs delete" => " JOB_ID --dry-run",
            "splunk-cli saved-searches show" => " 'Daily errors'",
            "splunk-cli saved-searches run" => " 'Daily errors' --dry-run",
            "splunk-cli indexes show" => " main",
            "splunk-cli auth login" | "splunk-cli init" => " --profile work",
            "splunk-cli auth migrate" => " --to keyring --dry-run",
            "splunk-cli config set" => " --profile work --url https://splunk.example.com:8089",
            "splunk-cli config unset" => " timeout app --dry-run",
            "splunk-cli profile use" => " work",
            "splunk-cli profile rename" => " work production --dry-run",
            "splunk-cli profile remove" => " old --dry-run",
            "splunk-cli schema" => " jobs results",
            "splunk-cli tui" => " --demo",
            "splunk-cli completions" => " zsh",
            _ => "",
        };
        if !prefix.is_empty() && (!command.has_subcommands() || name == "splunk-cli search") {
            command = command.after_help(format!("Examples:\n  {name}{suffix}\n\nUse 'splunk-cli schema {}' for the machine contract.", name.trim_start_matches("splunk-cli ")));
        }
        let child_prefix = format!("{name} ");
        command.mut_subcommands(|child| examples(child, &child_prefix))
    }
    examples(Cli::command(), "")
}

#[derive(Debug, Parser)]
#[command(
    version,
    about,
    disable_help_subcommand = true,
    name = "splunk-cli",
    after_help = "Examples:
  splunk-cli init --profile work
  splunk-cli profile use work
  splunk-cli doctor
  splunk-cli tui
  splunk-cli search 'index=main error | stats count by host' --earliest -1h
  splunk-cli search --file query.spl
  splunk-cli jobs watch JOB_ID
  splunk-cli jobs export JOB_ID --fields _time,host,_raw --output jsonl

Use 'splunk-cli COMMAND --help' for options and 'splunk-cli schema COMMAND' for the machine contract.",
    long_about = "Search and manage Splunk from the terminal.\n\nRun `splunk-cli schema` for the offline clispec contract. Secrets are read from\nSPLUNK_TOKEN, SPLUNK_SESSION_KEY, or SPLUNK_USERNAME / SPLUNK_PASSWORD, or saved\nwith `splunk-cli auth login`."
)]
pub struct Cli {
    #[command(flatten)]
    pub connection: Connection,
    /// Output format; auto selects text on a terminal and JSON when piped.
    #[arg(short = 'o', long, global = true, value_enum, default_value = "auto")]
    pub output: Format,
    /// Suppress progress messages on stderr.
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Disable color in the terminal workspace.
    #[arg(long, global = true)]
    pub no_color: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Args)]
pub struct Connection {
    /// Splunk management base URL, usually https://host:8089.
    #[arg(long, env = "SPLUNK_URL", global = true)]
    pub url: Option<String>,
    /// Splunk Web URL for browser sign-in (defaults to https on the management host).
    #[arg(long, env = "SPLUNK_WEB_URL", global = true)]
    pub web_url: Option<String>,
    /// Named connection profile.
    #[arg(long, env = "SPLUNK_PROFILE", global = true)]
    pub profile: Option<String>,
    /// Path to the UTF-8 TOML configuration file.
    #[arg(long, env = "SPLUNK_CONFIG", global = true)]
    pub config: Option<PathBuf>,
    /// Application namespace (defaults to search).
    #[arg(long, env = "SPLUNK_APP", global = true)]
    pub app: Option<String>,
    /// Owner namespace (defaults to nobody; use - to list all owners).
    #[arg(long, env = "SPLUNK_OWNER", global = true)]
    pub owner: Option<String>,
    /// HTTP request timeout in seconds (defaults to 30).
    #[arg(long, env = "SPLUNK_TIMEOUT", global = true, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout: Option<u64>,
    /// Trust an additional PEM certificate authority.
    #[arg(long, env = "SPLUNK_CA_CERT", global = true)]
    pub ca_cert: Option<PathBuf>,
    /// Disable TLS certificate verification for this invocation.
    #[arg(long, global = true)]
    pub insecure: bool,
    /// Allow sending credentials over HTTP to a non-loopback host.
    #[arg(long, global = true)]
    pub allow_http: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Format {
    Auto,
    Json,
    #[value(alias = "table")]
    Text,
    Csv,
    #[value(alias = "ndjson")]
    Jsonl,
}
impl Format {
    pub fn is_json(self) -> bool {
        !matches!(self, Self::Text)
            && (!matches!(self, Self::Auto) || !std::io::stdout().is_terminal())
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Open the interactive SPL search workspace.
    Tui(Tui),
    /// Run SPL, wait for completion, and return one page with a reusable job ID.
    Search(Search),
    /// Manage asynchronous search jobs.
    #[command(subcommand)]
    Jobs(Jobs),
    /// Discover and dispatch saved searches without triggering alert actions.
    #[command(subcommand)]
    SavedSearches(SavedSearches),
    /// Inspect indexes visible to the authenticated user.
    #[command(subcommand)]
    Indexes(Indexes),
    /// Inspect the Splunk server.
    #[command(subcommand)]
    Server(Server),
    /// Log in, check credentials, or remove saved credentials.
    #[command(subcommand)]
    Auth(Auth),
    /// Manage local connection settings; credentials are never stored here.
    #[command(subcommand)]
    Config(Config),
    /// Set up a connection with hidden terminal credential prompts.
    Init(Login),
    /// Check configuration, credentials, TLS, and access with actionable diagnostics.
    Doctor {
        /// Inspect local settings and credentials without making network requests.
        #[arg(long)]
        offline: bool,
    },
    /// List, select, or remove local connection profiles.
    #[command(subcommand)]
    Profile(Profiles),
    /// Print the offline clispec v0.3 contract, optionally filtered to a command.
    Schema {
        /// Command path or prefix, for example: schema jobs results.
        #[arg(num_args = 0..)]
        command: Vec<String>,
    },
    /// Generate a shell completion script.
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Debug, Args)]
pub struct Tui {
    /// Start with sample data without connecting to Splunk.
    #[arg(long, conflicts_with = "job")]
    pub demo: bool,
    /// Print an offline demo screen as plain text.
    #[arg(long, requires = "demo")]
    pub snapshot: bool,
    /// Open an existing search job after connecting.
    #[arg(long)]
    pub job: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct Page {
    /// Maximum number of records; zero/unlimited is deliberately unsupported.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=10000))]
    pub limit: u32,
    /// First record to return, starting at zero.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
    pub offset: u64,
    /// Comma-separated output fields (exact keys, including dotted Splunk keys).
    #[arg(long, value_delimiter = ',')]
    pub fields: Vec<String>,
}

#[derive(Debug, Args)]
pub struct Query {
    /// SPL query. Prefixes bare expressions with search; preserves leading |.
    #[arg(required_unless_present = "file", conflicts_with = "file")]
    pub query: Option<String>,
    /// Read UTF-8 SPL from a file; use - for piped stdin (maximum 1 MiB).
    #[arg(long)]
    pub file: Option<PathBuf>,
    /// Earliest search time (Splunk relative or absolute time).
    #[arg(long, default_value = "-24h", allow_hyphen_values = true)]
    pub earliest: String,
    /// Latest search time.
    #[arg(long, default_value = "now", allow_hyphen_values = true)]
    pub latest: String,
    /// Preview the request locally without credentials or network access.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
#[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
pub struct Search {
    #[command(subcommand)]
    pub command: Option<SearchCommand>,
    /// SPL query; omitted when continuing an existing job with --cursor.
    #[arg(required_unless_present_any = ["cursor", "file"], conflicts_with_all = ["cursor", "file"])]
    pub query: Option<String>,
    /// Read UTF-8 SPL from a file; use - for piped stdin (maximum 1 MiB).
    #[arg(long, conflicts_with = "cursor")]
    pub file: Option<PathBuf>,
    /// Continue the existing job using next_cursor from an earlier result page.
    #[arg(long, conflicts_with_all = ["query", "offset", "earliest", "latest", "wait_timeout", "dry_run"])]
    pub cursor: Option<String>,
    /// Earliest search time (Splunk relative or absolute time).
    #[arg(long, default_value = "-24h", allow_hyphen_values = true)]
    pub earliest: String,
    /// Latest search time.
    #[arg(long, default_value = "now", allow_hyphen_values = true)]
    pub latest: String,
    /// Preview the submission locally without credentials or network access.
    #[arg(long)]
    pub dry_run: bool,
    #[command(flatten)]
    pub page: Page,
    /// Maximum wait for job completion, in seconds. The job survives a timeout.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub wait_timeout: u64,
}

#[derive(Debug, Subcommand)]
pub enum SearchCommand {
    /// Parse SPL without dispatching a job or expanding lookups and subsearches.
    Check {
        #[arg(required_unless_present = "file", conflicts_with = "file")]
        query: Option<String>,
        /// Read UTF-8 SPL from a file; - reads piped stdin.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Preview the parse-only request without network access.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Jobs {
    /// Read a job's bounded search.log for troubleshooting.
    Logs { id: String },
    /// Submit SPL and immediately return a job ID. Retrying creates another job.
    Create(Query),
    /// List visible search jobs.
    List(Page),
    /// Inspect one job, including its completion state.
    Show {
        id: String,
        #[arg(long, value_delimiter = ',')]
        fields: Vec<String>,
    },
    /// Return one page of completed results using the v2 results API.
    Results {
        id: String,
        #[command(flatten)]
        page: Page,
    },
    /// Export bounded pages from one completed job; never resubmits SPL.
    Export(Export),
    /// Wait for an existing job; timeout or Ctrl-C leaves the job running.
    Wait(Monitor),
    /// Watch job progress on stderr and return its final state on stdout.
    Watch(Monitor),
    /// Cancel a search job. Requires --yes unless --dry-run is used.
    Cancel {
        id: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete a job and its results. Requires --yes unless --dry-run is used.
    Delete {
        id: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SavedSearches {
    /// List saved searches in the selected app/owner namespace.
    List(Page),
    /// Inspect a saved search definition.
    Show {
        name: String,
        #[arg(long, value_delimiter = ',')]
        fields: Vec<String>,
    },
    /// Dispatch a new job with trigger_actions=0. Retrying may repeat SPL writes.
    Run {
        name: String,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum Indexes {
    /// List indexes.
    List(Page),
    /// Inspect one index.
    Show {
        name: String,
        #[arg(long, value_delimiter = ',')]
        fields: Vec<String>,
    },
}
#[derive(Debug, Subcommand)]
pub enum Server {
    /// Show Splunk server version and capabilities.
    Info {
        #[arg(long, value_delimiter = ',')]
        fields: Vec<String>,
    },
}
#[derive(Debug, Subcommand)]
pub enum Auth {
    /// Sign in (token, password, or browser SSO), validate, and save the credentials.
    Login(Login),
    /// Move the saved credential between stores without changing its identity or contacting Splunk.
    Migrate {
        #[arg(long, value_enum)]
        to: CredentialStore,
        /// Explicitly allow storing the credential in a plaintext file (mode 0600).
        #[arg(long)]
        insecure_storage: bool,
        /// Preview the migration without changing any files or credentials.
        #[arg(long)]
        dry_run: bool,
    },
    /// Validate credentials and show the authenticated context.
    Status {
        /// Check credential availability without validating it against Splunk.
        #[arg(long)]
        offline: bool,
    },
    /// Remove credentials saved for this profile and server; does not revoke remote tokens.
    Logout,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CredentialStore {
    Keyring,
    File,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LoginMethod {
    Token,
    Password,
    /// Sign in with your normal SSO in a private browser window.
    Browser,
}
#[derive(Debug, Subcommand)]
pub enum Config {
    /// Show the resolved connection without credentials; makes no network calls.
    Show,
    /// Show the config file path without reading it.
    Path,
    /// Save supplied flag/environment connection settings to the profile (no secrets).
    Set {
        #[arg(long)]
        dry_run: bool,
    },
    /// Reset saved fields to their defaults; flag/environment overrides still apply.
    Unset {
        #[arg(required = true, num_args = 1.., value_enum)]
        keys: Vec<SettingKey>,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SettingKey {
    Url,
    WebUrl,
    App,
    Owner,
    Timeout,
    CaCert,
}

#[derive(Debug, Subcommand)]
pub enum Profiles {
    /// List saved profiles without contacting Splunk.
    List,
    /// Persist the default profile; flags and SPLUNK_PROFILE still take precedence.
    Use { name: String },
    /// Rename a profile and move its saved logins; update the saved active profile too.
    Rename {
        name: String,
        new_name: String,
        /// Rename settings only; saved logins stay under the old name.
        #[arg(long)]
        keep_credentials: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove a profile and its saved credentials for the configured server.
    Remove {
        name: String,
        /// Remove settings only, leaving saved credentials untouched (for headless recovery).
        #[arg(long)]
        keep_credentials: bool,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
pub struct Login {
    /// Authentication method; prompts when omitted.
    #[arg(long, value_enum)]
    pub method: Option<LoginMethod>,
    /// Username for password authentication (the password is always hidden).
    #[arg(long, requires = "method")]
    pub username: Option<String>,
    /// Read a token from piped stdin instead of prompting; requires --url or saved URL.
    #[arg(long, conflicts_with_all = ["method", "username"])]
    pub token_stdin: bool,
    /// Browser for --method browser: chrome, edge, chromium, firefox, or an executable path.
    #[arg(long, env = "SPLUNK_BROWSER")]
    pub browser: Option<std::ffi::OsString>,
    /// Save credentials in a plaintext file (mode 0600) next to the config instead of the OS credential store.
    #[arg(long)]
    pub insecure_storage: bool,
}

#[derive(Debug, Args)]
pub struct Monitor {
    pub id: String,
    /// Maximum wait in seconds; the job survives timeout and Ctrl-C.
    #[arg(long, default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub wait_timeout: u64,
    /// Seconds between status requests.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub interval: u64,
}

#[derive(Debug, Args)]
pub struct Export {
    pub id: String,
    /// Maximum total records to return (also bounded to 32 MiB of record JSON).
    #[arg(long, default_value_t = 10000, value_parser = clap::value_parser!(u32).range(1..=1000000))]
    pub max_results: u32,
    /// Records per API page; never requests an unlimited count.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(1..=10000))]
    pub page_size: u32,
    /// Resume from the next_offset reported by an earlier export.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
    pub offset: u64,
    /// Comma-separated exact output keys, in export column order.
    #[arg(long, value_delimiter = ',')]
    pub fields: Vec<String>,
    /// Write pages directly to a file, with a durable resume checkpoint.
    #[arg(long, requires = "output_file")]
    pub stream: bool,
    /// New export file; existing files require --resume.
    #[arg(long, requires = "stream")]
    pub output_file: Option<PathBuf>,
    /// Record format inside --output-file; stdout remains a summary.
    #[arg(long, value_enum, default_value = "jsonl", requires = "stream")]
    pub record_format: RecordFormat,
    /// Checkpoint path (defaults to OUTPUT_FILE.checkpoint.json).
    #[arg(long, requires = "stream")]
    pub checkpoint: Option<PathBuf>,
    /// Resume the checkpoint, verifying and repairing the output's durable prefix.
    #[arg(long, requires = "stream")]
    pub resume: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordFormat {
    Csv,
    Jsonl,
}
