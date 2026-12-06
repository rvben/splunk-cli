use serde_json::{Value, json};
use std::process::{Command, Output};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_string_contains, header, method, path, query_param},
};

const BIN: &str = env!("CARGO_BIN_EXE_splunk-cli");

fn command(args: &[&str]) -> Command {
    let mut cmd = Command::new(BIN);
    for variable in [
        "SPLUNK_URL",
        "SPLUNK_WEB_URL",
        "SPLUNK_BROWSER",
        "SPLUNK_TOKEN",
        "SPLUNK_SESSION_KEY",
        "SPLUNK_USERNAME",
        "SPLUNK_PASSWORD",
        "SPLUNK_PROFILE",
        "SPLUNK_CONFIG",
        "SPLUNK_APP",
        "SPLUNK_OWNER",
        "SPLUNK_TIMEOUT",
        "SPLUNK_CA_CERT",
    ] {
        cmd.env_remove(variable);
    }
    cmd.env("SPLUNK_CONFIG", "/nonexistent/splunk-cli-test/config.toml")
        .args(args);
    cmd
}
fn data(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON stdout")
}

#[test]
fn interactive_login_refuses_without_a_terminal_before_reading_config() {
    let out = command(&["auth", "login"])
        .env("SPLUNK_URL", "invalid")
        .output()
        .unwrap();
    let failure = error(&out, 2, "usage");
    assert!(failure["message"].as_str().unwrap().contains("terminal"));
    assert!(failure["hint"].as_str().unwrap().contains("--token-stdin"));
}

#[test]
fn login_contract_declares_local_mutation_and_stdin_alternative() {
    let schema = data(&command(&["schema", "auth", "login"]).output().unwrap());
    let login = &schema["commands"][0];
    assert_eq!(login["effects"], "idempotent");
    assert!(
        login["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|arg| arg["name"] == "--token-stdin")
    );
    let out = command(&["auth", "login", "--method", "token", "--token-stdin"])
        .output()
        .unwrap();
    error(&out, 2, "usage");
}
fn error(out: &Output, code: i32, kind: &str) -> Value {
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: Value = serde_json::from_str(stderr.lines().last().expect("error line")).unwrap();
    assert_eq!(value["error"]["kind"], kind);
    assert_eq!(value["error"]["exit_code"], code);
    value["error"].clone()
}
async fn run(server: &MockServer, args: &[&str]) -> Output {
    let mut cmd = command(args);
    cmd.env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "test-secret");
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}
fn entries(content: Value) -> Value {
    json!({"entry": [{"name": "example", "content": content}]})
}
async fn completed(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone": "1", "resultCount": "3"}))),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn safe_reads_retry_transient_status_but_dispatch_is_never_replayed() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let server = MockServer::start().await;
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    Mock::given(method("GET"))
        .and(path("/services/server/info"))
        .respond_with(move |_: &wiremock::Request| {
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(503).insert_header("retry-after", "0")
            } else {
                ResponseTemplate::new(200).set_body_json(entries(json!({"version":"10.6"})))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    assert_eq!(
        data(&run(&server, &["server", "info"]).await)["version"],
        "10.6"
    );
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .expect(1)
        .mount(&server)
        .await;
    error(
        &run(&server, &["jobs", "create", "index=main"]).await,
        5,
        "api",
    );
}

#[tokio::test]
async fn continuation_carries_fields_and_rejects_another_namespace_before_http() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("f", "host"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"results":[{"host":"a","count":"1"},{"host":"b","count":"2"}]}),
            ),
        )
        .expect(3)
        .mount(&server)
        .await;
    let first = data(
        &run(
            &server,
            &[
                "jobs",
                "results",
                "job-1",
                "--limit",
                "1",
                "--fields",
                "host,count",
            ],
        )
        .await,
    );
    let cursor = first["next_cursor"].as_str().unwrap();
    assert!(cursor.starts_with("v1."));
    let next = data(&run(&server, &["search", "--cursor", cursor, "--limit", "1"]).await);
    assert_eq!(next["offset"], 1);
    let csv = run(
        &server,
        &[
            "search", "--cursor", cursor, "--limit", "1", "--output", "csv",
        ],
    )
    .await;
    assert!(csv.status.success());
    assert!(
        String::from_utf8(csv.stdout)
            .unwrap()
            .starts_with("host,count\n")
    );
    error(
        &run(&server, &["--app", "other", "search", "--cursor", cursor]).await,
        2,
        "usage",
    );
    error(
        &run(&server, &["search", "--cursor", cursor, "--fields", "_raw"]).await,
        2,
        "usage",
    );
}

#[tokio::test]
async fn search_check_parses_without_dispatch_and_job_logs_redact_secrets() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/v2/parser"))
        .and(body_string_contains("parse_only=true"))
        .and(body_string_contains("enable_lookups=false"))
        .and(body_string_contains("reload_macros=false"))
        .and(body_string_contains("q=search+index%3Dmain"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"commands":[{"command":"search"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let value = data(&run(&server, &["search", "check", "index=main"]).await);
    assert_eq!(value["valid"], true);
    assert_eq!(value["parse_only"], true);
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/jobs/job-1/search.log",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string("WARN rejected test-secret\n"))
        .expect(1)
        .mount(&server)
        .await;
    let value = data(&run(&server, &["jobs", "logs", "job-1"]).await);
    assert_eq!(value["job_id"], "job-1");
    assert_eq!(value["log"], "WARN rejected [REDACTED]\n");
}

#[tokio::test]
async fn streaming_csv_resumes_a_durable_page_without_a_second_header_or_partial_tail() {
    use std::io::Write;
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("offset", "0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results":[{"host":"a,1"},{"host":"b"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("offset", "1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results":[{"host":"b"},{"host":"c"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("results.csv");
    let args = [
        "jobs",
        "export",
        "job-1",
        "--stream",
        "--output-file",
        file.to_str().unwrap(),
        "--record-format",
        "csv",
        "--fields",
        "host",
    ];
    let mut first = args.to_vec();
    first.extend(["--max-results", "1"]);
    let result = data(&run(&server, &first).await);
    assert_eq!(result["exported"], 1);
    assert_eq!(result["has_more"], true);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "host\n\"a,1\"\n");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap()
        .write_all(b"partial row")
        .unwrap();
    let mut resume = args.to_vec();
    resume.push("--resume");
    let result = data(&run(&server, &resume).await);
    assert_eq!(result["exported"], 3);
    assert_eq!(result["has_more"], false);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "host\n\"a,1\"\nb\nc\n"
    );
    let result = data(&run(&server, &resume).await);
    assert_eq!(result["exported"], 3);
    assert_eq!(result["has_more"], false);
    error(&run(&server, &args).await, 7, "conflict");
}

#[tokio::test]
async fn streaming_jsonl_can_exceed_the_buffered_limit_and_detects_modified_output() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results":[{"_raw":"x".repeat(12 * 1024 * 1024)}]})),
        )
        .expect(3)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("results.jsonl");
    let args = [
        "jobs",
        "export",
        "job-1",
        "--stream",
        "--output-file",
        file.to_str().unwrap(),
        "--page-size",
        "1",
    ];
    let result = data(&run(&server, &args).await);
    assert_eq!(result["exported"], 3);
    assert_eq!(result["has_more"], false);
    assert!(std::fs::metadata(&file).unwrap().len() > 32 * 1024 * 1024);
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .write_all(b"bad")
        .unwrap();
    let mut resume = args.to_vec();
    resume.push("--resume");
    error(&run(&server, &resume).await, 7, "conflict");
}

#[tokio::test]
async fn exports_refuse_finalized_or_canceled_jobs_before_fetching_or_creating_output() {
    for state in [
        json!({"isDone":true,"isFinalized":"1","dispatchState":"DONE"}),
        json!({"isDone":true,"dispatchState":"USER_CANCEL"}),
        json!({"isDone":true,"dispatchState":"QUIT"}),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(entries(state)))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("refused.jsonl");
        for stream in [false, true] {
            let mut args = vec!["jobs", "export", "job-1"];
            if stream {
                args.extend(["--stream", "--output-file", file.to_str().unwrap()]);
            }
            let out = run(&server, &args).await;
            let failure = error(&out, 5, "api");
            assert_eq!(failure["details"]["job_id"], "job-1");
            assert!(!file.exists());
            assert!(!dir.path().join("refused.jsonl.checkpoint.json").exists());
        }
        assert!(
            server
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| r.url.path().ends_with("/jobs/job-1"))
        );
    }
}

#[tokio::test]
async fn interrupted_export_initialization_can_resume_with_its_original_offset() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let server = MockServer::start().await;
    completed(&server).await;
    let count = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("offset", "1"))
        .respond_with(move |_: &wiremock::Request| {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(503).insert_header("retry-after", "10")
            } else {
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results":[{"host":"b"},{"host":"c"}]}))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("recovered.jsonl");
    let args = [
        "jobs",
        "export",
        "job-1",
        "--stream",
        "--output-file",
        file.to_str().unwrap(),
        "--offset",
        "1",
    ];
    error(&run(&server, &args).await, 5, "api");
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 0);
    std::fs::remove_file(&file).unwrap();
    let mut args = args.to_vec();
    args.push("--resume");
    let value = data(&run(&server, &args).await);
    assert_eq!(value["exported"], 2);
    assert_eq!(value["has_more"], false);
    assert_eq!(
        std::fs::read_to_string(file).unwrap(),
        "{\"host\":\"b\"}\n{\"host\":\"c\"}\n"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn interrupted_streaming_resume_reports_its_durable_checkpoint() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results":[{"host":"a"},{"host":"b"}]})),
        )
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("interrupted.jsonl");
    let args = [
        "jobs",
        "export",
        "job-1",
        "--stream",
        "--output-file",
        file.to_str().unwrap(),
        "--max-results",
        "1",
    ];
    assert_eq!(data(&run(&server, &args).await)["exported"], 1);
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone":true,"resultCount":3})))
                .set_delay(std::time::Duration::from_secs(30)),
        )
        .with_priority(1)
        .mount(&server)
        .await;
    let child = command(&args)
        .arg("--resume")
        .env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "fixture")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().ends_with("/jobs/job-1"))
        .count()
        < 2
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    let pid = child.id();
    // Drain both pipes while waiting: recovery guidance can exceed a pipe's capacity.
    let output = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
    let output = match tokio::time::timeout(std::time::Duration::from_secs(10), output).await {
        Ok(output) => output.unwrap(),
        Err(_) => {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            panic!("Streaming export did not stop after SIGINT");
        }
    };
    let failure = error(&output, 130, "interrupted");
    assert_eq!(failure["details"]["resumable"], true);
    assert_eq!(
        failure["details"]["output_file"],
        file.canonicalize().unwrap().to_str().unwrap()
    );
    assert!(
        failure["details"]["checkpoint"]
            .as_str()
            .unwrap()
            .ends_with(".checkpoint.json")
    );
    assert!(failure["hint"].as_str().unwrap().contains("--resume"));
    assert_eq!(std::fs::read_to_string(file).unwrap(), "{\"host\":\"a\"}\n");
}

#[test]
fn every_command_has_a_relevant_help_example_offline() {
    let schema = data(&command(&["schema"]).output().unwrap());
    for item in schema["commands"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let mut args: Vec<_> = name.split(' ').collect();
        args.push("--help");
        let result = command(&args).output().unwrap();
        assert!(result.status.success(), "{name}");
        let help = String::from_utf8(result.stdout).unwrap();
        assert!(help.contains("Examples:"), "{name}: missing example");
        assert!(
            help.contains(&format!("splunk-cli {name}")),
            "{name}: missing command example"
        );
    }
}

#[tokio::test]
async fn empty_terminal_results_explain_the_next_step() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/data/indexes"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"entry":[],"paging":{"total":0}})),
        )
        .mount(&server)
        .await;
    let result = run(&server, &["indexes", "list", "--output", "text"]).await;
    assert!(result.status.success());
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("Check your Splunk role")
    );
    let result = command(&["profile", "list", "--output", "text"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8(result.stdout)
            .unwrap()
            .contains("splunk-cli init")
    );
}

/// bash from PATH: build sandboxes such as Nix's have no `/bin/bash`.
#[cfg(unix)]
fn bash() -> std::path::PathBuf {
    std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|directory| directory.join("bash"))
                .find(|candidate| candidate.is_file())
        })
        .unwrap_or_else(|| "/bin/bash".into())
}

/// A Chromium stand-in speaking DevTools over `--remote-debugging-pipe`: it
/// reads NUL-terminated commands on fd 3 and answers on fd 4, sending an
/// unrelated event before every reply. It records its arguments in `args`,
/// shows a Splunk page at `$BROWSER_TEST_WEB`, and runs `after_version` once
/// it has answered `Browser.getVersion`.
#[cfg(unix)]
fn pipe_browser(dir: &std::path::Path, after_version: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let browser = dir.join("fixture-chromium");
    let script = format!(
        r#"#!{bash}
printf '%s\n' "$@" > "$BROWSER_TEST_ARGS"
re='"id":([0-9]+)'
while IFS= read -r -d '' message <&3; do
  [[ $message =~ $re ]] || exit 8
  id=${{BASH_REMATCH[1]}}
  case $message in
    *Browser.getVersion*) result='{{"product":"Fixture/1.0"}}' ;;
    *Target.getTargets*) result='{{"targetInfos":[{{"type":"page","targetId":"splunk","url":"'"$BROWSER_TEST_WEB"'/en-US/app/search"}}]}}' ;;
    *Target.attachToTarget*) result='{{"sessionId":"page"}}' ;;
    *Network.getCookies*) result='{{"cookies":[{{"name":"splunkd_8000","value":"pipe-key","domain":"127.0.0.1","path":"/","secure":false,"expires":-1}},{{"name":"splunkweb_csrf_token_8000","value":"csrf","domain":"127.0.0.1","path":"/","secure":false,"expires":-1}}]}}' ;;
    *) result='{{}}' ;;
  esac
  printf '{{"method":"Target.targetCreated","params":{{}}}}\0' >&4
  printf '{{"id":%s,"result":%s}}\0' "$id" "$result" >&4
  case $message in *Browser.getVersion*) {after_version} ;; esac
done
"#,
        bash = bash().display(),
    );
    std::fs::write(&browser, script).unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
    browser
}

/// Run a browser login against `server` and wait at most `limit` for it.
#[cfg(unix)]
async fn pipe_login(
    server: &MockServer,
    dir: &std::path::Path,
    browser: &std::path::Path,
    limit: std::time::Duration,
) -> Output {
    let mut cmd = command(&[
        "auth",
        "login",
        "--method",
        "browser",
        "--browser",
        browser.to_str().unwrap(),
        "--url",
        &server.uri(),
        "--web-url",
        &format!("{}/", server.uri()),
        "--insecure-storage",
        "--config",
        dir.join("config.toml").to_str().unwrap(),
    ]);
    cmd.env("BROWSER_TEST_ARGS", dir.join("args"))
        .env("BROWSER_TEST_WEB", server.uri())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        let deadline = std::time::Instant::now() + limit;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                panic!("browser login did not finish within {limit:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn browser_login_signs_in_over_the_devtools_pipe() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .and(header("authorization", "Splunk pipe-key"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"entry": [{"content": {"username": "jane"}}]})),
        )
        .expect(1..)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let browser = pipe_browser(dir.path(), ":");
    let out = pipe_login(
        &server,
        dir.path(),
        &browser,
        std::time::Duration::from_secs(30),
    )
    .await;
    data(&out);
    let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
    assert!(args.lines().any(|arg| arg == "--remote-debugging-pipe"));
    assert!(
        !args.contains("--remote-debugging-port"),
        "a DevTools port is reachable by every local process: {args}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn browser_closed_during_sign_in_is_reported_as_closed() {
    let server = MockServer::start().await;
    // An exit that closes the pipe, and one whose helper keeps the pipe open.
    for after_version in ["exit 0", "sleep 30 & exit 0"] {
        let dir = tempfile::tempdir().unwrap();
        let browser = pipe_browser(dir.path(), after_version);
        let out = pipe_login(
            &server,
            dir.path(),
            &browser,
            std::time::Duration::from_secs(20),
        )
        .await;
        let failure = error(&out, 3, "auth");
        assert!(
            failure["message"]
                .as_str()
                .unwrap()
                .contains("browser closed before Splunk sign-in completed"),
            "{after_version}: {failure}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn private_ca_tls_requires_explicit_trust_and_validates_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let certificate = dir.path().join("ca.pem");
    let key = dir.path().join("key.pem");
    let root_key = dir.path().join("root-key.pem");
    let leaf = dir.path().join("server.pem");
    let csr = dir.path().join("server.csr");
    let extensions = dir.path().join("extensions.cnf");
    let root_config = dir.path().join("root.cnf");
    std::fs::write(&root_config, "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nCN=Splunk CLI test CA\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n").unwrap();
    std::fs::write(&extensions, "subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n").unwrap();
    let openssl = |args: &[&str]| {
        let result = Command::new("openssl").args(args).output().unwrap();
        assert!(
            result.status.success(),
            "Could not create disposable TLS certificates"
        );
    };
    let output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            root_config.to_str().unwrap(),
            "-keyout",
            root_key.to_str().unwrap(),
            "-out",
            certificate.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Could not create a disposable TLS certificate"
    );
    openssl(&[
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        certificate.to_str().unwrap(),
        "-CAkey",
        root_key.to_str().unwrap(),
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        extensions.to_str().unwrap(),
        "-out",
        leaf.to_str().unwrap(),
    ]);
    let ready = dir.path().join("ready");
    let script = r#"
import http.server, os, ssl, sys
from pathlib import Path
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"entry":[{"name":"server","content":{"version":"tls-test"}}]}'
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
# Publish the port atomically: the test polls for the file and must never read it half-written.
Path(sys.argv[3] + '.tmp').write_text(str(server.server_port))
os.replace(sys.argv[3] + '.tmp', sys.argv[3])
server.serve_forever()
"#;
    struct Cleanup(std::process::Child);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _server = Cleanup(
        Command::new("python3")
            .args([
                "-c",
                script,
                leaf.to_str().unwrap(),
                key.to_str().unwrap(),
                ready.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "TLS fixture failed to start"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let port: u16 = std::fs::read_to_string(ready).unwrap().parse().unwrap();
    let url = format!("https://127.0.0.1:{port}");
    let mut cmd = command(&["server", "info"]);
    cmd.env("SPLUNK_URL", &url)
        .env("SPLUNK_TOKEN", "test-secret")
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1");
    let failure = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let rejected = error(&failure, 10, "transport");
    let cause = rejected["details"]["cause"].as_str().unwrap();
    assert!(
        cause.contains("UnknownIssuer"),
        "the cause names the untrusted issuer: {cause}"
    );
    assert!(
        !cause.contains("127.0.0.1"),
        "the cause leaves out the request URL: {cause}"
    );
    let mut cmd = command(&["server", "info", "--ca-cert", certificate.to_str().unwrap()]);
    cmd.env("SPLUNK_URL", url)
        .env("SPLUNK_TOKEN", "test-secret")
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1");
    let success = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(data(&success)["version"], "tls-test");
}

#[test]
fn offline_schema_ignores_broken_config_and_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "this is broken TOML").unwrap();
    let out = command(&["schema"])
        .env("SPLUNK_CONFIG", &config)
        .env("SPLUNK_URL", "invalid")
        .env("SPLUNK_TOKEN", "x")
        .env("SPLUNK_SESSION_KEY", "y")
        .output()
        .unwrap();
    let schema = data(&out);
    assert_eq!(schema["clispec"], "0.3");
    assert!(schema["commands"].as_array().unwrap().len() >= 18);
    assert!(out.stderr.is_empty());
}

#[test]
fn filtered_schema_preserves_metadata_and_rejects_unknown_paths() {
    let out = command(&["schema", "jobs", "results"]).output().unwrap();
    let value = data(&out);
    assert_eq!(value["commands"].as_array().unwrap().len(), 1);
    assert_eq!(value["commands"][0]["name"], "jobs results");
    assert!(value["global_args"].is_array());
    assert!(value["errors"].is_array());
    error(
        &command(&["schema", "missing"]).output().unwrap(),
        2,
        "usage",
    );
}

#[test]
fn help_version_and_completions_work_before_setup() {
    for args in [
        &["--help"][..],
        &["jobs", "--help"],
        &["--version"],
        &["completions", "zsh"],
    ] {
        let out = command(args).output().unwrap();
        assert!(out.status.success());
        assert!(!out.stdout.is_empty());
        assert!(out.stderr.is_empty());
    }
}

#[test]
fn usage_errors_follow_the_selected_format() {
    for args in [
        &[][..],
        &["jobs"],
        &["--unknown"],
        &["search"],
        &["indexes", "list", "--limit", "0"],
        &["jobs", "list", "--limit", "10001"],
    ] {
        error(&command(args).output().unwrap(), 2, "usage");
    }
    let out = command(&["--output", "text", "--unknown"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("Error: "));
    assert!(out.stdout.is_empty());
}

#[test]
fn destructive_commands_refuse_without_confirmation_even_before_setup() {
    for action in ["cancel", "delete"] {
        error(
            &command(&["jobs", action, "job-1"]).output().unwrap(),
            8,
            "confirmation_required",
        );
    }
}

#[test]
fn dry_runs_need_no_authentication_or_network() {
    let out = command(&[
        "--url",
        "https://example.invalid:8089",
        "search",
        "index=main",
        "--dry-run",
    ])
    .output()
    .unwrap();
    let value = data(&out);
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["parameters"]["search"], "search index=main");
    assert_eq!(value["parameters"]["earliest_time"], "-24h");
    assert!(!value.to_string().contains("Authorization"));
    error(
        &command(&[
            "--url",
            "https://example.invalid",
            "search",
            "  ",
            "--dry-run",
        ])
        .output()
        .unwrap(),
        2,
        "usage",
    );
}

#[test]
fn config_profiles_merge_and_environment_and_flags_override() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let mut cmd = command(&[
        "config",
        "set",
        "--profile",
        "work",
        "--url",
        "https://work.invalid:8089",
        "--app",
        "security",
    ]);
    data(&cmd.env("SPLUNK_CONFIG", &config).output().unwrap());
    data(
        &command(&[
            "config",
            "set",
            "--profile",
            "other",
            "--url",
            "https://other.invalid:8089",
        ])
        .env("SPLUNK_CONFIG", &config)
        .output()
        .unwrap(),
    );
    let out = command(&["config", "show", "--profile", "work", "--app", "override"])
        .env("SPLUNK_CONFIG", &config)
        .env("SPLUNK_URL", "https://env.invalid:8089")
        .env("SPLUNK_TOKEN", "super-secret")
        .output()
        .unwrap();
    let value = data(&out);
    assert_eq!(value["url"], "https://env.invalid:8089/");
    assert_eq!(value["app"], "override");
    let contents = std::fs::read_to_string(&config).unwrap();
    assert!(contents.contains("profiles.work") && contents.contains("profiles.other"));
    assert!(!contents.contains("super-secret"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let before = contents;
    data(
        &command(&[
            "config",
            "set",
            "--profile",
            "work",
            "--url",
            "https://preview.invalid",
            "--dry-run",
        ])
        .env("SPLUNK_CONFIG", &config)
        .output()
        .unwrap(),
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
}

#[test]
fn web_url_defaults_to_the_management_host_and_can_be_overridden() {
    let show = |args: &[&str]| {
        let mut all = vec!["config", "show"];
        all.extend_from_slice(args);
        command(&all).output().unwrap()
    };
    let value = data(&show(&["--url", "https://splunk.invalid:8089"]));
    assert_eq!(value["web_url"], "https://splunk.invalid/");
    let value = data(&show(&[
        "--url",
        "https://splunk.invalid:8089",
        "--web-url",
        "https://web.invalid:8000/en-US/",
    ]));
    assert_eq!(value["web_url"], "https://web.invalid:8000/en-US/");
    let out = command(&["config", "show", "--url", "https://splunk.invalid:8089"])
        .env("SPLUNK_WEB_URL", "not a url")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn browser_login_and_file_storage_are_declared_in_the_contract() {
    let schema = data(&command(&["schema", "auth", "login"]).output().unwrap());
    let login = &schema["commands"][0];
    let args = login["args"].as_array().unwrap();
    for name in ["--browser", "--insecure-storage"] {
        assert!(args.iter().any(|arg| arg["name"] == name), "{name}");
    }
    assert_eq!(
        login["stdout_schema"]["properties"]["credential_store"]["enum"],
        json!(["keyring", "file"])
    );
    assert!(
        login["x-interactive"]
            .as_str()
            .unwrap()
            .contains("--method browser")
    );
}

#[test]
fn config_rejects_embedded_credentials_without_echoing_them() {
    let out = command(&[
        "config",
        "show",
        "--url",
        "https://user:secret@example.invalid:8089",
    ])
    .output()
    .unwrap();
    error(&out, 2, "usage");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("user:secret"));
}

#[tokio::test]
async fn list_pages_project_fields_and_preserve_total() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/data/indexes"))
        .and(header("authorization", "Bearer test-secret"))
        .and(header(
            "user-agent",
            concat!("splunk-cli/", env!("CARGO_PKG_VERSION")),
        ))
        .and(query_param("output_mode", "json"))
        .and(query_param("count", "3"))
        .and(query_param("offset", "4"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"paging": {"total": 10}, "entry": [
                {"name": "a", "content": {"totalEventCount": "10", "hidden": true}},
                {"name": "b", "content": {"totalEventCount": "20", "hidden": true}},
                {"name": "c", "content": {"totalEventCount": "30"}}
            ]}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let out = run(
        &server,
        &[
            "indexes",
            "list",
            "--limit",
            "2",
            "--offset",
            "4",
            "--fields",
            "name,totalEventCount",
        ],
    )
    .await;
    let value = data(&out);
    assert_eq!(value["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        value["items"][0],
        json!({"name": "a", "totalEventCount": "10"})
    );
    assert_eq!(value["total"], 10);
    assert_eq!(value["has_more"], true);
    assert_eq!(value["next_offset"], 6);
    assert!(out.stderr.is_empty());
}

#[tokio::test]
async fn unknown_totals_use_lookahead_without_silent_truncation() {
    let server = MockServer::start().await;
    Mock::given(path("/servicesNS/nobody/search/search/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entry": [
            {"name": "a", "content": {}}, {"name": "b", "content": {}}
        ]})))
        .mount(&server)
        .await;
    let value = data(&run(&server, &["jobs", "list", "--limit", "1"]).await);
    assert_eq!(value["total"], Value::Null);
    assert_eq!(value["has_more"], true);
    assert_eq!(value["next_offset"], 1);
}

#[tokio::test]
async fn search_submits_waits_and_returns_v2_results_with_job_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs"))
        .and(body_string_contains("search=search+index%3Dmain"))
        .and(body_string_contains("earliest_time=-1h"))
        .and(body_string_contains("exec_mode=normal"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sid": "job-1"})))
        .expect(1)
        .mount(&server)
        .await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("f", "host"))
        .and(query_param("count", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"preview": false, "results": [{"host": "a"}, {"host": "b"}, {"host": "c"}]}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let out = run(
        &server,
        &[
            "search",
            "index=main",
            "--earliest",
            "-1h",
            "--limit",
            "2",
            "--fields",
            "host",
        ],
    )
    .await;
    let value = data(&out);
    assert_eq!(value["job_id"], "job-1");
    assert_eq!(value["items"], json!([{"host": "a"}, {"host": "b"}]));
    assert_eq!(value["total"], 3);
    assert_eq!(value["next_offset"], 2);
    assert!(String::from_utf8_lossy(&out.stderr).contains("Created search job job-1"));
}

#[tokio::test]
async fn running_jobs_refuse_to_present_partial_results_as_complete() {
    let server = MockServer::start().await;
    Mock::given(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(entries(json!({"isDone": false}))))
        .mount(&server)
        .await;
    error(
        &run(&server, &["jobs", "results", "job-1"]).await,
        7,
        "conflict",
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn search_wait_timeout_preserves_job_and_never_retries_submission() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sid": "job-1"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(entries(json!({"isDone": false}))))
        .mount(&server)
        .await;
    let out = run(
        &server,
        &["search", "index=main", "--wait-timeout", "1", "--quiet"],
    )
    .await;
    let value = error(&out, 9, "timeout");
    assert_eq!(value["details"]["job_id"], "job-1");
    assert!(value["hint"].as_str().unwrap().contains("jobs show job-1"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("Created search"));
}

#[tokio::test]
async fn saved_search_dispatch_encodes_names_and_disables_actions() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/servicesNS/nobody/security/saved/searches/Daily%20errors/dispatch",
        ))
        .and(body_string_contains("trigger_actions=0"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sid": "job-2"})))
        .expect(1)
        .mount(&server)
        .await;
    let value = data(
        &run(
            &server,
            &["--app", "security", "saved-searches", "run", "Daily errors"],
        )
        .await,
    );
    assert_eq!(value["job_id"], "job-2");
}

#[tokio::test]
async fn cancellation_and_deletion_are_guarded_and_repeated_deletion_is_a_noop() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1/control"))
        .and(body_string_contains("action=cancel"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        data(&run(&server, &["jobs", "cancel", "job-1", "--yes"]).await)["changed"],
        true
    );
    Mock::given(method("DELETE"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        data(&run(&server, &["jobs", "delete", "job-1", "--yes"]).await)["changed"],
        false
    );
}

#[tokio::test]
async fn http_errors_have_stable_codes_and_redact_credentials() {
    for (status, code, kind) in [
        (401, 3, "auth"),
        (403, 3, "auth"),
        (404, 4, "not_found"),
        (409, 7, "conflict"),
        (429, 6, "rate_limit"),
        (500, 5, "api"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("retry-after", "10")
                    .set_body_json(json!({"messages": [{"text": "Rejected test-secret"}]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let out = run(&server, &["indexes", "list"]).await;
        let value = error(&out, code, kind);
        assert_eq!(value["details"]["http_status"], status);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("test-secret"));
        if status == 429 {
            assert_eq!(value["details"]["retry_after"], "10");
        }
    }
}

#[tokio::test]
async fn redirects_are_not_followed_with_credentials() {
    let source = MockServer::start().await;
    let target = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", format!("{}/stolen", target.uri())),
        )
        .mount(&source)
        .await;
    error(&run(&source, &["indexes", "list"]).await, 5, "api");
    assert!(target.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn malformed_success_response_is_not_treated_as_empty_results() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>Splunk Web</html>"))
        .mount(&server)
        .await;
    error(
        &run(&server, &["indexes", "list"]).await,
        11,
        "invalid_response",
    );
}

#[tokio::test]
async fn basic_and_session_authentication_use_correct_headers() {
    for (auth, envs) in [
        (
            "Basic dXNlcjpwYXNz",
            vec![("SPLUNK_USERNAME", "user"), ("SPLUNK_PASSWORD", "pass")],
        ),
        (
            "Splunk session-secret",
            vec![("SPLUNK_SESSION_KEY", "session-secret")],
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(header("authorization", auth))
            .and(path("/services/authentication/current-context"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(entries(json!({"username": "user"}))),
            )
            .expect(1)
            .mount(&server)
            .await;
        let mut cmd = command(&["auth", "status"]);
        cmd.env("SPLUNK_URL", server.uri()).envs(envs);
        let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        assert_eq!(data(&out)["authenticated"], true);
    }
}

#[tokio::test]
async fn path_traversal_is_rejected_before_any_request() {
    let server = MockServer::start().await;
    for name in ["..", "../other", "a/b", "a\\b"] {
        error(
            &run(&server, &["saved-searches", "show", name]).await,
            2,
            "usage",
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn search_cursor_reuses_the_existing_job_without_submitting_spl() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .and(query_param("offset", "1"))
        .and(query_param("count", "2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"results": [{"host": "b"}, {"host": "c"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let value = data(&run(&server, &["search", "--cursor", "job-1:1", "--limit", "1"]).await);
    assert_eq!(value["job_id"], "job-1");
    assert!(value["next_cursor"].as_str().unwrap().starts_with("v1."));
    assert_eq!(value["items"], json!([{"host": "b"}]));
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == "GET")
    );
    for args in [
        &["search", "index=main", "--cursor", "job-1:1"][..],
        &["search", "--cursor", "job-1:1", "--offset", "1"],
        &["search", "--cursor", "broken"],
    ] {
        error(&run(&server, args).await, 2, "usage");
    }
}

#[tokio::test]
async fn empty_results_never_return_a_cursor_that_cannot_advance() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(path(
        "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
    ))
    .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": []})))
    .mount(&server)
    .await;
    let value = data(&run(&server, &["jobs", "results", "job-1"]).await);
    assert_eq!(value["has_more"], false);
    assert!(value["next_cursor"].is_null());
    assert!(value["next_offset"].is_null());
    assert_eq!(value["truncated"], true);
    assert_eq!(value["total"], 3);
}

#[test]
fn terminal_output_escapes_untrusted_keys_values_and_controls() {
    use splunk_cli::output::render;
    let payload = json!({"items": [{"\u{1b}[2J\n\u{9b}31m": "\u{202e}value\u{7f}"}], "total": 1, "next_offset": null});
    let rendered = render(&payload, false);
    assert!(!rendered.contains(['\u{1b}', '\u{9b}', '\u{202e}', '\u{7f}']));
    assert!(rendered.contains("\\u{1b}"));
}

#[test]
fn plaintext_remote_connections_require_explicit_opt_in() {
    let out = command(&["--url", "http://example.invalid:8089", "server", "info"])
        .env("SPLUNK_TOKEN", "secret")
        .output()
        .unwrap();
    let value = error(&out, 2, "usage");
    assert!(value["message"].as_str().unwrap().contains("--allow-http"));
}

#[test]
fn relative_xdg_config_home_is_ignored() {
    let out = command(&["config", "path"])
        .env_remove("SPLUNK_CONFIG")
        .env("XDG_CONFIG_HOME", "relative")
        .output()
        .unwrap();
    assert!(std::path::Path::new(data(&out)["path"].as_str().unwrap()).is_absolute());
}

#[tokio::test]
async fn splunk_warnings_survive_projection_and_quiet_without_leaking_credentials() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/server/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [{"name": "server", "content": {"version": "10"}}],
            "messages": [{"type": "WARN", "text": "partial test-secret\u{001b}[31m results"}]
        })))
        .mount(&server)
        .await;
    let out = run(&server, &["server", "info", "--quiet"]).await;
    assert_eq!(data(&out)["version"], "10");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("Warning: partial [REDACTED]"), "{stderr}");
    assert!(!stderr.contains("test-secret"));
    assert!(!stderr.contains('\u{001b}'));
}

#[test]
fn a_closed_pipeline_exits_quietly() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = command(&["schema"]).stdout(writer).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn profile_selection_persists_and_explicit_overrides_win() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[profiles.default]\nurl='https://default.example:8089'\n[profiles.prod]\nurl='https://prod.example:8089'\n").unwrap();
    let invoke = |args: &[&str]| {
        command(args)
            .env("SPLUNK_CONFIG", &config)
            .output()
            .unwrap()
    };
    assert_eq!(
        data(&invoke(&["profile", "use", "prod"]))["active_profile"],
        "prod"
    );
    assert_eq!(data(&invoke(&["config", "show"]))["profile"], "prod");
    assert_eq!(
        data(&invoke(&["config", "show", "--profile", "default"]))["profile"],
        "default"
    );
    let listed = data(&invoke(&["profile", "list"]));
    assert_eq!(listed["items"][1]["name"], "prod");
    assert_eq!(listed["items"][1]["active"], true);
    error(&invoke(&["profile", "use", "absent"]), 4, "not_found");
    error(
        &invoke(&["profile", "remove", "prod"]),
        8,
        "confirmation_required",
    );
    assert_eq!(
        data(&invoke(&["profile", "remove", "prod", "--dry-run"]))["dry_run"],
        true
    );
    assert_eq!(data(&invoke(&["config", "show"]))["profile"], "prod");
}

#[test]
fn offline_diagnostics_report_sources_without_claiming_authenticated_or_using_network() {
    let out = command(&["doctor", "--offline"])
        .env("SPLUNK_URL", "https://unreachable.invalid:8089")
        .env("SPLUNK_TOKEN", "private-token")
        .output()
        .unwrap();
    let report = data(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["offline"], true);
    assert_eq!(report["credentials"]["source"], "environment");
    assert_eq!(report["credentials"]["verified"], false);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("private-token"));
    let status = command(&["auth", "status", "--offline"])
        .env("SPLUNK_URL", "https://unreachable.invalid:8089")
        .env("SPLUNK_TOKEN", "private-token")
        .output()
        .unwrap();
    assert_eq!(data(&status)["authenticated"], Value::Null);
    let init = command(&["init"]).output().unwrap();
    assert!(
        error(&init, 2, "usage")["message"]
            .as_str()
            .unwrap()
            .contains("terminal")
    );
}

#[tokio::test]
async fn doctor_identifies_a_permission_failure_and_keeps_completed_checks() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .respond_with(
            ResponseTemplate::new(403)
                .set_body_json(json!({"messages":[{"text":"permission denied"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let out = run(&server, &["doctor"]).await;
    let failure = error(&out, 3, "auth");
    assert!(
        failure["hint"]
            .as_str()
            .unwrap()
            .contains("role permissions")
    );
    assert_eq!(failure["details"]["checks"][0]["status"], "ok");
    assert_eq!(failure["details"]["checks"][3]["check"], "authentication");
    assert_eq!(failure["details"]["checks"][3]["status"], "failed");
}

#[tokio::test]
async fn exports_preserve_values_and_requested_field_order_while_tables_fit_the_terminal() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/services/data/indexes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entry": [
            {"name":"main", "content":{"note":"a,\"b\"\nline", "totalEventCount":"1200", "currentDBSizeMB":"25", "ignored":"extra"}},
            {"name":"very-long-index-name-that-needs-truncation", "content":{"note":null,"totalEventCount":"0"}}
        ],"paging":{"total":2}}))).mount(&server).await;
    let csv = run(
        &server,
        &["indexes", "list", "--fields", "name,note", "-o", "csv"],
    )
    .await;
    assert!(
        csv.status.success(),
        "{}",
        String::from_utf8_lossy(&csv.stderr)
    );
    assert_eq!(
        String::from_utf8(csv.stdout).unwrap(),
        "name,note\nmain,\"a,\"\"b\"\"\nline\"\nvery-long-index-name-that-needs-truncation,\n"
    );
    let jsonl = run(
        &server,
        &["indexes", "list", "--fields", "name", "-o", "jsonl"],
    )
    .await;
    assert!(jsonl.status.success());
    let lines: Vec<Value> = String::from_utf8(jsonl.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"name":"main"}),
            json!({"name":"very-long-index-name-that-needs-truncation"})
        ]
    );
    let mut cmd = command(&["indexes", "list", "-o", "table"]);
    cmd.env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "test-secret")
        .env("COLUMNS", "56");
    let text = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(
        text.status.success(),
        "{}",
        String::from_utf8_lossy(&text.stderr)
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.starts_with("NAME"), "{text}");
    assert!(!text.contains("ignored"));
    assert!(!text.contains("\"main\""));
    assert!(
        text.lines().all(|line| line.chars().count() <= 56),
        "{text}"
    );
    assert!(text.contains('…'));
}

#[test]
fn spl_files_and_stdin_share_validation_and_dry_run_never_submits() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("query.spl");
    std::fs::write(&file, "\u{feff}| makeresults\n| eval message=\"hello\"\n").unwrap();
    let out = command(&["search", "--file", file.to_str().unwrap(), "--dry-run"])
        .env("SPLUNK_URL", "https://offline.invalid:8089")
        .output()
        .unwrap();
    assert_eq!(
        data(&out)["parameters"]["search"],
        "| makeresults\n| eval message=\"hello\""
    );
    let mut child = command(&["jobs", "create", "--file", "-", "--dry-run"])
        .env("SPLUNK_URL", "https://offline.invalid:8089")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"index=main\n| head 2\n")
        .unwrap();
    assert_eq!(
        data(&child.wait_with_output().unwrap())["parameters"]["search"],
        "search index=main\n| head 2"
    );
    error(
        &command(&["search", "index=main", "--file", file.to_str().unwrap()])
            .output()
            .unwrap(),
        2,
        "usage",
    );
    error(
        &command(&[
            "search",
            "--cursor",
            "job-1:2",
            "--file",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap(),
        2,
        "usage",
    );
    std::fs::write(&file, vec![b'x'; 1024 * 1024 + 1]).unwrap();
    error(
        &command(&["search", "--file", file.to_str().unwrap(), "--dry-run"])
            .output()
            .unwrap(),
        2,
        "usage",
    );
}

#[tokio::test]
async fn watch_polls_an_existing_job_and_keeps_progress_off_stdout() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let server = MockServer::start().await;
    let calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET")).and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(move |_: &wiremock::Request| {
            let done = calls.fetch_add(1, Ordering::SeqCst) > 0;
            ResponseTemplate::new(200).set_body_json(entries(json!({"isDone":done,"dispatchState":if done {"DONE"} else {"RUNNING"},"doneProgress":if done {1.0} else {0.5},"scanCount":"20","resultCount":"3"})))
        }).expect(3).mount(&server).await;
    let out = run(
        &server,
        &[
            "jobs",
            "watch",
            "job-1",
            "--interval",
            "1",
            "--wait-timeout",
            "5",
        ],
    )
    .await;
    assert_eq!(data(&out)["job_id"], "job-1");
    assert_eq!(data(&out)["dispatchState"], "DONE");
    let progress = String::from_utf8(out.stderr).unwrap();
    assert!(progress.contains("RUNNING"), "{progress}");
    assert!(progress.contains("50%"), "{progress}");
    let out = run(&server, &["jobs", "wait", "job-1", "--quiet"]).await;
    assert_eq!(data(&out)["isDone"], true);
    assert!(out.stderr.is_empty());
    // Three GETs across the two commands, no submission or cancel request.
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn bounded_export_reads_pages_of_one_job_and_returns_a_continuation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone":true,"resultCount":"5"}))),
        )
        .expect(1)
        .mount(&server)
        .await;
    for (offset, count, items) in [
        ("0", "3", json!([{"n":"1"},{"n":"2"},{"n":"3"}])),
        ("2", "2", json!([{"n":"3"},{"n":"4"}])),
    ] {
        Mock::given(method("GET"))
            .and(path(
                "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
            ))
            .and(query_param("offset", offset))
            .and(query_param("count", count))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"results":items,"preview":false})),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let out = run(
        &server,
        &[
            "jobs",
            "export",
            "job-1",
            "--max-results",
            "3",
            "--page-size",
            "2",
        ],
    )
    .await;
    let value = data(&out);
    assert_eq!(value["items"], json!([{"n":"1"},{"n":"2"},{"n":"3"}]));
    assert_eq!(value["job_id"], "job-1");
    assert_eq!(value["has_more"], true);
    assert!(value["next_cursor"].as_str().unwrap().starts_with("v1."));
    assert_eq!(value["next_offset"], 3);
    assert_eq!(value["limit"], 3);
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == "GET")
    );
}

#[test]
fn new_command_contracts_describe_effects_bounded_exports_and_offline_auth() {
    let spec = data(&command(&["schema"]).output().unwrap());
    let commands = spec["commands"].as_array().unwrap();
    let find = |name: &str| commands.iter().find(|c| c["name"] == name).unwrap();
    for name in ["init", "profile use", "profile remove"] {
        assert_eq!(find(name)["effects"], "idempotent");
    }
    assert_eq!(
        find("jobs export")["pagination"]["limit_arg"],
        "--max-results"
    );
    assert_eq!(find("profile list")["cardinality"], "bounded");
    let auth = jsonschema::validator_for(&find("auth status")["stdout_schema"]).unwrap();
    assert!(auth.is_valid(&json!({"authenticated":null,"offline":true,"profile":"default","url":"https://host:8089/","credentials":{"source":"environment","available":true,"verified":false,"method":"token"}})));
    let removal = jsonschema::validator_for(&find("profile remove")["stdout_schema"]).unwrap();
    assert!(removal.is_valid(
        &json!({"dry_run":true,"profile":"work","action":"remove","url":"https://host:8089"})
    ));
}

#[tokio::test]
async fn authorization_diagnostics_redact_encoded_basic_credentials_and_explain_permissions() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/server/info"))
        .respond_with(ResponseTemplate::new(403).set_body_json(
            json!({"messages":[{"text":"Rejected Basic dXNlcjpwYXNzd29yZA== password"}]}),
        ))
        .mount(&server)
        .await;
    let mut cmd = command(&["server", "info"]);
    cmd.env("SPLUNK_URL", server.uri())
        .env("SPLUNK_USERNAME", "user")
        .env("SPLUNK_PASSWORD", "password");
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    let failure = error(&out, 3, "auth");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("dXNlcjpwYXNzd29yZA=="));
    assert!(
        failure["hint"]
            .as_str()
            .unwrap()
            .contains("role permissions")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_preserves_the_job_and_returns_recovery_details() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone":false,"dispatchState":"RUNNING"}))),
        )
        .mount(&server)
        .await;
    let mut child = command(&["jobs", "watch", "job-1", "--quiet", "--interval", "60"])
        .env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "test-secret")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while server.received_requests().await.unwrap().is_empty()
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    while child.try_wait().unwrap().is_none() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    let failure = error(&child.wait_with_output().unwrap(), 130, "interrupted");
    assert_eq!(failure["details"]["job_id"], "job-1");
    assert!(
        failure["hint"]
            .as_str()
            .unwrap()
            .contains("jobs results job-1")
    );
    assert!(
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|r| r.method == "GET")
    );
}

#[test]
fn profile_previews_hide_invalid_urls_and_settings_can_be_removed_without_keyring_access() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "[profiles.work]\nurl='https://user:private-secret@host:8089'\n",
    )
    .unwrap();
    let invoke = |args: &[&str]| {
        command(args)
            .env("SPLUNK_CONFIG", &config)
            .output()
            .unwrap()
    };
    let listed = data(&invoke(&["profile", "list"]));
    assert_eq!(listed["items"][0]["valid"], false);
    assert_eq!(listed["items"][0]["url"], Value::Null);
    let preview = data(&invoke(&["profile", "remove", "work", "--dry-run"]));
    assert_eq!(preview["url"], Value::Null);
    assert!(!preview.to_string().contains("private-secret"));
    assert!(!dir.path().join("config.toml.lock").exists());
    error(&invoke(&["profile", "use", "work"]), 2, "usage");
    let removed = data(&invoke(&[
        "profile",
        "remove",
        "work",
        "--keep-credentials",
        "--yes",
    ]));
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["credentials_removed"], Value::Null);
    assert!(
        data(&invoke(&["profile", "list"]))["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn export_failure_never_emits_partial_records_and_empty_pages_stop_continuation() {
    for failure in [true, false] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(entries(json!({"isDone":true,"resultCount":"5"}))),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
            ))
            .and(query_param("offset", "0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"results":[{"n":"1"},{"n":"2"},{"n":"3"}]})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
            ))
            .and(query_param("offset", "2"))
            .respond_with(if failure {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200).set_body_json(json!({"results":[]}))
            })
            .expect(1)
            .mount(&server)
            .await;
        let out = run(
            &server,
            &[
                "jobs",
                "export",
                "job-1",
                "--max-results",
                "5",
                "--page-size",
                "2",
                "--output",
                if failure { "csv" } else { "json" },
            ],
        )
        .await;
        if failure {
            assert_eq!(error(&out, 5, "api")["details"]["job_id"], "job-1");
        } else {
            let value = data(&out);
            assert_eq!(value["items"], json!([{"n":"1"},{"n":"2"}]));
            assert_eq!(value["truncated"], true);
            assert_eq!(value["has_more"], false);
            assert_eq!(value["next_cursor"], Value::Null);
        }
    }
}

#[tokio::test]
async fn a_closed_stderr_pipeline_does_not_panic() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/services/server/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entry":[{"name":"server","content":{"version":"10"}}],"messages":[{"type":"WARN","text":"warning"}]})))
        .mount(&server).await;
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut cmd = command(&["server", "info"]);
    cmd.env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "fixture")
        .stderr(writer);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_still_works_while_fetching_results_after_waiting() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/servicesNS/nobody/search/search/jobs"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sid":"job-1"})))
        .mount(&server)
        .await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_secs(30))
                .set_body_json(json!({"results":[]})),
        )
        .mount(&server)
        .await;
    let mut child = command(&["search", "| makeresults", "--quiet"])
        .env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "fixture")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .any(|r| r.url.path().ends_with("/results"))
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    while child.try_wait().unwrap().is_none() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    assert_eq!(
        error(&child.wait_with_output().unwrap(), 130, "interrupted")["details"]["job_id"],
        "job-1"
    );
}

#[tokio::test]
async fn export_byte_bound_returns_records_and_a_precise_continuation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone":true,"resultCount":"5000"}))),
        )
        .mount(&server)
        .await;
    let row = json!({"payload":"x".repeat(8192)});
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .respond_with(move |request: &wiremock::Request| {
            let offset: usize = request
                .url
                .query_pairs()
                .find(|(key, _)| key == "offset")
                .unwrap()
                .1
                .parse()
                .unwrap();
            ResponseTemplate::new(200)
                .set_body_json(json!({"results":vec![row.clone(); (5000-offset).min(1001)]}))
        })
        .mount(&server)
        .await;
    let out = run(&server, &["jobs", "export", "job-1"]).await;
    let value = data(&out);
    assert_eq!(value["items"].as_array().unwrap().len(), 4088);
    assert_eq!(value["next_offset"], 4088);
    assert!(value["next_cursor"].as_str().unwrap().starts_with("v1."));
    assert_eq!(value["byte_limit_reached"], true);
    assert_eq!(value["bounded"], true);
    assert!(serde_json::to_vec(&value["items"]).unwrap().len() <= 32 * 1024 * 1024);
}

#[tokio::test]
async fn splunk_error_text_is_actionable_redacted_and_keeps_job_recovery() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET"))
        .and(path(
            "/servicesNS/nobody/search/search/v2/jobs/job-1/results",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({"messages":[{"type":"ERROR","text":"Lookup missing; supplied test-secret"}]}),
        ))
        .mount(&server)
        .await;
    let failure = error(&run(&server, &["jobs", "results", "job-1"]).await, 5, "api");
    assert_eq!(failure["message"], "Lookup missing; supplied [REDACTED]");
    assert!(
        failure["hint"]
            .as_str()
            .unwrap()
            .contains("jobs results job-1")
    );
}

#[tokio::test]
async fn repeated_splunk_warnings_are_shown_once_per_invocation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry":[{"name":"job-1","content":{"isDone":true,"resultCount":"1"}}],
            "results":[{"value":"one"}],"messages":[{"type":"WARN","text":"Same warning"}]
        })))
        .mount(&server)
        .await;
    let out = run(&server, &["jobs", "results", "job-1"]).await;
    assert_eq!(data(&out)["items"], json!([{"value":"one"}]));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches("Warning: Same warning")
            .count(),
        1
    );
}

#[cfg(unix)]
#[test]
fn config_updates_preserve_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("actual.toml");
    let alias = dir.path().join("config.toml");
    std::fs::write(
        &target,
        "[profiles.default]\nurl='https://old.example:8089'\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, &alias).unwrap();
    let out = command(&["config", "set", "--url", "https://new.example:8089"])
        .env("SPLUNK_CONFIG", &alias)
        .output()
        .unwrap();
    assert_eq!(data(&out)["saved"], true);
    assert!(alias.is_symlink());
    assert!(
        std::fs::read_to_string(&target)
            .unwrap()
            .contains("https://new.example:8089")
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_return_structured_errors_instead_of_panicking() {
    use std::os::unix::ffi::OsStringExt;
    let path = std::ffi::OsString::from_vec(b"/tmp/splunk-\xff".to_vec());
    let out = command(&["config", "path"])
        .env("SPLUNK_CONFIG", &path)
        .output()
        .unwrap();
    error(&out, 2, "usage");
    let out = command(&[
        "config",
        "show",
        "--url",
        "https://example.invalid:8089",
        "--ca-cert",
    ])
    .arg(path)
    .output()
    .unwrap();
    error(&out, 2, "usage");
}

#[cfg(unix)]
#[tokio::test]
async fn ctrl_c_interrupts_a_blocked_output_writer() {
    use std::io::Read;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/search/search/jobs/job-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(entries(json!({"isDone":true,"large":"x".repeat(512*1024)}))),
        )
        .mount(&server)
        .await;
    let mut child = command(&["jobs", "wait", "job-1", "--quiet"])
        .env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "fixture")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let reading = tokio::task::spawn_blocking(move || {
        child
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut [0u8; 1])
            .unwrap();
        child
    });
    let mut child = match tokio::time::timeout(std::time::Duration::from_secs(10), reading).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status()
                .unwrap();
            panic!("No output within 10 seconds");
        }
    };
    Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while child.try_wait().unwrap().is_none() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    if child.try_wait().unwrap().is_none() {
        child.kill().unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(130));
    let stderr = String::from_utf8(out.stderr).unwrap();
    let error: Value = serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
    assert_eq!(error["error"]["kind"], "interrupted");
    assert_eq!(error["error"]["details"]["job_id"], "job-1");
}

#[test]
fn text_usage_errors_keep_readable_lines_and_one_error_prefix() {
    let out = command(&["--output", "text", "--unknown"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.starts_with("Error: unexpected argument"), "{text}");
    assert!(text.contains("\n\nUsage:"), "{text}");
    assert!(!text.contains("\\n"));
}

#[tokio::test]
async fn json_errors_escape_terminal_controls_without_changing_decoded_messages() {
    let server = MockServer::start().await;
    let message = "Rejected \u{009b}31m\u{202e}value";
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"messages":[{"text":message}]})),
        )
        .mount(&server)
        .await;
    let out = run(&server, &["server", "info", "--output", "json"]).await;
    assert_eq!(error(&out, 2, "usage")["message"], message);
    assert!(!String::from_utf8_lossy(&out.stderr).contains(['\u{009b}', '\u{202e}']));
}

#[test]
fn missing_ca_certificates_have_configuration_context_and_recovery_hints() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["doctor", "--offline"][..], &["config", "set"]] {
        let mut cmd = command(args);
        cmd.env("SPLUNK_CONFIG", dir.path().join("config.toml"));
        cmd.args([
            "--url",
            "https://example.invalid:8089",
            "--ca-cert",
            "/nonexistent/splunk-cli-missing-ca.pem",
        ])
        .env("SPLUNK_TOKEN", "fixture");
        let failure = error(&cmd.output().unwrap(), 2, "usage");
        assert!(
            failure["message"]
                .as_str()
                .unwrap()
                .contains("CA certificate")
        );
        assert!(failure["hint"].as_str().unwrap().contains("--ca-cert"));
    }
}

#[cfg(windows)]
#[tokio::test]
async fn detached_windows_processes_can_wait_without_a_console_handler() {
    use std::os::windows::process::CommandExt;
    let server = MockServer::start().await;
    completed(&server).await;
    let mut cmd = command(&["jobs", "wait", "job-1", "--quiet"]);
    cmd.creation_flags(0x00000008) // DETACHED_PROCESS: no console for Ctrl-C registration.
        .env("SPLUNK_URL", server.uri())
        .env("SPLUNK_TOKEN", "fixture");
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(data(&out)["job_id"], "job-1");
}

#[tokio::test]
async fn raw_event_tables_show_event_context_without_internal_splunk_columns() {
    let server = MockServer::start().await;
    completed(&server).await;
    Mock::given(method("GET")).and(path("/servicesNS/nobody/search/search/v2/jobs/job-1/results"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results":[{"_raw":"raw-message","_time":"2026-11-03T12:00:00Z","host":"fixture","_bkt":"internal-bucket","_cd":"internal-position"}]})))
        .mount(&server).await;
    let out = run(&server, &["jobs", "results", "job-1", "--output", "text"]).await;
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("raw-message"));
    assert!(text.contains("_TIME"));
    assert!(!text.contains("_BKT"));
    assert!(!text.contains("internal-bucket"));
}

#[tokio::test]
async fn file_login_integrates_with_active_profiles_diagnostics_and_scoped_removal() {
    use std::io::Write;
    use std::process::Stdio;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/authentication/current-context"))
        .and(header("authorization", "Bearer file-test-token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(entries(json!({"username": "test"}))),
        )
        .expect(3)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let config = config.to_str().unwrap().to_owned();
    let url = server.uri();
    let first = tokio::task::spawn_blocking(move || {
        let login = |name: &str| {
            let mut child = command(&[
                "init",
                "--profile",
                name,
                "--config",
                &config,
                "--url",
                &url,
                "--web-url",
                "https://web.invalid/splunk/",
                "--token-stdin",
                "--insecure-storage",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"file-test-token\n")
                .unwrap();
            data(&child.wait_with_output().unwrap())
        };
        assert_eq!(login("work")["credential_store"], "file");
        assert_eq!(login("other")["credential_store"], "file");
        config
    })
    .await
    .unwrap();
    let invoke = |args: &[&str]| {
        let mut all = vec!["--config", &first];
        all.extend_from_slice(args);
        command(&all).output().unwrap()
    };
    data(&invoke(&["profile", "use", "work"]));
    let status = data(&invoke(&["auth", "status", "--offline"]));
    assert_eq!(status["profile"], "work");
    assert_eq!(status["credentials"]["source"], "file");
    assert_eq!(status["credentials"]["selection"], "saved");
    assert_eq!(status["credentials"]["expiry_status"], "unknown");
    error(&invoke(&["auth", "migrate", "--to", "file"]), 2, "usage");
    let migration = data(&invoke(&[
        "auth",
        "migrate",
        "--to",
        "file",
        "--insecure-storage",
    ]));
    assert_eq!(migration["changed"], false);
    assert_eq!(migration["credential_store"], "file");

    assert!(status["authenticated"].is_null());
    let doctor = data(&invoke(&["doctor", "--offline"]));
    assert_eq!(doctor["credentials"]["source"], "file");
    assert_eq!(
        data(&invoke(&["config", "show"]))["web_url"],
        "https://web.invalid/splunk/"
    );
    let config = first.clone();
    let online = tokio::task::spawn_blocking(move || {
        command(&["--config", &config, "auth", "status"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(data(&online)["authenticated"], true);
    let preview = data(&invoke(&[
        "profile",
        "rename",
        "work",
        "renamed",
        "--dry-run",
    ]));
    assert_eq!(preview["dry_run"], true);
    assert_eq!(
        data(&invoke(&["auth", "status", "--offline"]))["profile"],
        "work"
    );
    let renamed = data(&invoke(&["profile", "rename", "work", "renamed"]));
    assert_eq!(renamed["credentials_moved"], 1);
    let status = data(&invoke(&["auth", "status", "--offline"]));
    assert_eq!(status["profile"], "renamed");
    assert_eq!(status["credentials"]["source"], "file");
    let saved = std::fs::read(dir.path().join("credentials.json")).unwrap();
    let removed = data(&invoke(&["profile", "remove", "renamed", "--yes"]));
    assert_eq!(removed["credentials_removed"], true);
    // A previously unavailable store may later expose an obsolete entry.
    // The tombstone must prevent selection, while logout can still clean it.
    std::fs::write(dir.path().join("credentials.json"), saved).unwrap();
    let stale = |args: &[&str]| {
        command(&[
            "--config",
            &first,
            "--profile",
            "renamed",
            "--url",
            &server.uri(),
        ])
        .args(args)
        .output()
        .unwrap()
    };
    error(&stale(&["auth", "status", "--offline"]), 3, "auth");
    assert_eq!(data(&stale(&["auth", "logout"]))["removed"], true);
    let remaining: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("credentials.json")).unwrap())
            .unwrap();
    assert_eq!(remaining.as_object().unwrap().len(), 1);
    data(&invoke(&["profile", "use", "other"]));
    assert_eq!(
        data(&invoke(&["auth", "status", "--offline"]))["credentials"]["source"],
        "file"
    );
    data(&invoke(&["profile", "remove", "other", "--yes"]));
    let remaining: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("credentials.json")).unwrap())
            .unwrap();
    assert!(remaining.as_object().unwrap().is_empty());
    let schema = data(&command(&["schema", "init"]).output().unwrap());
    assert!(
        schema["commands"][0]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|arg| arg["name"] == "--browser")
    );
}

#[test]
fn config_cannot_collide_with_the_credential_store() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("credentials.json");
    let out = command(&[
        "auth",
        "login",
        "--url",
        "https://splunk.invalid:8089",
        "--config",
        config.to_str().unwrap(),
        "--token-stdin",
        "--insecure-storage",
    ])
    .output()
    .unwrap();
    let failure = error(&out, 2, "usage");
    assert!(failure["message"].as_str().unwrap().contains("reserved"));
    assert!(!config.exists());
}

#[cfg(windows)]
#[test]
fn terminating_windows_login_closes_its_browser_and_removes_the_private_profile() {
    use std::{
        io::Read,
        time::{Duration, Instant},
    };
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready");
    let source = dir.path().join("fixture.rs");
    let browser = dir.path().join("fixture-chromium.exe");
    std::fs::write(&source, r#"
fn main() {
    let profile = std::env::args().find_map(|a| a.strip_prefix("--user-data-dir=").map(str::to_owned)).unwrap();
    std::fs::create_dir_all(&profile).unwrap();
    // Publish atomically: the test polls for the file and must never read it half-written.
    let ready = std::env::var("BROWSER_TEST_READY").unwrap();
    std::fs::write(format!("{ready}.tmp"), format!("{}\n{}\n", std::process::id(), profile)).unwrap();
    std::fs::rename(format!("{ready}.tmp"), ready).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(60));
}
"#).unwrap();
    assert!(
        Command::new("rustc")
            .args(["--crate-name", "fixture_chromium"])
            .arg(&source)
            .arg("-o")
            .arg(&browser)
            .status()
            .unwrap()
            .success()
    );
    struct Cleanup {
        cli: std::process::Child,
        ready: std::path::PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.cli.kill();
            let _ = self.cli.wait();
            if let Ok(text) = std::fs::read_to_string(&self.ready) {
                let mut lines = text.lines();
                if let Some(pid) = lines.next() {
                    let _ = Command::new("taskkill.exe")
                        .args(["/PID", pid, "/T", "/F"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
                if let Some(profile) = lines.next() {
                    let _ = std::fs::remove_dir_all(profile);
                }
            }
        }
    }
    let mut cleanup = Cleanup {
        cli: command(&[
            "auth",
            "login",
            "--method",
            "browser",
            "--browser",
            browser.to_str().unwrap(),
            "--url",
            "https://splunk.invalid:8089",
            "--insecure-storage",
            "--config",
            dir.path().join("config.toml").to_str().unwrap(),
        ])
        .env("BROWSER_TEST_READY", &ready)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap(),
        ready,
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cleanup.ready.exists() {
        if cleanup.cli.try_wait().unwrap().is_some() {
            let mut stderr = String::new();
            cleanup
                .cli
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            panic!("Windows browser fixture did not start: {stderr}");
        }
        assert!(Instant::now() < deadline, "Windows browser did not start");
        std::thread::sleep(Duration::from_millis(25));
    }
    let text = std::fs::read_to_string(&cleanup.ready).unwrap();
    let mut lines = text.lines();
    let pid = lines.next().unwrap();
    let profile = std::path::PathBuf::from(lines.next().unwrap());
    cleanup.cli.kill().unwrap();
    cleanup.cli.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(12);
    while profile.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !profile.exists(),
        "Windows private profile survived CLI termination"
    );
    let alive = Command::new("tasklist.exe")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&alive.stdout).contains(&format!("\"{pid}\"")),
        "Windows browser survived CLI termination"
    );
    assert!(!dir.path().join("config.toml").exists());
}

/// PowerShell 7 sends even 127.0.0.1 requests to `HTTP_PROXY`, so the bridge
/// must reach the browser's DevTools endpoint with the proxy switched off.
#[cfg(windows)]
#[test]
fn windows_bridge_reaches_devtools_directly_when_a_proxy_is_configured() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::{Arc, Mutex},
    };
    // Read a request's head and answer it, returning the request line.
    fn answer(stream: std::net::TcpStream, response: &str) -> String {
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap_or_default();
        let mut header = String::new();
        while reader.read_line(&mut header).is_ok_and(|read| read > 2) {
            header.clear();
        }
        let _ = reader.get_mut().write_all(response.as_bytes());
        request_line.trim_end().to_owned()
    }

    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("devtools.log");
    let source = dir.path().join("fixture.rs");
    let browser = dir.path().join("fixture-chromium.exe");
    std::fs::write(&source, r#"
use std::io::{BufRead, BufReader, Write};
fn main() {
    let port: u16 = std::env::args().find_map(|a| a.strip_prefix("--remote-debugging-port=").map(|p| p.parse().unwrap())).unwrap();
    let log = std::env::var("BROWSER_TEST_LOG").unwrap();
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(|| { std::thread::sleep(std::time::Duration::from_secs(60)); std::process::exit(0) });
    for stream in listener.incoming() {
        let mut reader = BufReader::new(stream.unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut header = String::new();
        while reader.read_line(&mut header).map(|read| read > 2).unwrap_or(false) { header.clear(); }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
        file.write_all(request_line.as_bytes()).unwrap();
        let body = format!("{{\"webSocketDebuggerUrl\":\"ws://127.0.0.1:{port}/devtools/browser/test\"}}");
        let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = reader.get_mut().write_all(response.as_bytes());
    }
}
"#).unwrap();
    assert!(
        Command::new("rustc")
            .args(["--crate-name", "fixture_chromium"])
            .arg(&source)
            .arg("-o")
            .arg(&browser)
            .status()
            .unwrap()
            .success()
    );

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let proxied = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&proxied);
    std::thread::spawn(move || {
        for stream in proxy.incoming().flatten() {
            let line = answer(
                stream,
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            recorded.lock().unwrap().push(line);
        }
    });

    // Only the directory holding pwsh.exe on PATH, so the CLI runs the bridge
    // under PowerShell 7 rather than Windows PowerShell.
    let pwsh = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|path| path.join("pwsh.exe"))
        .find(|path| path.is_file())
        .expect("pwsh.exe on PATH");
    let out = command(&[
        "auth",
        "login",
        "--method",
        "browser",
        "--browser",
        browser.to_str().unwrap(),
        "--url",
        "https://splunk.invalid:8089",
        "--insecure-storage",
        "--config",
        dir.path().join("config.toml").to_str().unwrap(),
    ])
    .env("PATH", pwsh.parent().unwrap())
    .env("BROWSER_TEST_LOG", &log)
    .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
    .env("HTTP_PROXY", &proxy_url)
    .env("HTTPS_PROXY", &proxy_url)
    .env("ALL_PROXY", &proxy_url)
    .env_remove("NO_PROXY")
    .env_remove("no_proxy")
    .output()
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the fixture cannot complete sign-in");

    let direct = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        direct.contains("GET /json/version "),
        "the bridge never reached the DevTools endpoint directly: {stderr}"
    );
    assert!(
        direct.contains("GET /devtools/browser/test "),
        "the bridge never opened the DevTools socket directly: {stderr}"
    );
    let proxied = proxied.lock().unwrap();
    assert!(
        !proxied.iter().any(|line| line.contains("127.0.0.1")),
        "loopback DevTools traffic went through the proxy: {proxied:?}"
    );
}

#[test]
fn offline_auth_reports_expiry_as_an_unverified_token_claim() {
    let out = command(&[
        "auth",
        "status",
        "--offline",
        "--url",
        "https://splunk.invalid:8089",
    ])
    .env("SPLUNK_TOKEN", "eyJhbGciOiJub25lIn0.eyJleHAiOjF9.synthetic")
    .output()
    .unwrap();
    let status = data(&out);
    assert_eq!(status["credentials"]["expires_at"], 1);
    assert_eq!(status["credentials"]["expiry_status"], "expired");
    assert_eq!(
        status["credentials"]["expiry_source"],
        "unverified_token_claim"
    );
    assert_eq!(status["credentials"]["verified"], false);
    assert!(status["authenticated"].is_null());
}

#[test]
fn individual_saved_settings_can_be_reset_without_deleting_the_profile() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let config = config.to_str().unwrap();
    data(
        &command(&[
            "--config",
            config,
            "--profile",
            "work",
            "config",
            "set",
            "--url",
            "https://splunk.invalid:8089",
            "--app",
            "custom",
            "--timeout",
            "61",
        ])
        .output()
        .unwrap(),
    );
    let before = std::fs::read(config).unwrap();
    let preview = data(
        &command(&[
            "--config",
            config,
            "--profile",
            "work",
            "config",
            "unset",
            "app",
            "timeout",
            "--dry-run",
        ])
        .output()
        .unwrap(),
    );
    assert_eq!(preview["changed"], true);
    assert_eq!(std::fs::read(config).unwrap(), before);
    data(
        &command(&[
            "--config",
            config,
            "--profile",
            "work",
            "config",
            "unset",
            "app",
            "timeout",
        ])
        .output()
        .unwrap(),
    );
    let settings = data(
        &command(&["--config", config, "--profile", "work", "config", "show"])
            .output()
            .unwrap(),
    );
    assert_eq!(settings["app"], "search");
    assert_eq!(settings["timeout"], 30);
    assert_eq!(settings["url"], "https://splunk.invalid:8089/");
    let again = data(
        &command(&[
            "--config",
            config,
            "--profile",
            "work",
            "config",
            "unset",
            "app",
            "timeout",
        ])
        .output()
        .unwrap(),
    );
    assert_eq!(again["changed"], false);
}

#[test]
fn maintenance_commands_declare_effects_and_result_shapes() {
    for path in [
        ["auth", "migrate"],
        ["profile", "rename"],
        ["config", "unset"],
    ] {
        let contract = data(&command(&["schema", path[0], path[1]]).output().unwrap());
        let item = &contract["commands"][0];
        assert_eq!(item["effects"], "idempotent");
        assert!(item["stdout_schema"]["properties"]["changed"].is_object());
        assert!(
            item["args"]
                .as_array()
                .unwrap()
                .iter()
                .any(|arg| arg["name"] == "--dry-run")
        );
    }
}

#[cfg(unix)]
#[test]
fn canceling_browser_login_terminates_the_browser_and_removes_its_private_profile() {
    use std::os::unix::fs::PermissionsExt;
    use std::{
        path::PathBuf,
        process::{Child, Stdio},
        time::{Duration, Instant},
    };
    struct Cleanup {
        cli: Option<Child>,
        browser: Option<String>,
        profile: Option<PathBuf>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(child) = self.cli.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(pid) = &self.browser {
                let _ = Command::new("kill")
                    .args(["-KILL", pid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            if let Some(path) = &self.profile {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let browser = dir.path().join("fixture-chromium");
    let ready = dir.path().join("ready");
    std::fs::write(&browser,"#!/bin/sh\nfor arg in \"$@\"; do\ncase \"$arg\" in --user-data-dir=*) printf '%s\\n' \"${arg#*=}\" > \"$BROWSER_TEST_READY\";; esac\ndone\nprintf '%s\\n' \"$$\" >> \"$BROWSER_TEST_READY\"\nexec sleep 60\n").unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = command(&[
        "auth",
        "login",
        "--method",
        "browser",
        "--browser",
        browser.to_str().unwrap(),
        "--url",
        "https://splunk.invalid:8089",
        "--config",
        dir.path().join("config.toml").to_str().unwrap(),
        "--insecure-storage",
    ])
    .env("BROWSER_TEST_READY", &ready)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    let mut cleanup = Cleanup {
        cli: Some(child),
        browser: None,
        profile: None,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let contents = loop {
        if let Ok(contents) = std::fs::read_to_string(&ready)
            && contents.lines().count() == 2
        {
            break contents;
        }
        assert!(Instant::now() < deadline, "Browser did not start");
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut lines = contents.lines();
    cleanup.profile = Some(lines.next().unwrap().into());
    cleanup.browser = Some(lines.next().unwrap().into());
    assert!(
        Command::new("kill")
            .args(["-INT", &cleanup.cli.as_ref().unwrap().id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    while cleanup.cli.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "Browser cancellation did not finish"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = cleanup.cli.take().unwrap().wait_with_output().unwrap();
    error(&out, 130, "interrupted");
    assert!(
        !cleanup.profile.as_ref().unwrap().exists(),
        "Private browser profile survived cancellation"
    );
    assert!(
        !dir.path().join("config.toml").exists(),
        "Canceled login saved connection state"
    );
}

#[test]
fn tui_snapshot_is_offline_and_live_mode_requires_a_terminal() {
    let snapshot = command(&["tui", "--demo", "--snapshot"])
        .env("SPLUNK_CONFIG", "/dev/null/missing-config")
        .output()
        .unwrap();
    assert!(snapshot.status.success());
    let text = String::from_utf8(snapshot.stdout).unwrap();
    assert!(text.contains("Offline sample"));
    assert!(text.contains("demo-1842"));
    assert!(!text.contains('\x1b'));
    let live = command(&["tui"]).output().unwrap();
    assert_eq!(live.status.code(), Some(2));
    assert!(live.stdout.is_empty());
    assert!(
        String::from_utf8(live.stderr)
            .unwrap()
            .contains("requires terminal")
    );
}
