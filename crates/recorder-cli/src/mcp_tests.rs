use std::fs::{self, Permissions};
use std::io::{self, Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use recorder_core::label::Label;
use recorder_core::row::Agent;
use recorder_store::home::RecorderHome;
use serde_json::Value;

use crate::mcp::{
    AGENT_CLOSED, MESSAGE_TOO_LONG, Names, Recording, SERVER_EXITED, UNREADABLE_MESSAGE,
};
use crate::mcp_relay::relay;
use crate::report::{ReportRequest, run_report};
use crate::testing::{TestDir, kept_details, recorded_rows};
use crate::ui::Look;

/// Keeps every line it gets in the file named by its first argument and answers the
/// requests whose ids it knows.
const FAKE_SERVER: &str = r#"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$1"
  case "$line" in
    *'"id":0,'*) printf '%s\n' '{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"fake","version":"1"}}}' ;;
    *'"id":1,'*) printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[{"type":"text","text":"127.0.0.1 localhost"}],"isError":false}}' ;;
    *'"id":"b",'*) printf '%s\n' '{"jsonrpc":"2.0","id":"b","result":{"content":[{"type":"text","text":"no such file"}],"isError":true}}' ;;
  esac
done
"#;

const CURRENT_CALL: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/hosts"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"billing","version":"1.2.0"}}}}"#;

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<u8>>>);

impl Sent {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for Sent {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Run {
    scratch: TestDir,
    home: RecorderHome,
    sent: Sent,
}

impl Run {
    fn new(config: &str) -> Self {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        if !config.is_empty() {
            fs::write(home.config_path(), config).unwrap();
        }
        Self {
            scratch,
            home,
            sent: Sent::default(),
        }
    }

    fn recording(&self) -> Arc<Recording> {
        let names = Names {
            agent: Agent::named(Label::parse("billing-bot").unwrap()).unwrap(),
            server: Label::parse("files").unwrap(),
            run: None,
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            cwd: "/repo".to_owned(),
            session: "0123456789abcdef0123456789abcdef".to_owned(),
        };
        Arc::new(Recording::open(self.scratch.home(), names).unwrap())
    }

    fn received_path(&self) -> std::path::PathBuf {
        self.scratch.path().join("received.txt")
    }

    fn received(&self) -> String {
        fs::read_to_string(self.received_path()).unwrap_or_default()
    }

    fn fake_server(&self) -> Child {
        shell(FAKE_SERVER, &self.received_path())
    }

    fn through(&self, server: Child, lines: &[&str]) -> &'static str {
        self.through_open(&self.recording(), server, lines)
    }

    fn through_open(
        &self,
        recording: &Arc<Recording>,
        server: Child,
        lines: &[&str],
    ) -> &'static str {
        let mut input = lines.join("\n");
        input.push('\n');
        let input = Cursor::new(input.into_bytes());
        relay(recording, input, self.sent.clone(), server)
    }

    fn rows(&self) -> Vec<Value> {
        recorded_rows(&self.home)
    }

    fn kinds(&self) -> Vec<String> {
        self.rows()
            .iter()
            .map(|row| row["kind"].as_str().unwrap().to_owned())
            .collect()
    }

    fn errors(&self) -> String {
        fs::read_to_string(self.home.errors_log_path()).unwrap_or_default()
    }

    fn lock_out_the_log(&self) {
        fs::set_permissions(self.home.log_dir(), Permissions::from_mode(0o750)).unwrap();
    }
}

fn shell(script: &str, argument: &Path) -> Child {
    Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(argument)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn a_call_in_the_current_form_is_recorded_and_passed_on_unchanged() {
    let run = Run::new("");
    let reason = run.through(run.fake_server(), &[CURRENT_CALL]);
    assert_eq!(reason, AGENT_CLOSED);
    assert_eq!(run.errors(), "");
    assert_eq!(run.received(), format!("{CURRENT_CALL}\n"));
    assert_eq!(
        run.sent.text(),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"resultType\":\"complete\",\"content\":[{\"type\":\"text\",\"text\":\"127.0.0.1 localhost\"}],\"isError\":false}}\n"
    );
    let rows = run.rows();
    assert_eq!(
        run.kinds(),
        ["session_start", "tool_call", "tool_result", "session_stop"]
    );
    assert!(rows.iter().all(|row| row["agent"] == "billing-bot"
        && row["session"] == "0123456789abcdef0123456789abcdef"
        && row["user"] == "dev"
        && row["cwd"] == "/repo"));
    assert_eq!(
        rows[0]["data"],
        serde_json::json!({"agent_version": "1.2.0", "source": "mcp", "server": "files", "client": "billing", "protocol": "2026-07-28"})
    );
    assert_eq!(rows[1]["data"]["tool"], "mcp__files__read_file");
    assert_eq!(rows[1]["data"]["call_id"], "1");
    assert_eq!(rows[2]["data"]["tool"], "mcp__files__read_file");
    assert_eq!(rows[2]["data"]["ok"], true);
    assert_eq!(rows[3]["data"]["reason"], "agent_closed");
    let stored = serde_json::to_string(&rows).unwrap();
    assert!(!stored.contains("/etc/hosts") && !stored.contains("localhost"));
    let kept: Vec<String> = kept_details(&run.home)
        .into_iter()
        .map(|detail| detail.text)
        .collect();
    assert_eq!(kept[0], r#"{"path":"/etc/hosts"}"#);
    assert!(kept[1].contains("127.0.0.1 localhost"));
}

#[test]
fn the_report_says_what_a_proxy_session_does_not_hold() {
    let run = Run::new("");
    run.through(run.fake_server(), &[CURRENT_CALL]);
    let request = ReportRequest {
        home: run.scratch.home(),
        session: None,
        list: false,
        share: false,
        look: Look::Plain,
        user_home: None,
    };
    let mut page = Vec::new();
    run_report(&request, &mut page).unwrap();
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("Agent: billing-bot 1.2.0"), "{page}");
    assert!(page.contains("MCP tools: files 1 call"), "{page}");
    assert!(page.contains("recorded by the MCP proxy"), "{page}");
    assert!(!page.contains("Prompts: 0"), "{page}");
    assert!(!page.contains("which permission mode"), "{page}");
}

#[test]
fn a_session_in_the_older_form_is_recorded_too() {
    let run = Run::new("");
    let lines = [
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"desk","version":"0.9"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "",
        r#"{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"read_file","arguments":{"path":"/missing"}}}"#,
    ];
    assert_eq!(run.through(run.fake_server(), &lines), AGENT_CLOSED);
    assert_eq!(run.errors(), "");
    assert_eq!(run.received(), format!("{}\n", lines.join("\n")));
    assert_eq!(run.sent.text().lines().count(), 2);
    let rows = run.rows();
    assert_eq!(
        run.kinds(),
        ["session_start", "tool_call", "tool_result", "session_stop"]
    );
    assert_eq!(rows[0]["data"]["client"], "desk");
    assert_eq!(rows[0]["data"]["agent_version"], "0.9");
    assert_eq!(rows[0]["data"]["protocol"], "2025-06-18");
    assert_eq!(rows[1]["data"]["call_id"], "b");
    assert_eq!(rows[2]["data"]["ok"], false);
}

#[test]
fn a_call_that_cannot_be_recorded_never_reaches_the_server() {
    let run = Run::new("");
    let recording = run.recording();
    run.lock_out_the_log();
    let reason = run.through_open(&recording, run.fake_server(), &[CURRENT_CALL]);
    assert_eq!(reason, AGENT_CLOSED);
    assert_eq!(run.received(), "");
    let answer: Value = serde_json::from_str(&run.sent.text()).unwrap();
    assert_eq!(answer["id"], 1);
    assert_eq!(answer["error"]["code"], -32000);
    assert!(run.errors().contains("row not written"));
    fs::set_permissions(run.home.log_dir(), Permissions::from_mode(0o700)).unwrap();
    assert_eq!(run.kinds(), Vec::<String>::new());
}

#[test]
fn with_pass_an_unrecorded_call_goes_through_and_leaves_a_gap() {
    let run = Run::new("[mcp]\non_write_failure = \"pass\"\n");
    let recording = run.recording();
    run.lock_out_the_log();
    run.through_open(&recording, run.fake_server(), &[CURRENT_CALL]);
    assert_eq!(run.received(), format!("{CURRENT_CALL}\n"));
    assert!(run.sent.text().contains(r#""id":1,"result""#));
    fs::set_permissions(run.home.log_dir(), Permissions::from_mode(0o700)).unwrap();
    assert_eq!(run.kinds(), Vec::<String>::new());
    let quiet_server = shell("cat > /dev/null", Path::new("unused"));
    let reason = run.through(quiet_server, &[r#"{"jsonrpc":"2.0","method":"ping"}"#]);
    assert_eq!(reason, AGENT_CLOSED);
    assert_eq!(run.kinds(), ["gap", "session_start", "session_stop"]);
    assert!(run.rows()[0]["data"]["missed"].as_u64().unwrap() >= 1);
}

#[test]
fn a_line_over_the_limit_ends_the_session_and_is_not_passed_on() {
    let run = Run::new("[mcp]\nmax_message_bytes = 64\n");
    let short = r#"{"jsonrpc":"2.0","method":"notifications/ready"}"#;
    let long = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{}"}}}}"#,
        "n".repeat(64)
    );
    let reason = run.through(run.fake_server(), &[short, &long, short]);
    assert_eq!(reason, MESSAGE_TOO_LONG);
    assert_eq!(run.received(), format!("{short}\n"));
    assert_eq!(run.kinds(), ["session_start", "session_stop"]);
    assert_eq!(run.rows()[1]["data"]["reason"], "message_too_long");
}

#[test]
fn a_line_that_is_not_one_message_ends_the_session() {
    let run = Run::new("");
    let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file"}}]"#;
    assert_eq!(
        run.through(run.fake_server(), &[batch, CURRENT_CALL]),
        UNREADABLE_MESSAGE
    );
    assert_eq!(run.received(), "");
    assert_eq!(run.kinds(), Vec::<String>::new());
}

#[test]
fn calls_beyond_the_open_limit_are_refused() {
    let run = Run::new("[mcp]\nmax_open_calls = 1\n");
    let call = |id: u8| {
        format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"slow"}}}}"#)
    };
    let (first, second) = (call(7), call(8));
    run.through(run.fake_server(), &[&first, &second]);
    assert_eq!(run.received(), format!("{first}\n"));
    let answer: Value = serde_json::from_str(&run.sent.text()).unwrap();
    assert_eq!(answer["id"], 8);
    assert_eq!(run.kinds(), ["session_start", "tool_call", "session_stop"]);
}

#[test]
fn the_session_ends_when_the_server_exits_first() {
    let run = Run::new("");
    let (reader, mut writer) = io::pipe().unwrap();
    writeln!(writer, "{CURRENT_CALL}").unwrap();
    let server = shell("IFS= read -r line; exit 0", Path::new("unused"));
    let reason = relay(&run.recording(), reader, run.sent.clone(), server);
    assert_eq!(reason, SERVER_EXITED);
    assert_eq!(run.kinds(), ["session_start", "tool_call", "session_stop"]);
    assert_eq!(run.rows()[2]["data"]["reason"], "server_exited");
    drop(writer);
}

#[test]
fn a_server_that_does_not_exit_is_stopped() {
    let run = Run::new("[mcp]\nstop_wait_ms = 50\n");
    let started = Instant::now();
    let server = shell("exec sleep 30", Path::new("unused"));
    let reason = run.through(server, &[r#"{"jsonrpc":"2.0","method":"ping"}"#]);
    assert_eq!(reason, AGENT_CLOSED);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(run.kinds(), ["session_start", "session_stop"]);
}

#[test]
fn a_line_from_the_server_that_cannot_be_read_is_passed_on_and_counted() {
    let run = Run::new("");
    let server = shell(
        "IFS= read -r line; printf '%s\\n' 'starting up'",
        Path::new("unused"),
    );
    run.through(server, &[r#"{"jsonrpc":"2.0","method":"ping"}"#]);
    assert_eq!(run.sent.text(), "starting up\n");
    assert!(run.errors().contains("could not be read"));
}
