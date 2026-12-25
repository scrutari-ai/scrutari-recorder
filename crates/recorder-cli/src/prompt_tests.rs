use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use recorder_core::label::Label;
use recorder_core::row::Agent;
use recorder_store::inspect::summarize;
use serde_json::Value;

use crate::journal::{Journal, Origin};
use crate::mcp::{AGENT_CLOSED, Names, Recording};
use crate::prompt::{PROMPT_RECORDED, PromptError, record};
use crate::steps::{Wanted, print_steps};
use crate::testing::{TestDir, kept_details, recorded_rows};

const RUN: &str = "run-7";
const PROMPT_SESSION: &str = "dddddddddddddddddddddddddddddddd";
const OPS_SESSION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn agent() -> Agent {
    Agent::named(Label::parse("test-agent").unwrap()).unwrap()
}

fn journal(scratch: &TestDir, config: &str) -> Journal {
    let home = scratch.home();
    home.prepare().unwrap();
    if !config.is_empty() {
        fs::write(home.config_path(), config).unwrap();
    }
    let origin = Origin {
        agent: agent(),
        user: "dev".to_owned(),
        host: "mac".to_owned(),
        cwd: "/repo".to_owned(),
        session: PROMPT_SESSION.to_owned(),
    };
    Journal::open(home, origin).unwrap()
}

fn run_label() -> Label {
    Label::parse(RUN).unwrap()
}

#[test]
fn a_prompt_is_one_short_session_of_its_run_and_comes_first_in_the_steps() {
    let scratch = TestDir::new();
    let journal = journal(&scratch, "");
    record(
        &journal,
        Some(&run_label()),
        &mut "Handle ticket T-1002".as_bytes(),
    )
    .unwrap();
    let names = Names {
        agent: agent(),
        server: Label::parse("ops").unwrap(),
        run: Some(run_label()),
        user: "dev".to_owned(),
        host: "mac".to_owned(),
        cwd: "/repo".to_owned(),
        session: OPS_SESSION.to_owned(),
    };
    let ops = Recording::open(scratch.home(), names).unwrap();
    ops.on_agent_line(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_ticket","arguments":{"id":"T-1002"}}}"#,
    );
    ops.on_server_line(
        br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"slow reports"}],"isError":false}}"#,
    );
    ops.close(AGENT_CLOSED);

    let rows = recorded_rows(&scratch.home());
    let kinds: Vec<&str> = rows
        .iter()
        .map(|row| row["kind"].as_str().unwrap())
        .collect();
    assert_eq!(&kinds[..3], ["session_start", "prompt", "session_stop"]);
    assert_eq!(rows[0]["data"]["source"], "agent");
    assert_eq!(rows[0]["data"]["run"], RUN);
    assert_eq!(rows[2]["data"]["reason"], PROMPT_RECORDED);
    for row in &rows[..3] {
        assert_eq!(row["session"], PROMPT_SESSION);
        assert_eq!(row["agent"], "test-agent");
    }
    assert!(rows[1]["data"]["content"]["hmac_sha256"].is_string());
    assert!(!rows[1].to_string().contains("T-1002"));

    let mut out = Vec::new();
    print_steps(&scratch.home(), &Wanted::Run(RUN.to_owned()), &mut out).unwrap();
    let steps: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(steps.len(), 3);
    assert_eq!(steps[0]["kind"], "prompt");
    assert_eq!(steps[0]["reported_by_agent"], true);
    assert_eq!(steps[0]["text"], "Handle ticket T-1002");
    assert_eq!(steps[0]["text_state"], "matches_record");
    assert_eq!(steps[1]["kind"], "tool_call");
    assert!(
        steps[1].get("reported_by_agent").is_none() && steps[2].get("reported_by_agent").is_none()
    );
}

#[test]
fn a_secret_in_a_prompt_is_not_kept() {
    let scratch = TestDir::new();
    let journal = journal(&scratch, "");
    let secret = "AKIAABCDEFGHIJKLMNOP";
    let prompt = format!("Deploy with the key {secret} please");
    record(&journal, None, &mut prompt.as_bytes()).unwrap();
    let rows = recorded_rows(&scratch.home());
    assert_eq!(rows[1]["data"]["content"]["redactions"], 1);
    assert!(rows[0]["data"].get("run").is_none());
    let details = kept_details(&scratch.home());
    assert_eq!(details.len(), 1);
    assert!(
        details[0].text.starts_with("Deploy with the key") && !details[0].text.contains(secret)
    );
}

#[test]
fn a_prompt_that_is_empty_too_long_or_not_text_is_refused() {
    let scratch = TestDir::new();
    let journal = journal(&scratch, "[hook]\nmax_event_bytes = 16\n");
    let refused = |bytes: &[u8]| record(&journal, None, &mut &*bytes).unwrap_err();
    assert!(matches!(refused(b""), PromptError::Empty));
    assert!(matches!(refused(b" \n\t"), PromptError::Empty));
    assert!(matches!(refused(&[0xff, 0xfe, 0x41]), PromptError::NotText));
    assert_eq!(summarize(&scratch.home()).unwrap().missed_events, 0);
    assert!(matches!(
        refused(b"seventeen bytes.."),
        PromptError::TooLong
    ));
    assert_eq!(summarize(&scratch.home()).unwrap().missed_events, 1);
    record(&journal, None, &mut "sixteen bytes ok".as_bytes()).unwrap();
    let rows = recorded_rows(&scratch.home());
    let mut kinds: Vec<&str> = rows
        .iter()
        .map(|row| row["kind"].as_str().unwrap())
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["gap", "prompt", "session_start", "session_stop"]);
}

#[test]
fn a_prompt_that_cannot_be_written_is_an_error() {
    let scratch = TestDir::new();
    let journal = journal(&scratch, "");
    fs::set_permissions(scratch.home().log_dir(), Permissions::from_mode(0o750)).unwrap();
    let error = record(&journal, None, &mut "Handle ticket T-1002".as_bytes()).unwrap_err();
    fs::set_permissions(scratch.home().log_dir(), Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(error, PromptError::NotRecorded), "{error}");
    assert_eq!(recorded_rows(&scratch.home()).len(), 0);
}
