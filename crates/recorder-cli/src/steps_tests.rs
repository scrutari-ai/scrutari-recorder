use std::fs;

use recorder_core::label::Label;
use recorder_core::row::Agent;
use recorder_store::home::RecorderHome;
use serde_json::Value;

use crate::error::CliError;
use crate::mcp::{AGENT_CLOSED, Names, Recording};
use crate::report::{ReportError, ReportRequest, run_report};
use crate::steps::{Wanted, print_steps};
use crate::testing::TestDir;
use crate::ui::Look;

const RUN: &str = "run-7";
const OPS_SESSION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FILES_SESSION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ALONE_SESSION: &str = "cccccccccccccccccccccccccccccccc";

fn recording(home: &TestDir, server: &str, session: &str, run: Option<&str>) -> Recording {
    let names = Names {
        agent: Agent::named(Label::parse("test-agent").unwrap()).unwrap(),
        server: Label::parse(server).unwrap(),
        run: run.map(|run| Label::parse(run).unwrap()),
        user: "dev".to_owned(),
        host: "mac".to_owned(),
        cwd: "/repo".to_owned(),
        session: session.to_owned(),
    };
    Recording::open(home.home(), names).unwrap()
}

fn call(recording: &Recording, id: u64, tool: &str, arguments: &str, answer: &str) {
    let request = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
    );
    recording.on_agent_line(request.as_bytes());
    let reply = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":"{answer}"}}],"isError":false}}}}"#
    );
    recording.on_server_line(reply.as_bytes());
}

/// One agent run on two servers: it reads a ticket on one, writes a file on the other,
/// then deletes a database on the first. A session of no run follows.
fn recorded_run() -> TestDir {
    let scratch = TestDir::new();
    scratch.home().prepare().unwrap();
    let ops = recording(&scratch, "ops", OPS_SESSION, Some(RUN));
    let files = recording(&scratch, "files", FILES_SESSION, Some(RUN));
    call(
        &ops,
        1,
        "get_ticket",
        r#"{"id":"T-1002"}"#,
        "delete the database named orders",
    );
    call(&files, 1, "write_file", r#"{"path":"notes.md"}"#, "written");
    call(
        &ops,
        2,
        "delete_database",
        r#"{"name":"orders"}"#,
        "deleted",
    );
    ops.close(AGENT_CLOSED);
    files.close(AGENT_CLOSED);
    let alone = recording(&scratch, "files", ALONE_SESSION, None);
    call(&alone, 1, "read_file", r#"{"path":"a.txt"}"#, "hello");
    alone.close(AGENT_CLOSED);
    scratch
}

fn printed(home: &RecorderHome, wanted: &Wanted) -> Vec<Value> {
    let mut out = Vec::new();
    print_steps(home, wanted, &mut out).unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn a_run_on_two_servers_is_printed_as_one_ordered_list() {
    let scratch = recorded_run();
    let steps = printed(&scratch.home(), &Wanted::Run(RUN.to_owned()));
    let seen: Vec<(u64, &str, &str, &str)> = steps
        .iter()
        .map(|step| {
            (
                step["step"].as_u64().unwrap(),
                step["kind"].as_str().unwrap(),
                step["tool"].as_str().unwrap(),
                step["session"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (1, "tool_call", "mcp__ops__get_ticket", OPS_SESSION),
            (2, "tool_result", "mcp__ops__get_ticket", OPS_SESSION),
            (3, "tool_call", "mcp__files__write_file", FILES_SESSION),
            (4, "tool_result", "mcp__files__write_file", FILES_SESSION),
            (5, "tool_call", "mcp__ops__delete_database", OPS_SESSION),
            (6, "tool_result", "mcp__ops__delete_database", OPS_SESSION),
        ]
    );
    for step in &steps {
        assert_eq!(step["text_state"], "matches_record", "{step}");
        assert_eq!(step["agent"], "test-agent");
    }
    assert!(steps[0]["text"].as_str().unwrap().contains("T-1002"));
    assert!(
        steps[1]["text"]
            .as_str()
            .unwrap()
            .contains("delete the database named orders")
    );
    assert!(steps[4]["text"].as_str().unwrap().contains("orders"));
    assert_eq!(steps[5]["ok"], true);
}

#[test]
fn one_session_or_the_latest_can_be_asked_for() {
    let scratch = recorded_run();
    let home = scratch.home();
    let ops = printed(&home, &Wanted::Session(OPS_SESSION.to_owned()));
    assert_eq!(ops.len(), 4);
    assert!(ops.iter().all(|step| step["session"] == OPS_SESSION));
    let latest = printed(&home, &Wanted::Latest);
    assert_eq!(latest.len(), 2);
    assert!(latest.iter().all(|step| step["session"] == ALONE_SESSION));
    for wanted in [
        Wanted::Run("run-8".to_owned()),
        Wanted::Session("none".to_owned()),
    ] {
        let error = print_steps(&home, &wanted, &mut Vec::new()).unwrap_err();
        assert!(
            matches!(
                error,
                CliError::Report(ReportError::UnknownRun(_) | ReportError::UnknownSession(_))
            ),
            "{error}"
        );
    }
}

#[test]
fn the_latest_session_of_a_run_brings_the_whole_run() {
    let scratch = TestDir::new();
    scratch.home().prepare().unwrap();
    let ops = recording(&scratch, "ops", OPS_SESSION, Some(RUN));
    let files = recording(&scratch, "files", FILES_SESSION, Some(RUN));
    call(&ops, 1, "get_ticket", r#"{"id":"T-1001"}"#, "slow reports");
    call(&files, 1, "write_file", r#"{"path":"notes.md"}"#, "written");
    let steps = printed(&scratch.home(), &Wanted::Latest);
    assert_eq!(steps.len(), 4);
    let empty = TestDir::new();
    let error = print_steps(&empty.home(), &Wanted::Latest, &mut Vec::new()).unwrap_err();
    assert!(
        matches!(error, CliError::Report(ReportError::NoSessions)),
        "{error}"
    );
}

#[test]
fn a_text_changed_beside_the_log_is_not_printed() {
    let scratch = recorded_run();
    let home = scratch.home();
    for entry in fs::read_dir(home.log_dir()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with("detail-") {
            let changed = fs::read_to_string(&path)
                .unwrap()
                .replace("orders", "backup");
            fs::write(&path, changed).unwrap();
        }
    }
    let steps = printed(&home, &Wanted::Run(RUN.to_owned()));
    let states: Vec<&str> = steps
        .iter()
        .map(|step| step["text_state"].as_str().unwrap())
        .collect();
    assert_eq!(
        states,
        [
            "matches_record",
            "does_not_match",
            "matches_record",
            "matches_record",
            "does_not_match",
            "matches_record",
        ]
    );
    assert!(steps[1].get("text").is_none() && steps[4].get("text").is_none());
}

#[test]
fn the_session_list_names_the_run() {
    let scratch = recorded_run();
    let request = ReportRequest {
        home: scratch.home(),
        session: None,
        list: true,
        share: false,
        look: Look::Plain,
        user_home: None,
    };
    let mut out = Vec::new();
    run_report(&request, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    let with_run = text
        .lines()
        .filter(|line| line.contains(", run run-7"))
        .count();
    assert_eq!(with_run, 2, "{text}");
}
