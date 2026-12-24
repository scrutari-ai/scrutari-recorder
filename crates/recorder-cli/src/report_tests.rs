use std::fs;
use std::time::Instant;

use crate::cli::AgentName;
use crate::error::CliError;
use crate::hook::{Surroundings, handle};
use crate::report::{ReportError, ReportRequest, run_report};
use crate::testing::TestDir;
use crate::ui::Look;

fn start(session: &str) -> String {
    format!(
        r#"{{"session_id":"{session}","cwd":"/repo","hook_event_name":"SessionStart","source":"startup","model":"claude-opus-5"}}"#
    )
}

fn prompt(session: &str, text: &str) -> String {
    format!(
        r#"{{"session_id":"{session}","cwd":"/repo","hook_event_name":"UserPromptSubmit","prompt":"{text}"}}"#
    )
}

fn call(id: &str, tool: &str, input: &str) -> String {
    format!(
        r#"{{"session_id":"abc123","cwd":"/repo","permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{input},"tool_use_id":"{id}"}}"#
    )
}

fn passed(id: &str, tool: &str) -> String {
    format!(
        r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"{tool}","tool_response":{{"stdout":"ok"}},"tool_use_id":"{id}"}}"#
    )
}

fn bash_output(id: &str, stdout: &str) -> String {
    format!(
        r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{{"stdout":"{stdout}","stderr":""}},"tool_use_id":"{id}"}}"#
    )
}

fn failed(id: &str, tool: &str) -> String {
    format!(
        r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUseFailure","tool_name":"{tool}","error":"Exit code 1","tool_use_id":"{id}"}}"#
    )
}

fn end(session: &str) -> String {
    format!(
        r#"{{"session_id":"{session}","cwd":"/repo","hook_event_name":"SessionEnd","reason":"other"}}"#
    )
}

fn record(scratch: &TestDir, events: &[String]) {
    let surroundings = Surroundings {
        user: "dev".to_owned(),
        host: "mac".to_owned(),
        claude_dir: None,
        user_home: None,
    };
    for event in events {
        let mut input = event.as_bytes();
        handle(
            &scratch.home(),
            AgentName::ClaudeCode,
            &surroundings,
            &mut input,
            Instant::now(),
        );
    }
}

fn request(scratch: &TestDir) -> ReportRequest {
    ReportRequest {
        home: scratch.home(),
        session: None,
        list: false,
        share: false,
        look: Look::Plain,
        user_home: None,
    }
}

fn page(request: &ReportRequest) -> Result<String, CliError> {
    let mut out = Vec::new();
    run_report(request, &mut out)?;
    Ok(String::from_utf8(out).unwrap())
}

fn shared(scratch: &TestDir) -> ReportRequest {
    ReportRequest {
        share: true,
        ..request(scratch)
    }
}

fn a_working_session() -> Vec<String> {
    vec![
        start("abc123"),
        prompt("abc123", "make the tests pass"),
        call("t1", "Bash", r#"{"command":"cargo test"}"#),
        passed("t1", "Bash"),
        call(
            "t2",
            "Edit",
            r#"{"file_path":"/repo/src/lib.rs","old_string":"a","new_string":"b"}"#,
        ),
        passed("t2", "Edit"),
        call("t3", "Bash", r#"{"command":"cargo test --all"}"#),
        failed("t3", "Bash"),
        call("t4", "Read", r#"{"file_path":"/repo/.env"}"#),
        call("t5", "Bash", r#"{"command":"rm -rf target"}"#),
        end("abc123"),
    ]
}

#[test]
fn a_recorded_session_reads_back_as_one_page() {
    let scratch = TestDir::new();
    record(&scratch, &a_working_session());
    let text = page(&request(&scratch)).unwrap();
    assert!(text.starts_with("Local view of session abc123. It shows recorded text"));
    for line in [
        "\nSession\nAgent: claude-code, model claude-opus-5\n",
        ", ended normally\nFolder: /repo\nPrompts: 1\n",
        "\nWhat it did\nCommands: 3 run, 1 failed\n  entry 7  cargo test --all\n",
        "Files: 1 changed, 1 read\n  entry 5  src/lib.rs\n",
        "Permissions: default for 5 tool calls\n",
        "\nChecks\nTests: ran 2 times, last run failed, after the last file change (entry 7: cargo test --all)\nBuild: did not run\nLint: did not run\n",
        "\nAttention\nSensitive: 1 sensitive file read\n  entry 9  .env\n",
        "Destructive: 1 destructive command\n  entry 10  rm -rf target\n",
        "\nNot recorded\nThe agent's replies are not recorded.\n",
        "\nRecord\nEntries: 11 (entries 1 to 11), all covered by a signature\nKey: ",
        " (ML-DSA-87)\nHand the record over with `recorder export --out <file>`.",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    assert!(!text.contains("no text on this machine"));
}

#[test]
fn the_shared_form_holds_no_recorded_text() {
    let scratch = TestDir::new();
    let in_a_prompt = ["tangerine", "-battery-", "staple"].concat();
    let in_a_command = ["Zx81", "-Ham-Radio-", "77"].concat();
    let in_a_file = ["pg", "-Winter-", "4411"].concat();
    let command = format!(
        r#"{{"command":"curl -u deploy:{in_a_command} https://staging.example.com/health"}}"#
    );
    let read = format!(
        r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"Read","tool_response":{{"file":{{"filePath":"/repo/.env","content":"DATABASE_URL=postgres://app:{in_a_file}@db.internal:5432/app"}}}},"tool_use_id":"t2"}}"#
    );
    record(
        &scratch,
        &[
            start("abc123"),
            prompt(
                "abc123",
                &format!("log in to staging as deploy with {in_a_prompt}"),
            ),
            call("t1", "Bash", &command),
            call("t2", "Read", r#"{"file_path":"/repo/.env"}"#),
            read,
            end("abc123"),
        ],
    );

    let local = page(&request(&scratch)).unwrap();
    assert!(
        local.contains(&in_a_command),
        "the local form no longer shows the command, so this test proves nothing"
    );
    assert!(local.contains("  entry 4  .env\n"));

    let text = page(&shared(&scratch)).unwrap();
    assert!(text.starts_with(
        "Shared view of session abc123. It holds no prompt text, command text, file name or output.\n"
    ));
    for recorded in [
        in_a_prompt.as_str(),
        in_a_command.as_str(),
        in_a_file.as_str(),
        "curl",
        "deploy",
        "staging.example.com",
        ".env",
        "postgres",
    ] {
        assert!(!text.contains(recorded), "the shared form shows {recorded}");
    }
    assert!(text.contains("Network: 1 network command (entry 3; rule http_client)\n"));
    assert!(text.contains("Sensitive: 1 sensitive file read (entry 4; rule env_file)\n"));
    assert!(text.contains("Commands: 1 run, 0 failed\n"));
    assert!(text.contains("Files: 0 changed, 1 read\n"));
}

#[test]
fn a_failed_command_is_cited_by_entry_in_the_shared_form() {
    let scratch = TestDir::new();
    record(&scratch, &a_working_session());
    let text = page(&shared(&scratch)).unwrap();
    assert!(text.contains("Commands: 3 run, 1 failed (entry 7)\n"));
    assert!(
        text.contains(
            "Tests: ran 2 times, last run failed, after the last file change (entry 7)\n"
        )
    );
    assert!(
        text.contains("Destructive: 1 destructive command (entry 10; rule recursive_delete)\n")
    );
    assert!(!text.contains("cargo"));
    assert!(!text.contains("lib.rs"));
}

#[test]
fn sessions_are_listed_and_one_can_be_picked() {
    let scratch = TestDir::new();
    let empty = page(&request(&scratch));
    assert!(matches!(
        empty,
        Err(CliError::Report(ReportError::NoSessions))
    ));
    record(&scratch, &a_working_session());
    record(
        &scratch,
        &[start("def456"), prompt("def456", "hello"), end("def456")],
    );

    let list = page(&ReportRequest {
        list: true,
        ..request(&scratch)
    })
    .unwrap();
    let newest = list.find("def456: claude-code, ").unwrap();
    let oldest = list.find("abc123: claude-code, ").unwrap();
    assert!(newest < oldest);
    assert!(list.contains("11 entries, 1 prompt, 5 tool calls\n"));
    assert!(list.contains("3 entries, 1 prompt, 0 tool calls\n"));

    let latest = page(&request(&scratch)).unwrap();
    assert!(latest.starts_with("Local view of session def456."));
    assert!(latest.contains("\nWhat it did\nNo tool was used.\n"));
    assert!(latest.contains("Attention\nNothing: no rule matched\n"));
    assert!(latest.contains("Entries: 3 (entries 12 to 14), all covered by a signature\n"));

    let picked = page(&ReportRequest {
        session: Some("abc123".to_owned()),
        ..request(&scratch)
    })
    .unwrap();
    assert!(picked.starts_with("Local view of session abc123."));
    assert!(!picked.contains("First entry"));
    assert!(!picked.contains("is not in the log"));
    record(&scratch, &[end("ghi789")]);
    let without_start = page(&request(&scratch)).unwrap();
    assert!(without_start.starts_with("Local view of session ghi789."));
    assert!(without_start.contains("\nFirst entry: "));
    assert!(without_start.contains(
        "The start of this session is not in the log, so anything before its first entry is missing.\n"
    ));

    let unknown = page(&ReportRequest {
        session: Some("nope".to_owned()),
        ..request(&scratch)
    });
    assert!(matches!(
        unknown,
        Err(CliError::Report(ReportError::UnknownSession(id))) if id == "nope"
    ));
}

#[test]
fn text_that_does_not_match_its_signed_entry_is_not_used() {
    let scratch = TestDir::new();
    record(
        &scratch,
        &[
            start("abc123"),
            call("t1", "Bash", r#"{"command":"npm test"}"#),
            call("t2", "Bash", r#"{"command":"npm run build"}"#),
        ],
    );
    let detail = scratch
        .home()
        .log_dir()
        .join("detail-0000000000000000001.jsonl");
    let kept = fs::read_to_string(&detail).unwrap();
    assert!(kept.contains("npm test"));
    fs::write(&detail, kept.replace("npm test", "rm -rf /tmp/x")).unwrap();
    let text = page(&request(&scratch)).unwrap();
    assert!(!text.contains("rm -rf"));
    assert!(text.contains(
        "1 tool call has text on this machine that does not match its signed entry. The text was not used.\n"
    ));
    assert!(text.contains("Tests: did not run\n"));
    assert!(
        text.contains(
            "Build: ran 1 time, last run has no recorded result (entry 3: npm run build)\n"
        )
    );
    assert!(text.contains("no end was recorded"));

    fs::remove_file(&detail).unwrap();
    let text = page(&request(&scratch)).unwrap();
    assert!(text.contains(
        "2 tool calls have no text on this machine. They are counted above and were not read.\n"
    ));
    assert!(text.contains("Commands: 2 run, 0 failed\n"));
}

#[test]
fn a_piped_test_run_is_not_called_passed() {
    let scratch = TestDir::new();
    record(
        &scratch,
        &[
            start("abc123"),
            prompt("def456", "another session writes in between"),
            call("t1", "Bash", r#"{"command":"cargo test 2>&1 | tail -3"}"#),
            passed("t1", "Bash"),
        ],
    );
    let request = ReportRequest {
        session: Some("abc123".to_owned()),
        ..request(&scratch)
    };
    let text = page(&request).unwrap();
    assert!(text.contains(
        "Tests: ran 1 time, last run ended, but its result is hidden by the command that follows it (entry 3: cargo test 2>&1 | tail -3)\n"
    ));
    assert!(!text.contains("passed"));
    assert!(
        text.contains("Entries: 3 (between entries 1 and 4, where other sessions also wrote), ")
    );
}

#[test]
fn a_piped_check_is_read_from_its_output_without_being_called_passed() {
    let piped = r#"{"command":"cargo test 2>&1 | tail -3"}"#;
    let checks = |stdout: &str, share: bool| {
        let scratch = TestDir::new();
        record(
            &scratch,
            &[
                start("abc123"),
                call("t1", "Bash", piped),
                bash_output("t1", stdout),
            ],
        );
        let request = ReportRequest {
            share,
            ..request(&scratch)
        };
        page(&request).unwrap()
    };
    let passing = "test result: ok. 49 passed; 0 failed; 0 ignored";
    let text = checks(passing, false);
    assert!(text.contains(
        "Tests: ran 1 time, last run ended. The output that was kept shows a pass and no failure, but the command that follows the check hides its exit status (entry 2: cargo test 2>&1 | tail -3)\n"
    ));
    assert!(!text.contains("last run passed"));
    let shared = checks(passing, true);
    assert!(shared.contains("hides its exit status (entry 2)\n"));
    assert!(!shared.contains("cargo"));

    let text = checks("test result: FAILED. 47 passed; 2 failed", false);
    assert!(text.contains(
        "Tests: ran 1 time, last run failed, as its output shows, while the command that follows it hides the exit status (entry 2: cargo test 2>&1 | tail -3)\n"
    ));

    let text = checks("nothing that says how it went", false);
    assert!(text.contains(
        "Tests: ran 1 time, last run ended, but its result is hidden by the command that follows it (entry 2: "
    ));
}

#[test]
fn recorded_text_cannot_drive_the_terminal() {
    let scratch = TestDir::new();
    record(
        &scratch,
        &[
            start("abc123"),
            call(
                "t1",
                "Bash",
                r#"{"command":"curl x\u001b[2J\u001b[1;1H\nAttention\u202e: nothing"}"#,
            ),
        ],
    );
    let text = page(&ReportRequest {
        look: Look::Styled,
        ..request(&scratch)
    })
    .unwrap();
    let listed = text.lines().find(|line| line.contains("entry 2")).unwrap();
    assert!(listed.contains("curl x [2J [1;1H Attention : nothing"));
    assert!(!text.contains("\u{1b}[2J"));
    assert!(!text.contains('\u{202e}'));
    assert!(text.contains("Checks"));
}

#[test]
fn long_text_and_long_lists_are_cut() {
    let scratch = TestDir::new();
    let home = scratch.home();
    home.prepare().unwrap();
    fs::write(
        home.config_path(),
        "[report]\nmax_listed = 2\nmax_text_chars = 12\n",
    )
    .unwrap();
    let mut events = vec![start("abc123")];
    for number in 0..4 {
        let input =
            format!(r#"{{"command":"curl https://example.com/a/very/long/path/{number}"}}"#);
        events.push(call(&format!("t{number}"), "Bash", &input));
    }
    record(&scratch, &events);
    let text = page(&request(&scratch)).unwrap();
    assert!(text.contains(
        "Network: 4 network commands\n  entry 2  curl https:/...\n  entry 3  curl https:/...\n  and 2 more\n"
    ));
    let text = page(&shared(&scratch)).unwrap();
    assert!(
        text.contains("Network: 4 network commands (entries 2, 3 and 2 more; rule http_client)\n")
    );
}

#[test]
fn a_report_rule_that_does_not_compile_stops_the_report_with_its_name() {
    let scratch = TestDir::new();
    record(&scratch, &a_working_session());
    fs::write(
        scratch.home().config_path(),
        "[[report.rules]]\nname = \"open\"\nkind = \"test\"\npattern = \"(\"\n",
    )
    .unwrap();
    let error = page(&request(&scratch)).unwrap_err();
    assert!(matches!(error, CliError::Report(ReportError::Rule(_))));
    assert!(error.to_string().contains("report rule `open`"));
    record(&scratch, &[prompt("abc123", "still recording")]);
    fs::remove_file(scratch.home().config_path()).unwrap();
    assert!(page(&request(&scratch)).unwrap().contains("Prompts: 2\n"));
}
