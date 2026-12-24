use std::fmt::Display;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use recorder_adapters::claude_code;
use recorder_adapters::event::{AgentEvent, Capture};
use recorder_core::row::{RowContext, RowData};
use recorder_crypto::digest::{AwsLcHmacSha256, new_fingerprint_key};
use recorder_store::error_log::append_error;
use recorder_store::home::RecorderHome;
use recorder_store::keys::{FileKeyStore, KeyStore};
use recorder_store::log::{AnchorOutcome, Entry, EventLog, note_missed_event};

use crate::cli::AgentName;
use crate::config::Config;
use crate::transcript::{self, TranscriptError};
use crate::{claude, identity, settings};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Surroundings {
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) claude_dir: Option<PathBuf>,
    pub(crate) user_home: Option<PathBuf>,
}

impl Surroundings {
    fn from_environment() -> Self {
        Self {
            user: identity::user_name(),
            host: identity::host_name(),
            claude_dir: claude::data_dir(),
            user_home: claude::user_home(),
        }
    }
}

#[derive(Debug)]
struct Failure {
    message: String,
    counts_as_missed: bool,
}

fn missed(error: &dyn Display) -> Failure {
    Failure {
        message: error.to_string(),
        counts_as_missed: true,
    }
}

pub(crate) fn run(agent: AgentName) {
    let started = Instant::now();
    let Ok(home) = RecorderHome::from_environment() else {
        return;
    };
    let surroundings = Surroundings::from_environment();
    let from_plugin = std::env::current_exe()
        .ok()
        .and_then(|program| claude::plugin_hooks_path(&program))
        .is_some();
    let settings_files = [
        surroundings
            .claude_dir
            .as_deref()
            .map(claude::user_settings_path),
        Some(claude::managed_settings_path().to_path_buf()),
    ];
    if from_plugin && settings_hooks_record(&settings_files) {
        return;
    }
    handle(
        &home,
        agent,
        &surroundings,
        &mut io::stdin().lock(),
        started,
    );
}

fn records_every_event(settings_file: &Path) -> bool {
    let Ok(Some(settings)) = settings::read(settings_file) else {
        return false;
    };
    settings::coverage(&settings)
        .iter()
        .all(|(_, covered)| *covered)
}

fn settings_hooks_record(settings_files: &[Option<PathBuf>]) -> bool {
    settings_files
        .iter()
        .flatten()
        .any(|settings_file| records_every_event(settings_file))
}

pub(crate) fn handle(
    home: &RecorderHome,
    agent: AgentName,
    surroundings: &Surroundings,
    input: &mut impl Read,
    started: Instant,
) {
    if let Err(failure) = record(home, agent, surroundings, input, started) {
        if failure.counts_as_missed {
            let _ = note_missed_event(home);
        }
        report(home, &failure.message);
    }
}

fn record(
    home: &RecorderHome,
    agent: AgentName,
    surroundings: &Surroundings,
    input: &mut impl Read,
    started: Instant,
) -> Result<(), Failure> {
    home.prepare().map_err(|error| missed(&error))?;
    let config = Config::load(&home.config_path()).map_err(|error| missed(&error))?;
    let event_bytes = read_event(input, config.max_event_bytes)?;
    let redactor = config.redactor().map_err(|error| missed(&error))?;
    let capture = Capture {
        policy: config.content,
        redactor: &redactor,
        mac: &AwsLcHmacSha256,
        key: new_fingerprint_key().map_err(|error| missed(&error))?,
    };
    let parsed = match agent {
        AgentName::ClaudeCode => claude_code::parse(&event_bytes, &capture),
    };
    let Some(mut event) = parsed.map_err(|error| missed(&error))? else {
        return Ok(());
    };
    attach_transcript(home, &config, surroundings, &mut event);
    let keys = FileKeyStore::new(home.keys_dir());
    ensure_key(home, &keys, &config);
    let remaining = config
        .hook_budget
        .checked_sub(started.elapsed())
        .ok_or_else(|| missed(&"the hook ran out of time before it could write"))?;
    let entry = Entry {
        context: RowContext {
            timestamp: identity::now(),
            agent: event.agent,
            session: event.session,
            user: surroundings.user.clone(),
            host: surroundings.host.clone(),
            cwd: event.cwd,
        },
        data: event.data,
        detail: event.detail,
    };
    let recorded = EventLog::new(home, &keys, config.log_config(remaining))
        .record(&entry)
        .map_err(|error| Failure {
            message: error.to_string(),
            counts_as_missed: false,
        })?;
    if let Some(error) = recorded.detail_error {
        report(home, &format!("text not kept beside the log: {error}"));
    }
    if let AnchorOutcome::Failed(error) = recorded.anchor {
        report(home, &format!("anchor not written: {error}"));
    }
    Ok(())
}

fn read_event(input: &mut impl Read, max_bytes: u64) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    input
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| missed(&format_args!("event could not be read: {error}")))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(missed(&"event is larger than hook.max_event_bytes"));
    }
    Ok(bytes)
}

fn attach_transcript(
    home: &RecorderHome,
    config: &Config,
    surroundings: &Surroundings,
    event: &mut AgentEvent,
) {
    let RowData::SessionStop(stop) = &mut event.data else {
        return;
    };
    let (Some(reported), Some(claude_dir)) = (&event.transcript_path, &surroundings.claude_dir)
    else {
        return;
    };
    let user_home = surroundings.user_home.as_deref();
    match transcript::digest(reported, claude_dir, user_home, config.max_transcript_bytes) {
        Ok(digest) => stop.transcript = Some(digest),
        Err(TranscriptError::Resolve(error)) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => report(home, &format!("transcript not hashed: {error}")),
    }
}

pub(crate) fn ensure_key(home: &RecorderHome, keys: &FileKeyStore, config: &Config) {
    let created = match keys.active() {
        Ok(Some(_)) => return,
        Ok(None) => keys.generate(config.sig_alg),
        Err(error) => Err(error),
    };
    if let Err(error) = created {
        report(home, &format!("signing key not available: {error}"));
    }
}

pub(crate) fn report(home: &RecorderHome, message: &str) {
    let _ = append_error(home, &identity::now().to_rfc3339(), message);
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::thread;
    use std::time::{Duration, Instant};

    use recorder_store::inspect::summarize;

    use super::{Surroundings, handle, settings_hooks_record};
    use crate::cli::AgentName;
    use crate::settings;
    use crate::testing::{TestDir, kept_details, recorded_rows};

    fn surroundings(scratch: &TestDir) -> Surroundings {
        Surroundings {
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            claude_dir: Some(scratch.path().join(".claude")),
            user_home: Some(scratch.path().to_path_buf()),
        }
    }

    fn send(scratch: &TestDir, event: &str) {
        let home = scratch.home();
        let mut input = event.as_bytes();
        handle(
            &home,
            AgentName::ClaudeCode,
            &surroundings(scratch),
            &mut input,
            Instant::now(),
        );
    }

    fn errors(scratch: &TestDir) -> String {
        fs::read_to_string(scratch.home().errors_log_path()).unwrap_or_default()
    }

    #[test]
    fn a_whole_session_is_recorded_from_nothing() {
        let scratch = TestDir::new();
        let transcript = scratch.path().join(".claude/projects/p/abc123.jsonl");
        fs::create_dir_all(transcript.parent().unwrap()).unwrap();
        fs::write(&transcript, "abc").unwrap();
        let secret = ["hunter2", "-long-value"].concat();
        let events = [
            r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"SessionStart","source":"startup","model":"claude-opus-5"}"#.to_owned(),
            format!(r#"{{"session_id":"abc123","cwd":"/repo","hook_event_name":"UserPromptSubmit","prompt":"use password = {secret}"}}"#),
            r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},"tool_use_id":"toolu_01"}"#.to_owned(),
            r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"npm test"},"tool_response":{"stdout":"ok"},"tool_use_id":"toolu_01"}"#.to_owned(),
            r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"Stop","last_assistant_message":"done"}"#.to_owned(),
            r#"{"session_id":"abc123","transcript_path":"~/.claude/projects/p/abc123.jsonl","cwd":"/repo","hook_event_name":"SessionEnd","reason":"other"}"#.to_owned(),
        ];
        for event in &events {
            send(&scratch, event);
        }
        assert_eq!(errors(&scratch), "");
        let rows = recorded_rows(&scratch.home());
        let kinds: Vec<&str> = rows
            .iter()
            .map(|row| row["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            [
                "session_start",
                "prompt",
                "tool_call",
                "tool_result",
                "session_stop"
            ]
        );
        assert!(
            rows.iter()
                .all(|row| row["agent"] == "claude-code" && row["session"] == "abc123")
        );
        assert!(
            rows.iter()
                .all(|row| row["user"] == "dev" && row["host"] == "mac")
        );
        assert_eq!(rows[0]["data"]["model"], "claude-opus-5");
        assert!(!rows[1].to_string().contains(&secret));
        assert!(rows[2]["data"]["input"].get("text").is_none());
        assert_eq!(rows[2]["data"]["input"]["bytes"], 22);
        let details = kept_details(&scratch.home());
        assert_eq!(
            details
                .iter()
                .map(|record| record.chain_seq)
                .collect::<Vec<_>>(),
            [2, 3, 4]
        );
        assert!(!details[0].text.contains(&secret));
        assert_eq!(details[1].text, r#"{"command":"npm test"}"#);
        assert_eq!(rows[4]["data"]["transcript"]["bytes"], 3);
        let summary = summarize(&scratch.home()).unwrap();
        assert_eq!(
            (summary.state.head_seq(), summary.state.unanchored_rows()),
            (5, 0)
        );
        assert_eq!(summary.missed_events, 0);
    }

    #[test]
    fn an_event_that_cannot_be_used_becomes_a_gap_row() {
        let scratch = TestDir::new();
        let secret = ["sk", "-live-", "0123456789abcdef"].concat();
        send(
            &scratch,
            &format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"{secret}"#),
        );
        send(&scratch, "[]");
        assert_eq!(summarize(&scratch.home()).unwrap().missed_events, 2);
        assert!(!errors(&scratch).contains(&secret));
        assert_eq!(errors(&scratch).lines().count(), 2);

        send(
            &scratch,
            r#"{"session_id":"abc123","hook_event_name":"UserPromptSubmit","prompt":"hello"}"#,
        );
        let rows = recorded_rows(&scratch.home());
        assert_eq!(rows[0]["kind"], "gap");
        assert_eq!(rows[0]["agent"], "recorder");
        assert_eq!(rows[0]["data"]["missed"], 2);
        assert_eq!(rows[1]["kind"], "prompt");
        assert_eq!(summarize(&scratch.home()).unwrap().missed_events, 0);
    }

    #[test]
    fn a_broken_config_stops_recording_instead_of_using_defaults() {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        fs::write(home.config_path(), "[content]\nmode = \"hsah\"\n").unwrap();
        send(
            &scratch,
            r#"{"session_id":"abc123","hook_event_name":"UserPromptSubmit","prompt":"hello"}"#,
        );
        let summary = summarize(&home).unwrap();
        assert_eq!((summary.segments, summary.missed_events), (0, 1));
        assert!(errors(&scratch).contains("config.toml"));
    }

    #[test]
    fn a_plugin_run_steps_aside_only_when_settings_hooks_record_every_event() {
        let scratch = TestDir::new();
        let settings_file = scratch.path().join("settings.json");
        assert!(!settings_hooks_record(&[None, Some(settings_file.clone())]));

        let command = settings::hook_command(Path::new("/usr/local/bin/recorder")).unwrap();
        let mut all_events = settings::hooks_block(&command);
        settings::write(&settings_file, &all_events).unwrap();
        assert!(settings_hooks_record(&[None, Some(settings_file.clone())]));

        settings::remove_hooks(&mut all_events).unwrap();
        settings::write(&settings_file, &all_events).unwrap();
        assert!(!settings_hooks_record(&[Some(settings_file)]));
    }

    #[test]
    fn the_config_decides_whether_text_is_kept_and_how_large_an_event_may_be() {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        let config = "[content]\nmode = \"fingerprint\"\n[anchor]\nalgorithm = \"ed25519\"\n[hook]\nmax_event_bytes = 200\n";
        fs::write(home.config_path(), config).unwrap();
        send(
            &scratch,
            r#"{"session_id":"abc123","hook_event_name":"UserPromptSubmit","prompt":"hello"}"#,
        );
        let padding = "x".repeat(300);
        send(
            &scratch,
            &format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"{padding}"}}"#),
        );
        let rows = recorded_rows(&home);
        assert_eq!(rows.len(), 1);
        let fingerprint = rows[0]["data"]["content"]["hmac_sha256"].as_str();
        assert_eq!(fingerprint.map(str::len), Some(64));
        assert_eq!(kept_details(&home).len(), 0);
        assert_eq!(summarize(&home).unwrap().missed_events, 1);
        assert!(errors(&scratch).contains("max_event_bytes"));
    }

    #[test]
    fn a_hook_that_runs_out_of_time_counts_as_missed() {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        fs::write(home.config_path(), "[hook]\nbudget_ms = 1\n").unwrap();
        let started = Instant::now();
        thread::sleep(Duration::from_millis(20));
        let mut input = r#"{"hook_event_name":"UserPromptSubmit","prompt":"hello"}"#.as_bytes();
        handle(
            &home,
            AgentName::ClaudeCode,
            &surroundings(&scratch),
            &mut input,
            started,
        );
        let summary = summarize(&home).unwrap();
        assert_eq!((summary.segments, summary.missed_events), (0, 1));
        assert!(errors(&scratch).contains("ran out of time"));
    }

    #[test]
    fn a_session_that_ends_before_a_transcript_exists_is_not_an_error() {
        let scratch = TestDir::new();
        fs::create_dir_all(scratch.path().join(".claude")).unwrap();
        send(
            &scratch,
            r#"{"session_id":"abc123","transcript_path":"~/.claude/projects/p/never-written.jsonl","hook_event_name":"SessionEnd","reason":"other"}"#,
        );
        let rows = recorded_rows(&scratch.home());
        assert_eq!(rows[0]["kind"], "session_stop");
        assert!(rows[0]["data"].get("transcript").is_none());
        assert_eq!(errors(&scratch), "");
    }

    #[test]
    fn a_transcript_outside_the_data_directory_is_not_hashed() {
        let scratch = TestDir::new();
        fs::create_dir_all(scratch.path().join(".claude")).unwrap();
        let outside = scratch.path().join("secrets.txt");
        fs::write(&outside, "abc").unwrap();
        send(
            &scratch,
            &format!(
                r#"{{"session_id":"abc123","transcript_path":"{}","hook_event_name":"SessionEnd","reason":"other"}}"#,
                outside.display()
            ),
        );
        let rows = recorded_rows(&scratch.home());
        assert_eq!(rows[0]["kind"], "session_stop");
        assert!(rows[0]["data"].get("transcript").is_none());
        assert!(errors(&scratch).contains("outside the Claude Code data directory"));
    }
}
