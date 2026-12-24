use std::fmt::Write;
use std::path::{Path, PathBuf};

use recorder_core::time::Timestamp;
use recorder_crypto::digest::fips_module_active;
use recorder_store::error_log::{LoggedError, read_errors};
use recorder_store::home::RecorderHome;
use recorder_store::inspect::{LogSummary, summarize};
use recorder_store::keys::{FileKeyStore, KeyStore};
use serde_json::Value;

use crate::config::Config;
use crate::error::CliError;
use crate::ordered_json::Node;
use crate::ui::{Look, Mark};
use crate::{claude, identity, output, settings};

const RECENT_WINDOW_MILLIS: u64 = 24 * 60 * 60 * 1_000;
const ERRORS_SHOWN: usize = 3;

#[derive(Debug)]
enum SettingsView {
    Unknown,
    Missing(PathBuf),
    Unreadable(String),
    Present {
        path: PathBuf,
        coverage: Vec<(&'static str, bool)>,
    },
}

impl SettingsView {
    fn read(path: Option<&Path>) -> Self {
        Self::read_with(path, settings::coverage)
    }

    fn read_plugin(hooks_file: &Path) -> Self {
        Self::read_with(Some(hooks_file), settings::plugin_coverage)
    }

    fn read_with(path: Option<&Path>, coverage: fn(&Node) -> Vec<(&'static str, bool)>) -> Self {
        let Some(path) = path else {
            return Self::Unknown;
        };
        match settings::read(path) {
            Ok(Some(current)) => Self::Present {
                path: path.to_path_buf(),
                coverage: coverage(&current),
            },
            Ok(None) => Self::Missing(path.to_path_buf()),
            Err(error) => Self::Unreadable(error.to_string()),
        }
    }

    fn hooks_in_place(&self) -> usize {
        match self {
            Self::Present { coverage, .. } => {
                coverage.iter().filter(|(_, present)| *present).count()
            }
            _ => 0,
        }
    }
}

#[derive(Debug)]
struct LastEvent {
    what: String,
    timestamp: String,
    at: Option<Timestamp>,
}

#[derive(Debug)]
struct Report {
    now: Timestamp,
    home: PathBuf,
    home_exists: bool,
    fips: bool,
    config: Result<Option<PathBuf>, String>,
    key: Result<Option<String>, String>,
    log: Result<LogSummary, String>,
    last_event: Option<LastEvent>,
    recent_errors: Vec<LoggedError>,
    user: SettingsView,
    managed: SettingsView,
    plugin: Option<SettingsView>,
}

impl Report {
    fn rows(&self) -> i64 {
        self.log
            .as_ref()
            .map_or(0, |summary| summary.state.head_seq())
    }

    fn missed(&self) -> usize {
        self.log.as_ref().map_or(0, |summary| summary.missed_events)
    }

    fn hooks(&self) -> usize {
        let from_plugin = self.plugin.as_ref().map_or(0, SettingsView::hooks_in_place);
        self.user
            .hooks_in_place()
            .saturating_add(self.managed.hooks_in_place())
            .saturating_add(from_plugin)
    }
}

fn last_event(summary: &LogSummary) -> Option<LastEvent> {
    let row: Value = serde_json::from_str(&summary.last_row.as_ref()?.canonical).ok()?;
    let kind = row.get("kind")?.as_str()?;
    let tool = row
        .get("data")
        .and_then(|data| data.get("tool"))
        .and_then(Value::as_str);
    let timestamp = row.get("ts")?.as_str()?.to_owned();
    Some(LastEvent {
        what: tool.map_or_else(|| kind.to_owned(), |tool| format!("{kind} {tool}")),
        at: Timestamp::parse_rfc3339(&timestamp),
        timestamp,
    })
}

fn gather(
    home: &RecorderHome,
    user_settings: Option<&Path>,
    managed_settings: &Path,
    now: Timestamp,
) -> Report {
    let config = match Config::load(&home.config_path()) {
        Ok(config) if config.from_file => Ok(Some(home.config_path())),
        Ok(_) => Ok(None),
        Err(error) => Err(error.to_string()),
    };
    let key = match FileKeyStore::new(home.keys_dir()).active() {
        Ok(key) => Ok(key.map(|key| format!("{} ({})", key.key_id, key.sig_alg.as_str()))),
        Err(error) => Err(error.to_string()),
    };
    let log = summarize(home).map_err(|error| error.to_string());
    let cutoff =
        Timestamp::from_unix_millis(now.unix_millis().saturating_sub(RECENT_WINDOW_MILLIS))
            .to_rfc3339();
    let mut recent_errors = read_errors(home).unwrap_or_default();
    recent_errors.retain(|error| error.timestamp >= cutoff);
    Report {
        now,
        home: home.root().to_path_buf(),
        home_exists: home.root().is_dir(),
        fips: fips_module_active(),
        config,
        key,
        last_event: log.as_ref().ok().and_then(last_event),
        log,
        recent_errors,
        user: SettingsView::read(user_settings),
        managed: SettingsView::read(Some(managed_settings)),
        plugin: None,
    }
}

pub(crate) fn status() -> Result<(), CliError> {
    let home = RecorderHome::from_environment()?;
    let user_settings = claude::data_dir().map(|dir| claude::user_settings_path(&dir));
    let managed = claude::managed_settings_path();
    let mut report = gather(&home, user_settings.as_deref(), managed, identity::now());
    report.plugin = std::env::current_exe()
        .ok()
        .and_then(|program| claude::plugin_hooks_path(&program))
        .map(|hooks_file| SettingsView::read_plugin(&hooks_file));
    let text = match Look::detect() {
        Look::Styled => render_styled(&report, claude::user_home().as_deref()),
        Look::Plain => render_plain(&report),
    };
    Ok(output::text(&text)?)
}

fn fips_text(report: &Report) -> &'static str {
    if report.fips {
        "aws-lc-rs, FIPS module active"
    } else {
        "aws-lc-rs, FIPS module not active"
    }
}

fn age(now: Timestamp, then: Timestamp) -> String {
    let seconds = now.unix_millis().saturating_sub(then.unix_millis()) / 1_000;
    match seconds {
        0..=4 => "just now".to_owned(),
        5..=59 => format!("{seconds} s ago"),
        60..=3_599 => format!("{} min ago", seconds / 60),
        3_600..=172_799 => format!("{} h ago", seconds / 3_600),
        _ => format!("{} days ago", seconds / 86_400),
    }
}

fn counted(count: u64, one: &str, many: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {many}")
    }
}

fn count_of(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn plain_anchor_text(summary: &LogSummary) -> String {
    let state = &summary.state;
    match (state.anchored_through(), state.unanchored_rows()) {
        (0, _) => "no anchor yet".to_owned(),
        (_, 0) => "all anchored".to_owned(),
        (through, open) => format!("anchored through row {through}, {open} not yet anchored"),
    }
}

fn render_plain(report: &Report) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "scrutari-recorder {}", env!("CARGO_PKG_VERSION"));
    let (_, word, detail) = verdict(report, Look::Plain);
    text.push_str(&Look::Plain.state(Mark::Info, word, &detail));
    let _ = writeln!(text, "crypto: {}", fips_text(report));
    let _ = writeln!(text, "home: {}", report.home.display());
    let config = match &report.config {
        Ok(Some(path)) => path.display().to_string(),
        Ok(None) => "defaults".to_owned(),
        Err(error) => format!("not usable, recording is stopped: {error}"),
    };
    let _ = writeln!(text, "config: {config}");
    let key = match &report.key {
        Ok(Some(key)) => key.clone(),
        Ok(None) => "none yet".to_owned(),
        Err(error) => format!("not usable: {error}"),
    };
    let _ = writeln!(text, "key: {key}");
    match &report.log {
        Ok(summary) if summary.state.head_seq() == 0 => {
            let _ = writeln!(text, "log: no rows yet");
        }
        Ok(summary) => {
            let rows = summary.state.head_seq();
            let segments = summary.segments;
            let anchors = plain_anchor_text(summary);
            let _ = writeln!(text, "log: {rows} rows in {segments} segment(s), {anchors}");
        }
        Err(error) => {
            let _ = writeln!(text, "log: not readable: {error}");
        }
    }
    if let Some(event) = &report.last_event {
        let _ = writeln!(text, "last event: {} at {}", event.what, event.timestamp);
    }
    if let Ok(summary) = &report.log {
        let _ = writeln!(
            text,
            "missed events waiting to be reported: {}",
            summary.missed_events
        );
        let _ = writeln!(text, "error log: {} bytes", summary.error_log_bytes);
    }
    let _ = writeln!(
        text,
        "errors in the last 24 hours: {}",
        report.recent_errors.len()
    );
    if let Some(error) = report.recent_errors.last() {
        let _ = writeln!(text, "last error: {} {}", error.timestamp, error.message);
    }
    write_hook_sources(&mut text, report);
    text
}

fn write_hook_sources(text: &mut String, report: &Report) {
    let sources = [
        ("Claude Code user settings", Some(&report.user)),
        ("Claude Code managed settings", Some(&report.managed)),
        ("Claude plugin hooks", report.plugin.as_ref()),
    ];
    for (label, view) in sources {
        let Some(view) = view else {
            continue;
        };
        match view {
            SettingsView::Unknown => {
                let _ = writeln!(text, "{label}: location not known");
            }
            SettingsView::Missing(path) => {
                let _ = writeln!(text, "{label}: {} not present", path.display());
            }
            SettingsView::Unreadable(error) => {
                let _ = writeln!(text, "{label}: {error}");
            }
            SettingsView::Present { path, coverage } => {
                let _ = writeln!(text, "{label}: {}", path.display());
                for (event, present) in coverage {
                    let state = if *present { "hook in place" } else { "no hook" };
                    let _ = writeln!(text, "  {event}: {state}");
                }
            }
        }
    }
}

fn verdict(report: &Report, look: Look) -> (Mark, &'static str, String) {
    let errors = report.recent_errors.len();
    if report.config.is_err() {
        let detail = "config.toml is not usable, so no event is stored until it is fixed.";
        (Mark::Failed, "Not recording", detail.to_owned())
    } else if report.hooks() == 0 {
        let detail = format!(
            "No hooks are in place. Run {}.",
            look.command("recorder install")
        );
        (Mark::Failed, "Not recording", detail)
    } else if report.rows() == 0 {
        let hint = look.command("/hooks");
        let detail = format!(
            "Hooks are in place and nothing is recorded yet. Start a new Claude Code session; {hint} inside it lists them."
        );
        (Mark::Info, "Ready", detail)
    } else if report.missed() > 0 || errors > 0 {
        let missed = counted(count_of(report.missed()), "missed event", "missed events");
        let errors = counted(count_of(errors), "error", "errors");
        let detail = format!("{missed} waiting to be reported, {errors} in the last 24 hours.");
        (Mark::Attention, "Recording, needs attention", detail)
    } else {
        let last = report.last_event.as_ref().and_then(|event| event.at);
        let detail = last.map_or_else(
            || "No problems found.".to_owned(),
            |at| format!("No problems found. Last event {}.", age(report.now, at)),
        );
        (Mark::Done, "Recording", detail)
    }
}

fn signed_field(summary: &LogSummary) -> (Mark, String) {
    let rows = summary.state.head_seq();
    let through = summary.state.anchored_through();
    if through == 0 {
        (Mark::Attention, "none yet".to_owned())
    } else if summary.state.unanchored_rows() == 0 {
        let rows = counted(u64::try_from(rows).unwrap_or(0), "row", "rows");
        (Mark::Done, format!("all {rows}"))
    } else {
        (
            Mark::Info,
            format!("{through} of {rows} rows, the rest at the next anchor"),
        )
    }
}

fn hooks_field(view: &SettingsView, look: Look, user_home: Option<&Path>) -> (Mark, String) {
    match view {
        SettingsView::Unknown => (Mark::Info, "settings location not known".to_owned()),
        SettingsView::Missing(_) => (Mark::Info, "not set".to_owned()),
        SettingsView::Unreadable(error) => (Mark::Failed, error.clone()),
        SettingsView::Present { path, coverage } => {
            let location = look.path(path, user_home);
            let missing: Vec<&str> = coverage
                .iter()
                .filter(|(_, present)| !*present)
                .map(|(event, _)| *event)
                .collect();
            let total = coverage.len();
            let present = total.saturating_sub(missing.len());
            if present == 0 {
                (Mark::Info, format!("no recorder hooks in {location}"))
            } else if missing.is_empty() {
                (
                    Mark::Done,
                    format!("{present} of {total} hooks in {location}"),
                )
            } else {
                let names = missing.join(", ");
                (
                    Mark::Attention,
                    format!("{present} of {total} hooks in {location}, missing {names}"),
                )
            }
        }
    }
}

fn render_styled(report: &Report, user_home: Option<&Path>) -> String {
    let look = Look::Styled;
    let mut text = look.banner();
    let (mark, word, detail) = verdict(report, look);
    text.push_str(&look.state(mark, word, &detail));

    text.push_str(&look.heading("Log"));
    let mut field =
        |mark: Mark, label: &str, detail: &str| text.push_str(&look.field(mark, label, detail));
    match &report.log {
        Err(error) => field(Mark::Failed, "Rows", &format!("not readable: {error}")),
        Ok(summary) if summary.state.head_seq() == 0 => field(Mark::Info, "Rows", "none yet"),
        Ok(summary) => {
            field(Mark::Done, "Rows", &summary.state.head_seq().to_string());
            let (mark, signed) = signed_field(summary);
            field(mark, "Signed", &signed);
            if let Some(event) = &report.last_event {
                let when = event
                    .at
                    .map_or_else(|| event.timestamp.clone(), |at| age(report.now, at));
                field(Mark::Info, "Last event", &format!("{}, {when}", event.what));
            }
        }
    }
    match report.missed() {
        0 => field(Mark::Done, "Missed", "none"),
        count => {
            let events = counted(count_of(count), "event", "events");
            field(
                Mark::Attention,
                "Missed",
                &format!("{events}, noted in the next row"),
            );
        }
    }

    text.push_str(&look.heading("Evidence"));
    let mut field =
        |mark: Mark, label: &str, detail: &str| text.push_str(&look.field(mark, label, detail));
    match &report.key {
        Ok(Some(key)) => field(Mark::Done, "Signing key", key),
        Ok(None) => field(Mark::Info, "Signing key", "none yet"),
        Err(error) => field(Mark::Failed, "Signing key", &format!("not usable: {error}")),
    }
    field(Mark::Info, "Crypto", fips_text(report));
    let home = look.path(&report.home, user_home);
    if report.home_exists {
        field(Mark::Done, "Home", &home);
    } else {
        field(Mark::Info, "Home", &format!("{home}, not created yet"));
    }
    match &report.config {
        Ok(Some(path)) => field(Mark::Done, "Config", &look.path(path, user_home)),
        Ok(None) => field(Mark::Done, "Config", "defaults"),
        Err(error) => field(Mark::Failed, "Config", &format!("not usable: {error}")),
    }

    text.push_str(&look.heading("Coverage"));
    let (mark, detail) = hooks_field(&report.user, look, user_home);
    text.push_str(&look.field(mark, "Claude Code", &detail));
    let (mark, detail) = hooks_field(&report.managed, look, user_home);
    text.push_str(&look.field(mark, "Managed", &detail));
    if let Some(plugin) = &report.plugin {
        let (mark, detail) = hooks_field(plugin, look, user_home);
        text.push_str(&look.field(mark, "Plugin", &detail));
    }

    if !report.recent_errors.is_empty() {
        text.push_str(&look.heading("Attention"));
        for error in report.recent_errors.iter().rev().take(ERRORS_SHOWN) {
            let when = Timestamp::parse_rfc3339(&error.timestamp)
                .map_or_else(|| error.timestamp.clone(), |at| age(report.now, at));
            text.push_str(&look.field(Mark::Attention, &when, &error.message));
        }
    }
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Instant;

    use recorder_core::time::Timestamp;
    use recorder_store::error_log::append_error;

    use super::{SettingsView, age, gather, render_plain, render_styled};
    use crate::cli::AgentName;
    use crate::hook::{Surroundings, handle};
    use crate::identity;
    use crate::ordered_json::{Members, Node};
    use crate::settings;
    use crate::testing::TestDir;

    const COMMAND: &str = "'/usr/local/bin/recorder' hook --agent claude-code";
    const SESSION_START: &str =
        r#"{"session_id":"abc123","hook_event_name":"SessionStart","source":"startup"}"#;
    const PROMPT: &str =
        r#"{"session_id":"abc123","hook_event_name":"UserPromptSubmit","prompt":"hello"}"#;
    const TOOL_CALL: &str = r#"{"session_id":"abc123","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#;

    fn add_hooks(path: &std::path::Path) {
        let mut hooks = Node::Object(Members::new());
        settings::add_hooks(&mut hooks, COMMAND).unwrap();
        settings::write(path, &hooks).unwrap();
    }

    fn record(scratch: &TestDir, events: &[&str]) {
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

    fn after(minutes: u64) -> Timestamp {
        let later = identity::now()
            .unix_millis()
            .saturating_add(minutes.saturating_mul(60_000));
        Timestamp::from_unix_millis(later)
    }

    #[test]
    fn ages_read_naturally() {
        let now = Timestamp::from_unix_millis(10_000_000_000);
        let ago = |seconds: u64| {
            age(
                now,
                Timestamp::from_unix_millis(
                    now.unix_millis()
                        .saturating_sub(seconds.saturating_mul(1_000)),
                ),
            )
        };
        assert_eq!(ago(2), "just now");
        assert_eq!(ago(42), "42 s ago");
        assert_eq!(ago(150), "2 min ago");
        assert_eq!(ago(7_300), "2 h ago");
        assert_eq!(ago(400_000), "4 days ago");
    }

    #[test]
    fn plain_status_describes_a_machine_before_and_after_install() {
        let scratch = TestDir::new();
        let home = scratch.home();
        let user_settings = scratch.path().join(".claude/settings.json");
        let managed_settings = scratch.path().join("managed-settings.json");
        let plain = || {
            render_plain(&gather(
                &home,
                Some(&user_settings),
                &managed_settings,
                identity::now(),
            ))
        };

        let before = plain();
        assert!(
            before
                .contains("state: Not recording. No hooks are in place. Run `recorder install`.\n")
        );
        assert!(before.contains("config: defaults\n"));
        assert!(before.contains("key: none yet\n"));
        assert!(before.contains("log: no rows yet\n"));
        assert!(before.contains("settings.json not present\n"));
        assert!(!home.root().exists());

        add_hooks(&user_settings);
        assert!(plain().contains("state: Ready. Hooks are in place and nothing is recorded yet."));
        record(&scratch, &[SESSION_START, TOOL_CALL]);
        fs::write(&managed_settings, r#"{"hooks":{"PreToolUse":[]}}"#).unwrap();

        let after = plain();
        assert!(after.contains("state: Recording. No problems found. Last event just now.\n"));
        assert!(after.contains("(ML-DSA-87)\n"));
        assert!(
            after.contains(
                "log: 2 rows in 1 segment(s), anchored through row 1, 1 not yet anchored\n"
            )
        );
        assert!(after.contains("last event: tool_call Bash at 20"));
        assert!(after.contains("missed events waiting to be reported: 0\n"));
        assert!(after.contains("errors in the last 24 hours: 0\n"));
        assert_eq!(after.matches(": hook in place\n").count(), 6);
        assert_eq!(after.matches(": no hook\n").count(), 6);
    }

    #[test]
    fn plain_status_says_when_the_config_stops_recording() {
        let scratch = TestDir::new();
        let home = scratch.home();
        home.prepare().unwrap();
        fs::write(home.config_path(), "[content]\nmode = \"hsah\"\n").unwrap();
        let managed = scratch.path().join("managed-settings.json");
        let text = render_plain(&gather(&home, None, &managed, identity::now()));
        assert!(text.contains("state: Not recording. config.toml is not usable"));
        assert!(text.contains("config: not usable, recording is stopped"));
        assert!(text.contains("Claude Code user settings: location not known\n"));
    }

    #[test]
    fn styled_status_leads_with_the_state_and_groups_the_rest() {
        let scratch = TestDir::new();
        let home = scratch.home();
        let user_settings = scratch.path().join(".claude/settings.json");
        let managed_settings = scratch.path().join("managed-settings.json");
        let styled = |now: Timestamp| {
            let report = gather(&home, Some(&user_settings), &managed_settings, now);
            render_styled(&report, Some(scratch.path()))
        };

        let before = styled(identity::now());
        assert!(before.contains("Not recording"));
        assert!(before.contains("~/recorder-home, not created yet"));

        add_hooks(&user_settings);
        let ready = styled(identity::now());
        assert!(ready.contains("Ready"));
        assert!(ready.contains("6 of 6 hooks in ~/.claude/settings.json"));

        record(&scratch, &[SESSION_START, PROMPT, TOOL_CALL]);
        let recording = styled(after(3));
        assert!(recording.contains("No problems found. Last event 3 min ago."));
        for heading in ["Log", "Evidence", "Coverage"] {
            assert!(recording.contains(&format!("\u{1b}[1m{heading}\u{1b}[0m")));
        }
        assert!(recording.contains("1 of 3 rows, the rest at the next anchor"));
        assert!(recording.contains("tool_call Bash, 3 min ago"));
        assert!(!recording.contains("Attention"));

        record(&scratch, &["not an event"]);
        let troubled = styled(after(3));
        assert!(troubled.contains("Recording, needs attention"));
        assert!(
            troubled
                .contains("1 missed event waiting to be reported, 1 error in the last 24 hours.")
        );
        assert!(troubled.contains("1 event, noted in the next row"));
        assert!(troubled.contains("event is not a JSON object"));

        fs::write(home.config_path(), "[content]\nmode = \"hsah\"\n").unwrap();
        assert!(styled(identity::now()).contains("config.toml is not usable"));
    }

    #[test]
    fn errors_older_than_a_day_no_longer_count() {
        let scratch = TestDir::new();
        let home = scratch.home();
        let user_settings = scratch.path().join(".claude/settings.json");
        add_hooks(&user_settings);
        record(&scratch, &[SESSION_START]);
        append_error(&home, "2020-01-01T00:00:00.000Z", "an old problem").unwrap();
        let managed = scratch.path().join("managed.json");
        let report = gather(&home, Some(&user_settings), &managed, identity::now());
        let text = render_styled(&report, Some(scratch.path()));
        assert!(text.contains("No problems found."));
        assert!(text.contains("all 1 row"));
        assert!(!text.contains("an old problem"));
    }

    #[test]
    fn hooks_that_come_from_a_plugin_count_as_in_place() {
        let scratch = TestDir::new();
        let managed = scratch.path().join("managed.json");
        let mut report = gather(&scratch.home(), None, &managed, identity::now());
        assert!(render_plain(&report).contains("No hooks are in place"));

        let hooks_file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../plugins/scrutari-recorder/hooks/hooks.json"
        );
        report.plugin = Some(SettingsView::read_plugin(std::path::Path::new(hooks_file)));
        let text = render_plain(&report);
        assert!(!text.contains("No hooks are in place"));
        assert!(text.contains("Claude plugin hooks: "));
        assert!(text.contains("  SessionEnd: hook in place\n"));
        assert!(render_styled(&report, None).contains("6 of 6 hooks in "));
    }

    #[test]
    fn styled_status_names_the_hooks_that_are_missing() {
        let scratch = TestDir::new();
        let user_settings = scratch.path().join(".claude/settings.json");
        add_hooks(&user_settings);
        let mut current = settings::read(&user_settings).unwrap().unwrap();
        let hooks = current.as_object_mut().unwrap();
        let events = hooks[0].1.as_object_mut().unwrap();
        events.retain(|(event, _)| event != "PreToolUse" && event != "SessionEnd");
        settings::write(&user_settings, &current).unwrap();
        let managed = scratch.path().join("managed.json");
        let report = gather(
            &scratch.home(),
            Some(&user_settings),
            &managed,
            identity::now(),
        );
        let text = render_styled(&report, Some(scratch.path()));
        assert!(
            text.contains(
                "4 of 6 hooks in ~/.claude/settings.json, missing PreToolUse, SessionEnd"
            )
        );
        assert!(text.contains("not set"));
    }
}
