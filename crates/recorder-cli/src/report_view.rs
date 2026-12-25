use std::fmt::Write as _;
use std::path::Path;

use recorder_core::receipt::{Attention, Check, Cited, Concern, Outcome, OutputEvidence, Receipt};
use recorder_core::rules::RuleKind;

use crate::report::{SessionLine, SigningKey};
use crate::ui::{Look, Mark};

const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const CUT_MARK: &str = "...";
const CONCERNS: [Concern; 8] = [
    Concern::SensitiveFileRead,
    Concern::SensitiveFileChanged,
    Concern::SensitiveFileInCommand,
    Concern::ChangedOutsideFolder,
    Concern::PackageInstall,
    Concern::Network,
    Concern::Destructive,
    Concern::ChecksBypassed,
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct ReceiptView<'a> {
    pub(crate) receipt: &'a Receipt,
    pub(crate) signed_through: i64,
    pub(crate) keys: &'a [SigningKey],
    pub(crate) waiting_missed: usize,
    pub(crate) share: bool,
    pub(crate) max_listed: usize,
    pub(crate) max_text_chars: usize,
    pub(crate) user_home: Option<&'a Path>,
    pub(crate) look: Look,
}

fn is_unsafe_on_a_terminal(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}

pub(crate) fn clean(text: &str, max_chars: usize) -> String {
    let mut cleaned = String::new();
    let mut last_was_space = true;
    for character in text.chars() {
        let character = if is_unsafe_on_a_terminal(character) || character.is_whitespace() {
            ' '
        } else {
            character
        };
        if character == ' ' && last_was_space {
            continue;
        }
        last_was_space = character == ' ';
        cleaned.push(character);
    }
    let cleaned = cleaned.trim_end();
    if cleaned.chars().count() <= max_chars {
        return cleaned.to_owned();
    }
    let kept: String = cleaned.chars().take(max_chars).collect();
    format!("{}{CUT_MARK}", kept.trim_end())
}

fn counted(count: u64, one: &str, many: &str) -> String {
    if count == 1 {
        format!("1 {one}")
    } else {
        format!("{count} {many}")
    }
}

fn length_of(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn when(ts: &str) -> String {
    match (ts.get(..10), ts.get(11..16)) {
        (Some(date), Some(time)) if ts.is_ascii() => format!("{date} {time} UTC"),
        _ => clean(ts, 32),
    }
}

fn lasted(seconds: u64) -> String {
    let minutes = seconds / SECONDS_PER_MINUTE;
    if minutes == 0 {
        "under a minute".to_owned()
    } else if minutes < MINUTES_PER_HOUR {
        format!("{minutes} min")
    } else {
        format!(
            "{} h {} min",
            minutes / MINUTES_PER_HOUR,
            minutes % MINUTES_PER_HOUR
        )
    }
}

fn entries(seqs: &[i64], max_listed: usize) -> String {
    let shown: Vec<String> = seqs.iter().take(max_listed).map(i64::to_string).collect();
    let word = if seqs.len() == 1 { "entry" } else { "entries" };
    let more = seqs.len().saturating_sub(shown.len());
    if more == 0 {
        format!("{word} {}", shown.join(", "))
    } else {
        format!("{word} {} and {more} more", shown.join(", "))
    }
}

fn concern_words(concern: Concern, count: u64) -> (&'static str, String) {
    match concern {
        Concern::SensitiveFileRead => (
            "Sensitive",
            counted(count, "sensitive file read", "sensitive files read"),
        ),
        Concern::SensitiveFileChanged => (
            "Sensitive",
            counted(count, "sensitive file changed", "sensitive files changed"),
        ),
        Concern::SensitiveFileInCommand => (
            "Sensitive",
            counted(
                count,
                "command names a sensitive file",
                "commands name a sensitive file",
            ),
        ),
        Concern::ChangedOutsideFolder => (
            "Outside",
            counted(
                count,
                "file changed outside the working folder",
                "files changed outside the working folder",
            ),
        ),
        Concern::PackageInstall => (
            "Install",
            counted(count, "package install command", "package install commands"),
        ),
        Concern::Network => (
            "Network",
            counted(count, "network command", "network commands"),
        ),
        Concern::Destructive => (
            "Destructive",
            counted(count, "destructive command", "destructive commands"),
        ),
        Concern::ChecksBypassed => (
            "Permissions",
            counted(
                count,
                "tool call ran with permission checks bypassed",
                "tool calls ran with permission checks bypassed",
            ),
        ),
    }
}

struct Page<'a> {
    view: &'a ReceiptView<'a>,
    text: String,
}

impl Page<'_> {
    fn section(&mut self, title: &str) {
        self.text.push_str(&self.view.look.section(title));
    }

    fn field(&mut self, mark: Mark, label: &str, detail: &str) {
        self.text
            .push_str(&self.view.look.field(mark, label, detail));
    }

    fn note(&mut self, text: &str) {
        self.text.push_str(&self.view.look.note(text));
    }

    fn clean(&self, text: &str) -> String {
        clean(text, self.view.max_text_chars)
    }

    fn list(&mut self, items: &[Cited], are_paths: bool) {
        if self.view.share {
            return;
        }
        let folder = format!("{}/", self.view.receipt.cwd);
        for item in items.iter().take(self.view.max_listed) {
            let inside = item.text.strip_prefix(&folder).filter(|_| are_paths);
            let shown = inside.unwrap_or(&item.text);
            let line = format!("entry {}  {}", item.chain_seq, self.clean(shown));
            self.text.push_str(&self.view.look.listed(&line));
        }
        let more = items.len().saturating_sub(self.view.max_listed);
        if more > 0 {
            let line = format!("and {more} more");
            self.text.push_str(&self.view.look.listed(&line));
        }
    }

    fn session(&mut self) {
        let receipt = self.view.receipt;
        self.section("Session");
        let mut agent = self.clean(&receipt.agent);
        if let Some(version) = &receipt.agent_version {
            let _ = write!(agent, " {}", self.clean(version));
        }
        if let Some(model) = &receipt.model {
            let _ = write!(agent, ", model {}", self.clean(model));
        }
        self.field(Mark::Info, "Agent", &agent);
        let mut started = receipt.started.as_deref().map_or_else(String::new, when);
        if let Some(seconds) = receipt.duration_secs {
            let _ = write!(started, ", ran {}", lasted(seconds));
        }
        started.push_str(if receipt.stop_recorded {
            ", ended normally"
        } else {
            ", no end was recorded"
        });
        let label = if receipt.start_recorded {
            "Started"
        } else {
            "First entry"
        };
        self.field(Mark::Info, label, &started);
        let folder = self
            .view
            .look
            .path(Path::new(&receipt.cwd), self.view.user_home);
        self.field(Mark::Info, "Folder", &self.clean(&folder));
        if !receipt.tool_calls_only {
            self.field(Mark::Info, "Prompts", &receipt.prompts.to_string());
        }
    }

    fn activity(&mut self) {
        let receipt = self.view.receipt;
        self.section("What it did");
        if receipt.tool_calls == 0 {
            self.note("No tool was used.");
            return;
        }
        let mut commands = format!(
            "{} run, {} failed",
            receipt.commands, receipt.commands_failed
        );
        if self.view.share && !receipt.failed_commands.is_empty() {
            let seqs: Vec<i64> = receipt
                .failed_commands
                .iter()
                .map(|item| item.chain_seq)
                .collect();
            let _ = write!(commands, " ({})", entries(&seqs, self.view.max_listed));
        }
        self.field(Mark::Info, "Commands", &commands);
        self.list(&receipt.failed_commands, false);
        let files = format!(
            "{} changed, {} read",
            receipt.files_changed.len(),
            receipt.files_read
        );
        self.field(Mark::Info, "Files", &files);
        self.list(&receipt.files_changed, true);
        if receipt.pages_fetched > 0 || receipt.searches > 0 {
            let mut web = format!(
                "{}, {}",
                counted(receipt.pages_fetched, "page fetched", "pages fetched"),
                counted(receipt.searches, "search", "searches")
            );
            if !self.view.share && !receipt.hosts.is_empty() {
                let hosts: Vec<String> = receipt
                    .hosts
                    .iter()
                    .take(self.view.max_listed)
                    .map(|host| self.clean(host))
                    .collect();
                let _ = write!(web, " ({})", hosts.join(", "));
            }
            self.field(Mark::Info, "Web", &web);
        }
        if receipt.subagents > 0 {
            self.field(Mark::Info, "Subagents", &receipt.subagents.to_string());
        }
        if !receipt.mcp_calls.is_empty() {
            let servers: Vec<String> = receipt
                .mcp_calls
                .iter()
                .take(self.view.max_listed)
                .map(|(server, calls)| {
                    format!(
                        "{} {}",
                        self.clean(server),
                        counted(*calls, "call", "calls")
                    )
                })
                .collect();
            self.field(Mark::Info, "MCP tools", &servers.join(", "));
        }
        if !receipt.modes.is_empty() {
            let modes: Vec<String> = receipt
                .modes
                .iter()
                .take(self.view.max_listed)
                .map(|(mode, calls)| {
                    format!(
                        "{} for {}",
                        self.clean(mode),
                        counted(*calls, "tool call", "tool calls")
                    )
                })
                .collect();
            self.field(Mark::Info, "Permissions", &modes.join(", "));
        }
    }

    fn check(&mut self, check: &Check) {
        let label = match check.kind {
            RuleKind::Test => "Tests",
            RuleKind::Build => "Build",
            _ => "Lint",
        };
        let files_changed = !self.view.receipt.files_changed.is_empty();
        let Some(last) = &check.last else {
            if check.kind == RuleKind::Test && files_changed {
                self.field(
                    Mark::Attention,
                    label,
                    "did not run, and files were changed",
                );
            } else {
                self.field(Mark::Info, label, "did not run");
            }
            return;
        };
        let runs = counted(check.runs, "time", "times");
        let timing = match (files_changed, last.after_last_change) {
            (false, _) => "",
            (true, true) => ", after the last file change",
            (true, false) => ", before the last file change",
        };
        let hidden = last.status_hidden && last.outcome != Outcome::Unknown;
        let (mark, verdict, reason) = match (hidden, last.outcome, last.output) {
            (_, Outcome::Unknown, _) => (Mark::Info, "has no recorded result", ""),
            (false, Outcome::Passed, _) => (Mark::Done, "passed", ""),
            (false, Outcome::Failed, _) => (Mark::Failed, "failed", ""),
            (true, _, OutputEvidence::Failure) => (
                Mark::Failed,
                "failed",
                ", as its output shows, while the command that follows it hides the exit status",
            ),
            (true, _, OutputEvidence::PassOnly) => (
                Mark::Info,
                "ended",
                ". The output that was kept shows a pass and no failure, but the command that follows the check hides its exit status",
            ),
            (true, _, OutputEvidence::Nothing) => (
                Mark::Attention,
                "ended",
                ", but its result is hidden by the command that follows it",
            ),
        };
        let passed_before_a_change = mark == Mark::Done && files_changed && !last.after_last_change;
        let mark = if passed_before_a_change {
            Mark::Attention
        } else {
            mark
        };
        let mut detail = format!("ran {runs}, last run {verdict}{timing}{reason}");
        if self.view.share {
            let _ = write!(detail, " (entry {})", last.chain_seq);
        } else {
            let _ = write!(
                detail,
                " (entry {}: {})",
                last.chain_seq,
                self.clean(&last.command)
            );
        }
        self.field(mark, label, &detail);
    }

    fn concern(&mut self, concern: Concern) {
        let found: Vec<&Attention> = self
            .view
            .receipt
            .attention
            .iter()
            .filter(|item| item.concern == concern)
            .collect();
        if found.is_empty() {
            return;
        }
        let (label, what) = concern_words(concern, length_of(found.len()));
        if !self.view.share {
            self.field(Mark::Attention, label, &what);
            let cited: Vec<Cited> = found
                .iter()
                .map(|item| Cited {
                    chain_seq: item.chain_seq,
                    text: item.text.clone(),
                })
                .collect();
            let are_paths = matches!(
                concern,
                Concern::SensitiveFileRead
                    | Concern::SensitiveFileChanged
                    | Concern::ChangedOutsideFolder
            );
            self.list(&cited, are_paths);
            return;
        }
        let seqs: Vec<i64> = found.iter().map(|item| item.chain_seq).collect();
        let mut rules: Vec<String> = Vec::new();
        for rule in found.iter().filter_map(|item| item.rule.as_deref()) {
            let rule = self.clean(rule);
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
        let mut detail = format!("{what} ({}", entries(&seqs, self.view.max_listed));
        if !rules.is_empty() {
            let word = if rules.len() == 1 { "rule" } else { "rules" };
            let _ = write!(detail, "; {word} {}", rules.join(", "));
        }
        detail.push(')');
        self.field(Mark::Attention, label, &detail);
    }

    fn not_recorded(&mut self) {
        let receipt = self.view.receipt;
        self.section("Not recorded");
        if receipt.tool_calls_only {
            self.note("This session was recorded by the MCP proxy. It sees the calls to one tool server and nothing else the agent did.");
            self.note("Prompts and permission modes are not recorded.");
        }
        self.note("The agent's replies are not recorded.");
        self.note("What a command did after it started is not recorded, only the command and how it ended.");
        if !receipt.start_recorded {
            self.note("The start of this session is not in the log, so anything before its first entry is missing.");
        }
        let calls =
            |count: u64, one: &str, many: &str| (count > 0).then(|| counted(count, one, many));
        let notes = [
            calls(
                receipt.calls_not_kept,
                "tool call has no text on this machine. It is counted above and was not read.",
                "tool calls have no text on this machine. They are counted above and were not read.",
            ),
            calls(
                receipt.calls_mismatched,
                "tool call has text on this machine that does not match its signed entry. The text was not used.",
                "tool calls have text on this machine that does not match their signed entries. The text was not used.",
            ),
            calls(
                receipt.calls_unreadable,
                "tool call has text that could not be read as a tool input.",
                "tool calls have text that could not be read as a tool input.",
            ),
            calls(
                if receipt.tool_calls_only {
                    0
                } else {
                    receipt.calls_without_mode
                },
                "tool call does not say which permission mode it ran under.",
                "tool calls do not say which permission mode they ran under.",
            ),
        ];
        for note in notes.into_iter().flatten() {
            self.note(&note);
        }
        for gap in receipt.gaps.iter().take(self.view.max_listed) {
            let events = counted(gap.missed, "event", "events");
            let note = format!(
                "{events} could not be written around {} (entry {}).",
                when(&gap.ts),
                gap.chain_seq
            );
            self.note(&note);
        }
        if self.view.waiting_missed > 0 {
            let events = counted(length_of(self.view.waiting_missed), "event", "events");
            self.note(&format!(
                "{events} could not be written and are not in the log yet."
            ));
        }
    }

    fn record(&mut self) {
        let receipt = self.view.receipt;
        self.section("Record");
        let span = receipt
            .last_seq
            .saturating_sub(receipt.first_seq)
            .saturating_add(1);
        let mut detail = if u64::try_from(span).is_ok_and(|span| span == receipt.entries) {
            format!(
                "{} (entries {} to {})",
                receipt.entries, receipt.first_seq, receipt.last_seq
            )
        } else {
            format!(
                "{} (between entries {} and {}, where other sessions also wrote)",
                receipt.entries, receipt.first_seq, receipt.last_seq
            )
        };
        if self.view.signed_through >= receipt.last_seq {
            detail.push_str(", all covered by a signature");
            self.field(Mark::Done, "Entries", &detail);
        } else {
            let _ = write!(
                detail,
                ", entries after {} are not covered by a signature yet",
                self.view.signed_through
            );
            self.field(Mark::Attention, "Entries", &detail);
        }
        for key in self.view.keys {
            let detail = format!("{} ({})", self.clean(&key.key_id), self.clean(&key.sig_alg));
            self.field(Mark::Info, "Key", &detail);
        }
    }
}

pub(crate) fn render_receipt(view: &ReceiptView<'_>) -> String {
    let look = view.look;
    let mut page = Page {
        view,
        text: look.banner(),
    };
    let session = page.clean(&view.receipt.session);
    let opening = if view.share {
        look.opening(
            Mark::Done,
            &format!("Shared view of session {session}"),
            "It holds no prompt text, command text, file name or output.",
        )
    } else {
        let detail = format!(
            "It shows recorded text, so keep it on your own screen. For someone else, use {}.",
            look.command("recorder report --share")
        );
        look.opening(
            Mark::Attention,
            &format!("Local view of session {session}"),
            &detail,
        )
    };
    page.text.push_str(&opening);
    page.session();
    page.activity();
    page.section("Checks");
    for check in &view.receipt.checks {
        page.check(check);
    }
    page.section("Attention");
    if view.receipt.attention.is_empty() {
        page.field(Mark::Done, "Nothing", "no rule matched");
    }
    for concern in CONCERNS {
        page.concern(concern);
    }
    page.not_recorded();
    page.record();
    let closing = format!(
        "Hand the record over with {}. Anyone can check it with {}.",
        look.command("recorder export --out <file>"),
        look.command("scrutari-verify --pack <file>")
    );
    page.text.push_str(&look.closing(&closing));
    page.text
}

pub(crate) fn render_sessions(sessions: &[SessionLine], look: Look) -> String {
    let mut text = look.banner();
    text.push_str(&look.section("Sessions"));
    for line in sessions.iter().rev() {
        let mut detail = format!(
            "{}, {}, {}, {}, {}",
            clean(&line.agent, 32),
            when(&line.started),
            counted(line.entries, "entry", "entries"),
            counted(line.prompts, "prompt", "prompts"),
            counted(line.tool_calls, "tool call", "tool calls")
        );
        if let Some(run) = &line.run {
            detail.push_str(", run ");
            detail.push_str(&clean(run, 32));
        }
        text.push_str(&look.field(Mark::Info, &clean(&line.id, 64), &detail));
    }
    let hint = format!(
        "Show one with {}.",
        look.command("recorder report --session <id>")
    );
    text.push_str(&look.closing(&hint));
    text
}
