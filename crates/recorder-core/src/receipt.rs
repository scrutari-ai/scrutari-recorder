use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::row::SOURCE_MCP_PROXY;
use crate::rules::{OutputSign, RuleKind, RuleSet};
use crate::stored::{
    KIND_GAP, KIND_PROMPT, KIND_SESSION_START, KIND_SESSION_STOP, KIND_TOOL_CALL, KIND_TOOL_RESULT,
    StoredRow,
};
use crate::time::Timestamp;

const CHECK_KINDS: [RuleKind; 3] = [RuleKind::Test, RuleKind::Build, RuleKind::Lint];
const MILLIS_PER_SECOND: u64 = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolClass {
    Command,
    FileChange,
    FileRead,
    WebFetch,
    WebSearch,
    Subagent,
    Mcp(String),
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolInput {
    pub command: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallInput {
    Read(ToolInput),
    NotKept,
    Mismatch,
    Unreadable,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub chain_seq: i64,
    pub row: StoredRow,
    pub input: Option<CallInput>,
    pub output: Vec<OutputSign>,
}

#[derive(Debug, Clone, Copy)]
pub struct ReceiptOptions<'a> {
    pub rules: &'a RuleSet,
    pub classify: fn(&str) -> ToolClass,
    pub modes_without_checks: &'a [&'a str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cited {
    pub chain_seq: i64,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OutputEvidence {
    Nothing,
    PassOnly,
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRun {
    pub chain_seq: i64,
    pub command: String,
    pub outcome: Outcome,
    pub status_hidden: bool,
    pub output: OutputEvidence,
    pub after_last_change: bool,
}

#[derive(Clone, Copy)]
struct CallResult<'a> {
    ok: Option<bool>,
    signs: &'a [OutputSign],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub kind: RuleKind,
    pub runs: u64,
    pub last: Option<CheckRun>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Concern {
    SensitiveFileRead,
    SensitiveFileChanged,
    SensitiveFileInCommand,
    ChangedOutsideFolder,
    PackageInstall,
    Network,
    Destructive,
    ChecksBypassed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attention {
    pub concern: Concern,
    pub rule: Option<String>,
    pub chain_seq: i64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GapNote {
    pub chain_seq: i64,
    pub ts: String,
    pub missed: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Receipt {
    pub session: String,
    pub agent: String,
    pub agent_version: Option<String>,
    pub model: Option<String>,
    pub cwd: String,
    pub started: Option<String>,
    pub ended: Option<String>,
    pub start_recorded: bool,
    pub stop_recorded: bool,
    /// The session was recorded by the MCP proxy, which sees tool calls and nothing else.
    pub tool_calls_only: bool,
    pub duration_secs: Option<u64>,
    pub prompts: u64,
    pub tool_calls: u64,
    pub commands: u64,
    pub commands_failed: u64,
    pub failed_commands: Vec<Cited>,
    pub files_changed: Vec<Cited>,
    pub files_read: u64,
    pub pages_fetched: u64,
    pub hosts: Vec<String>,
    pub searches: u64,
    pub subagents: u64,
    pub mcp_calls: Vec<(String, u64)>,
    pub modes: Vec<(String, u64)>,
    pub checks: Vec<Check>,
    pub attention: Vec<Attention>,
    pub calls_not_kept: u64,
    pub calls_mismatched: u64,
    pub calls_unreadable: u64,
    pub calls_without_mode: u64,
    pub gaps: Vec<GapNote>,
    pub first_seq: i64,
    pub last_seq: i64,
    pub entries: u64,
}

#[derive(Default)]
struct Working {
    changed: BTreeMap<String, i64>,
    read: BTreeSet<String>,
    hosts: BTreeSet<String>,
    mcp: BTreeMap<String, u64>,
    modes: BTreeMap<String, u64>,
    check_runs: Vec<(RuleKind, CheckRun)>,
    last_change_seq: i64,
}

pub fn summarize(rows: &[SessionRow], options: &ReceiptOptions<'_>) -> Receipt {
    let results: HashMap<&str, CallResult<'_>> = rows
        .iter()
        .filter(|entry| entry.row.kind == KIND_TOOL_RESULT)
        .filter_map(|entry| {
            let result = CallResult {
                ok: entry.row.data.ok,
                signs: &entry.output,
            };
            Some((entry.row.data.call_id.as_deref()?, result))
        })
        .collect();
    let mut receipt = Receipt::default();
    let mut working = Working::default();
    for entry in rows {
        let row = &entry.row;
        if row.kind == KIND_GAP {
            receipt.gaps.push(GapNote {
                chain_seq: entry.chain_seq,
                ts: row.ts.clone(),
                missed: row.data.missed.unwrap_or_default(),
            });
            continue;
        }
        note_position(&mut receipt, entry);
        match row.kind.as_str() {
            KIND_SESSION_START => {
                receipt.agent_version = receipt
                    .agent_version
                    .take()
                    .or_else(|| row.data.agent_version.clone());
                receipt.model = receipt.model.take().or_else(|| row.data.model.clone());
                receipt.tool_calls_only |= row.data.source.as_deref() == Some(SOURCE_MCP_PROXY);
            }
            KIND_PROMPT => receipt.prompts = receipt.prompts.saturating_add(1),
            KIND_TOOL_CALL => note_call(&mut receipt, &mut working, entry, &results, options),
            _ => {}
        }
        receipt.stop_recorded = row.kind == KIND_SESSION_STOP;
    }
    finish(receipt, working)
}

fn note_position(receipt: &mut Receipt, entry: &SessionRow) {
    let row = &entry.row;
    if receipt.entries == 0 {
        receipt.session.clone_from(&row.session);
        receipt.agent.clone_from(&row.agent);
        receipt.first_seq = entry.chain_seq;
        receipt.started = Some(row.ts.clone());
        receipt.start_recorded = row.kind == KIND_SESSION_START;
    }
    if receipt.cwd.is_empty() {
        receipt.cwd.clone_from(&row.cwd);
    }
    receipt.entries = receipt.entries.saturating_add(1);
    receipt.last_seq = entry.chain_seq;
    receipt.ended = Some(row.ts.clone());
}

fn bump(counts: &mut BTreeMap<String, u64>, name: &str) {
    let count = counts.entry(name.to_owned()).or_default();
    *count = count.saturating_add(1);
}

fn count_by_class(
    receipt: &mut Receipt,
    working: &mut Working,
    class: &ToolClass,
    outcome: Outcome,
) {
    match class {
        ToolClass::Command => {
            receipt.commands = receipt.commands.saturating_add(1);
            if outcome == Outcome::Failed {
                receipt.commands_failed = receipt.commands_failed.saturating_add(1);
            }
        }
        ToolClass::WebFetch => receipt.pages_fetched = receipt.pages_fetched.saturating_add(1),
        ToolClass::WebSearch => receipt.searches = receipt.searches.saturating_add(1),
        ToolClass::Subagent => receipt.subagents = receipt.subagents.saturating_add(1),
        ToolClass::Mcp(server) => bump(&mut working.mcp, server),
        ToolClass::FileChange | ToolClass::FileRead | ToolClass::Other => {}
    }
}

fn usable_input<'a>(receipt: &mut Receipt, entry: &'a SessionRow) -> Option<&'a ToolInput> {
    let counter = match &entry.input {
        Some(CallInput::Read(input)) => return Some(input),
        Some(CallInput::Mismatch) => &mut receipt.calls_mismatched,
        Some(CallInput::Unreadable) => &mut receipt.calls_unreadable,
        Some(CallInput::NotKept) | None => &mut receipt.calls_not_kept,
    };
    *counter = counter.saturating_add(1);
    None
}

fn note_call(
    receipt: &mut Receipt,
    working: &mut Working,
    entry: &SessionRow,
    results: &HashMap<&str, CallResult<'_>>,
    options: &ReceiptOptions<'_>,
) {
    let data = &entry.row.data;
    let seq = entry.chain_seq;
    let tool = data.tool.as_deref().unwrap_or_default();
    receipt.tool_calls = receipt.tool_calls.saturating_add(1);
    match data.permission_mode.as_deref() {
        Some(mode) => {
            bump(&mut working.modes, mode);
            if options.modes_without_checks.contains(&mode) {
                flag(receipt, Concern::ChecksBypassed, None, seq, tool);
            }
        }
        None => receipt.calls_without_mode = receipt.calls_without_mode.saturating_add(1),
    }
    let result = data.call_id.as_deref().and_then(|id| results.get(id));
    let outcome = match result.and_then(|result| result.ok) {
        Some(true) => Outcome::Passed,
        Some(false) => Outcome::Failed,
        None => Outcome::Unknown,
    };
    let signs = result.map_or(&[][..], |result| result.signs);
    let class = (options.classify)(tool);
    count_by_class(receipt, working, &class, outcome);
    let Some(input) = usable_input(receipt, entry) else {
        return;
    };
    match class {
        ToolClass::Command => {
            if let Some(command) = &input.command {
                let run = CommandRun {
                    seq,
                    command,
                    outcome,
                    signs,
                };
                note_command(receipt, working, &run, options.rules);
            }
        }
        ToolClass::FileChange => {
            if let Some(path) = &input.path {
                working.changed.entry(path.clone()).or_insert(seq);
                working.last_change_seq = seq;
                note_path(
                    receipt,
                    seq,
                    path,
                    Concern::SensitiveFileChanged,
                    options.rules,
                );
                if is_outside(&receipt.cwd, path) {
                    flag(receipt, Concern::ChangedOutsideFolder, None, seq, path);
                }
            }
        }
        ToolClass::FileRead => {
            if let Some(path) = &input.path {
                working.read.insert(path.clone());
                note_path(
                    receipt,
                    seq,
                    path,
                    Concern::SensitiveFileRead,
                    options.rules,
                );
            }
        }
        ToolClass::WebFetch => working.hosts.extend(input.host.clone()),
        ToolClass::WebSearch | ToolClass::Subagent | ToolClass::Mcp(_) | ToolClass::Other => {}
    }
}

struct CommandRun<'a> {
    seq: i64,
    command: &'a str,
    outcome: Outcome,
    signs: &'a [OutputSign],
}

fn output_evidence(signs: &[OutputSign], rule: &str) -> OutputEvidence {
    signs
        .iter()
        .filter(|sign| sign.rule == rule)
        .map(|sign| {
            if sign.failed {
                OutputEvidence::Failure
            } else if sign.passed {
                OutputEvidence::PassOnly
            } else {
                OutputEvidence::Nothing
            }
        })
        .max()
        .unwrap_or(OutputEvidence::Nothing)
}

fn note_command(
    receipt: &mut Receipt,
    working: &mut Working,
    run: &CommandRun<'_>,
    rules: &RuleSet,
) {
    let (seq, command) = (run.seq, run.command);
    if run.outcome == Outcome::Failed {
        receipt.failed_commands.push(Cited {
            chain_seq: seq,
            text: command.to_owned(),
        });
    }
    for found in rules.matches(command, |_| true) {
        let concern = match found.kind {
            RuleKind::Test | RuleKind::Build | RuleKind::Lint => {
                let hidden = hides_exit_status(command, found.start, found.end);
                let output = output_evidence(run.signs, found.name);
                let earlier = working
                    .check_runs
                    .iter_mut()
                    .find(|(kind, check)| *kind == found.kind && check.chain_seq == seq);
                if let Some((_, check)) = earlier {
                    check.status_hidden |= hidden;
                    check.output = check.output.max(output);
                } else {
                    let check = CheckRun {
                        chain_seq: seq,
                        command: command.to_owned(),
                        outcome: run.outcome,
                        status_hidden: hidden,
                        output,
                        after_last_change: false,
                    };
                    working.check_runs.push((found.kind, check));
                }
                continue;
            }
            RuleKind::PackageInstall => Concern::PackageInstall,
            RuleKind::Network => Concern::Network,
            RuleKind::Destructive => Concern::Destructive,
            RuleKind::SensitiveFile => Concern::SensitiveFileInCommand,
        };
        flag(receipt, concern, Some(found.name), seq, command);
    }
}

fn without_quoted_text(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut open_quote = None;
    for character in text.chars() {
        match open_quote {
            Some(quote) if character == quote => open_quote = None,
            Some(_) => {}
            None if character == '\'' || character == '"' => open_quote = Some(character),
            None => kept.push(character),
        }
    }
    kept
}

pub(crate) fn hides_exit_status(command: &str, check_start: usize, check_end: usize) -> bool {
    let before = command.get(..check_start).unwrap_or_default();
    let after: Vec<char> = without_quoted_text(command.get(check_end..).unwrap_or_default())
        .chars()
        .collect();
    let pipes_report_failure = before.contains("pipefail");
    let at = |position: usize| after.get(position).copied().unwrap_or(' ');
    after.iter().enumerate().any(|(position, character)| {
        let previous = position.checked_sub(1).map_or(' ', at);
        let next = at(position.saturating_add(1));
        match character {
            ';' | '\n' => true,
            '|' => previous == '|' || next == '|' || !pipes_report_failure,
            '&' => previous != '&' && previous != '>' && next != '&' && next != '>',
            _ => false,
        }
    })
}

fn note_path(receipt: &mut Receipt, seq: i64, path: &str, concern: Concern, rules: &RuleSet) {
    let found = rules
        .matches(path, |kind| kind == RuleKind::SensitiveFile)
        .next();
    if let Some(found) = found {
        flag(receipt, concern, Some(found.name), seq, path);
    }
}

fn flag(receipt: &mut Receipt, concern: Concern, rule: Option<&str>, seq: i64, text: &str) {
    let seen = receipt
        .attention
        .iter()
        .any(|item| item.concern == concern && item.chain_seq == seq);
    if !seen {
        receipt.attention.push(Attention {
            concern,
            rule: rule.map(str::to_owned),
            chain_seq: seq,
            text: text.to_owned(),
        });
    }
}

fn normalized(path: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts
}

fn is_outside(cwd: &str, path: &str) -> bool {
    if !cwd.starts_with('/') {
        return false;
    }
    let joined;
    let absolute = if path.starts_with('/') {
        path
    } else {
        joined = format!("{cwd}/{path}");
        &joined
    };
    !normalized(absolute).starts_with(&normalized(cwd))
}

fn finish(mut receipt: Receipt, working: Working) -> Receipt {
    let seconds = |text: &Option<String>| {
        let millis = Timestamp::parse_rfc3339(text.as_deref()?)?.unix_millis();
        Some(millis / MILLIS_PER_SECOND)
    };
    receipt.duration_secs = seconds(&receipt.ended)
        .zip(seconds(&receipt.started))
        .map(|(ended, started)| ended.saturating_sub(started));
    let mut changed: Vec<Cited> = working
        .changed
        .into_iter()
        .map(|(text, chain_seq)| Cited { chain_seq, text })
        .collect();
    changed.sort_by_key(|cited| cited.chain_seq);
    receipt.files_changed = changed;
    receipt.files_read = u64::try_from(working.read.len()).unwrap_or(u64::MAX);
    receipt.hosts = working.hosts.into_iter().collect();
    receipt.mcp_calls = working.mcp.into_iter().collect();
    receipt.modes = working.modes.into_iter().collect();
    receipt.checks = CHECK_KINDS
        .iter()
        .map(|kind| {
            let mut runs = working
                .check_runs
                .iter()
                .filter(|(found, _)| found == kind)
                .map(|(_, run)| run);
            let count = runs.clone().count();
            let last = runs.next_back().cloned().map(|mut run| {
                run.after_last_change = run.chain_seq > working.last_change_seq;
                run
            });
            Check {
                kind: *kind,
                runs: u64::try_from(count).unwrap_or(u64::MAX),
                last,
            }
        })
        .collect();
    receipt
        .attention
        .sort_by_key(|item| (item.chain_seq, item.concern));
    receipt
}
