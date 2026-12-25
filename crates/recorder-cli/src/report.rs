use std::collections::HashMap;
use std::io::{self, Write};
use std::path::PathBuf;

use recorder_adapters::claude_tools::{MODES_WITHOUT_PERMISSION_CHECKS, tool_class, tool_input};
use recorder_core::receipt::{CallInput, ReceiptOptions, SessionRow, ToolClass, summarize};
use recorder_core::rules::{RuleError, RuleSet};
use recorder_core::stored::{
    KIND_GAP, KIND_PROMPT, KIND_SESSION_START, KIND_TOOL_CALL, KIND_TOOL_RESULT, StoredRow,
};
use recorder_crypto::digest::AwsLcHmacSha256;
use recorder_store::detail::{DetailRecord, visit_details};
use recorder_store::home::RecorderHome;
use recorder_store::inspect::{summarize as summarize_log, visit_records};
use recorder_store::log::LogRecord;

use crate::claude;
use crate::config::Config;
use crate::error::CliError;
use crate::report_view::{ReceiptView, render_receipt, render_sessions};
use crate::ui::Look;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ReportError {
    #[error("no session has been recorded yet")]
    NoSessions,
    #[error("session {0} is not in the log; `recorder report --list` shows the sessions")]
    UnknownSession(String),
    #[error("run {0} is not in the log; `recorder report --list` shows the runs")]
    UnknownRun(String),
    #[error(transparent)]
    Rule(#[from] RuleError),
}

#[derive(Debug, Clone)]
pub(crate) struct ReportRequest {
    pub(crate) home: RecorderHome,
    pub(crate) session: Option<String>,
    pub(crate) list: bool,
    pub(crate) share: bool,
    pub(crate) look: Look,
    pub(crate) user_home: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SessionLine {
    pub(crate) id: String,
    pub(crate) agent: String,
    /// The run the session says it belongs to, from its first row.
    pub(crate) run: Option<String>,
    pub(crate) source: Option<String>,
    pub(crate) started: String,
    pub(crate) first_seq: i64,
    pub(crate) last_seq: i64,
    pub(crate) entries: u64,
    pub(crate) prompts: u64,
    pub(crate) tool_calls: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningKey {
    pub(crate) key_id: String,
    pub(crate) sig_alg: String,
}

#[derive(Debug, Default)]
struct LogIndex {
    sessions: Vec<SessionLine>,
    positions: HashMap<String, usize>,
    signatures: Vec<(i64, i64, SigningKey)>,
}

impl LogIndex {
    fn read(home: &RecorderHome) -> Result<Self, CliError> {
        let mut index = Self::default();
        visit_records(home, &mut |record| match record {
            LogRecord::Row(row) => {
                if let Ok(stored) = StoredRow::parse(&row.canonical) {
                    index.note_row(row.chain_seq, &stored);
                }
            }
            LogRecord::Anchor(anchor) => {
                let key = SigningKey {
                    key_id: anchor.signing_key_id,
                    sig_alg: anchor.sig_alg,
                };
                index.signatures.push((anchor.from_seq, anchor.to_seq, key));
            }
        })?;
        Ok(index)
    }

    fn note_row(&mut self, chain_seq: i64, row: &StoredRow) {
        if row.session.is_empty() {
            return;
        }
        let position = if let Some(position) = self.positions.get(&row.session) {
            *position
        } else {
            self.sessions.push(SessionLine {
                id: row.session.clone(),
                agent: row.agent.clone(),
                started: row.ts.clone(),
                first_seq: chain_seq,
                ..SessionLine::default()
            });
            let position = self.sessions.len().saturating_sub(1);
            self.positions.insert(row.session.clone(), position);
            position
        };
        let Some(line) = self.sessions.get_mut(position) else {
            return;
        };
        line.last_seq = chain_seq;
        line.entries = line.entries.saturating_add(1);
        if row.kind == KIND_SESSION_START && line.run.is_none() {
            line.run.clone_from(&row.data.run);
            line.source.clone_from(&row.data.source);
        }
        match row.kind.as_str() {
            KIND_PROMPT => line.prompts = line.prompts.saturating_add(1),
            KIND_TOOL_CALL => line.tool_calls = line.tool_calls.saturating_add(1),
            _ => {}
        }
    }

    fn pick(&self, wanted: Option<&str>) -> Result<&SessionLine, ReportError> {
        match wanted {
            Some(id) => self
                .positions
                .get(id)
                .and_then(|position| self.sessions.get(*position))
                .ok_or_else(|| ReportError::UnknownSession(id.to_owned())),
            None => self
                .sessions
                .iter()
                .max_by_key(|line| line.last_seq)
                .ok_or(ReportError::NoSessions),
        }
    }

    fn signed_through(&self) -> i64 {
        self.signatures
            .iter()
            .map(|(_, to_seq, _)| *to_seq)
            .max()
            .unwrap_or_default()
    }

    fn keys_for(&self, line: &SessionLine) -> Vec<SigningKey> {
        let mut keys: Vec<SigningKey> = Vec::new();
        for (from_seq, to_seq, key) in &self.signatures {
            let overlaps = *from_seq <= line.last_seq && *to_seq >= line.first_seq;
            if overlaps && !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        keys
    }
}

pub(crate) fn recorded_sessions(home: &RecorderHome) -> Result<Vec<SessionLine>, CliError> {
    Ok(LogIndex::read(home)?.sessions)
}

fn session_rows(home: &RecorderHome, line: &SessionLine) -> Result<Vec<SessionRow>, CliError> {
    let mut rows = Vec::new();
    visit_records(home, &mut |record| {
        let LogRecord::Row(row) = record else {
            return;
        };
        let Ok(stored) = StoredRow::parse(&row.canonical) else {
            return;
        };
        let in_session = stored.session == line.id;
        let gap_inside = stored.kind == KIND_GAP
            && row.chain_seq > line.first_seq
            && row.chain_seq < line.last_seq;
        if in_session || gap_inside {
            rows.push(SessionRow {
                chain_seq: row.chain_seq,
                row: stored,
                input: None,
                output: Vec::new(),
            });
        }
    })?;
    Ok(rows)
}

fn read_input(row: &StoredRow, record: &DetailRecord) -> CallInput {
    let matching = record.detail().filter(|detail| {
        row.data
            .input
            .as_ref()
            .is_some_and(|input| input.matches(detail, &AwsLcHmacSha256))
    });
    match matching {
        None => CallInput::Mismatch,
        Some(detail) => tool_input(&detail.text).map_or(CallInput::Unreadable, CallInput::Read),
    }
}

fn is_command_result(row: &StoredRow) -> bool {
    row.kind == KIND_TOOL_RESULT
        && tool_class(row.data.tool.as_deref().unwrap_or_default()) == ToolClass::Command
}

fn attach_text(
    home: &RecorderHome,
    rows: &mut [SessionRow],
    rules: &RuleSet,
) -> Result<(), CliError> {
    let wanted: HashMap<i64, usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.row.kind == KIND_TOOL_CALL || is_command_result(&entry.row))
        .map(|(position, entry)| (entry.chain_seq, position))
        .collect();
    visit_details(home, &mut |record| {
        let entry = wanted
            .get(&record.chain_seq)
            .and_then(|position| rows.get_mut(*position));
        let Some(entry) = entry else {
            return;
        };
        if entry.row.kind == KIND_TOOL_CALL {
            if !matches!(entry.input, Some(CallInput::Read(_))) {
                entry.input = Some(read_input(&entry.row, &record));
            }
            return;
        }
        let output = record.detail().filter(|detail| {
            entry
                .row
                .data
                .output
                .as_ref()
                .is_some_and(|output| output.matches(detail, &AwsLcHmacSha256))
        });
        if let Some(detail) = output {
            entry.output = rules.output_signs(&detail.text);
        }
    })?;
    for entry in rows.iter_mut() {
        if entry.row.kind == KIND_TOOL_CALL && entry.input.is_none() {
            entry.input = Some(CallInput::NotKept);
        }
    }
    Ok(())
}

pub(crate) fn report(session: Option<String>, list: bool, share: bool) -> Result<(), CliError> {
    let request = ReportRequest {
        home: RecorderHome::from_environment()?,
        session,
        list,
        share,
        look: Look::detect(),
        user_home: claude::user_home(),
    };
    run_report(&request, &mut io::stdout())
}

pub(crate) fn run_report(request: &ReportRequest, out: &mut impl Write) -> Result<(), CliError> {
    let config = Config::load(&request.home.config_path())?;
    let index = LogIndex::read(&request.home)?;
    if request.list {
        if index.sessions.is_empty() {
            return Err(ReportError::NoSessions.into());
        }
        out.write_all(render_sessions(&index.sessions, request.look).as_bytes())?;
        return Ok(out.flush()?);
    }
    let line = index.pick(request.session.as_deref())?;
    let rules = config.report_rules().map_err(ReportError::Rule)?;
    let mut rows = session_rows(&request.home, line)?;
    attach_text(&request.home, &mut rows, &rules)?;
    let receipt = summarize(
        &rows,
        &ReceiptOptions {
            rules: &rules,
            classify: tool_class,
            modes_without_checks: &MODES_WITHOUT_PERMISSION_CHECKS,
        },
    );
    let keys = index.keys_for(line);
    let view = ReceiptView {
        receipt: &receipt,
        signed_through: index.signed_through(),
        keys: &keys,
        waiting_missed: summarize_log(&request.home)?.missed_events,
        share: request.share,
        max_listed: config.report_max_listed,
        max_text_chars: config.report_max_text_chars,
        user_home: request.user_home.as_deref(),
        look: request.look,
    };
    out.write_all(render_receipt(&view).as_bytes())?;
    Ok(out.flush()?)
}
