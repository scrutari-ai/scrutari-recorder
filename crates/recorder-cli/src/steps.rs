//! `recorder steps`: prints what one session or one run did, one JSON line for each step,
//! with the text kept beside the log.

use std::collections::HashMap;
use std::io::{self, Write};

use recorder_core::label::Label;
use recorder_core::row::SOURCE_AGENT;
use recorder_core::stored::{
    KIND_GAP, KIND_PROMPT, KIND_TOOL_CALL, KIND_TOOL_RESULT, StoredContent, StoredRow,
};
use recorder_crypto::digest::AwsLcHmacSha256;
use recorder_store::detail::visit_details;
use recorder_store::home::RecorderHome;
use recorder_store::inspect::visit_records;
use recorder_store::log::LogRecord;
use serde::Serialize;

use crate::error::CliError;
use crate::report::{ReportError, SessionLine, recorded_sessions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// The latest session, with the other sessions of its run if it has one.
    Latest,
    Session(String),
    Run(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TextState {
    /// The text is the one whose fingerprint is in the signed row.
    MatchesRecord,
    NotKept,
    /// A text was found beside the log and it is not the recorded one. It is not printed.
    DoesNotMatch,
}

#[derive(Debug)]
struct Step {
    chain_seq: i64,
    row: StoredRow,
    /// The agent reported this step itself. The recorder did not see it happen.
    reported_by_agent: bool,
    text: Option<String>,
    state: Option<TextState>,
}

#[derive(Debug, Serialize)]
struct StepLine<'a> {
    step: u64,
    ts: &'a str,
    agent: &'a str,
    session: &'a str,
    kind: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reported_by_agent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ok: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    missed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redactions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text_state: Option<TextState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<&'a str>,
}

pub(crate) fn steps(session: Option<String>, run: Option<&Label>) -> Result<(), CliError> {
    let wanted = match (session, run) {
        (Some(id), _) => Wanted::Session(id),
        (None, Some(run)) => Wanted::Run(run.as_str().to_owned()),
        (None, None) => Wanted::Latest,
    };
    let home = RecorderHome::from_environment()?;
    print_steps(&home, &wanted, &mut io::stdout().lock())
}

pub(crate) fn print_steps(
    home: &RecorderHome,
    wanted: &Wanted,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let sessions = recorded_sessions(home)?;
    let chosen = choose(&sessions, wanted)?;
    let mut steps = read_steps(home, &chosen)?;
    attach_text(home, &mut steps)?;
    let mut number: u64 = 0;
    for step in &steps {
        number = number.saturating_add(1);
        let mut line = serde_json::to_vec(&step_line(number, step)).map_err(io::Error::from)?;
        line.push(b'\n');
        out.write_all(&line)?;
    }
    Ok(out.flush()?)
}

fn choose<'a>(
    sessions: &'a [SessionLine],
    wanted: &Wanted,
) -> Result<Vec<&'a SessionLine>, ReportError> {
    let of_run = |run: &str| -> Vec<&SessionLine> {
        sessions
            .iter()
            .filter(|line| line.run.as_deref() == Some(run))
            .collect()
    };
    match wanted {
        Wanted::Session(id) => sessions
            .iter()
            .find(|line| line.id == *id)
            .map(|line| vec![line])
            .ok_or_else(|| ReportError::UnknownSession(id.clone())),
        Wanted::Run(run) => {
            let found = of_run(run);
            if found.is_empty() {
                return Err(ReportError::UnknownRun(run.clone()));
            }
            Ok(found)
        }
        Wanted::Latest => {
            let latest = sessions
                .iter()
                .max_by_key(|line| line.last_seq)
                .ok_or(ReportError::NoSessions)?;
            Ok(latest.run.as_deref().map_or_else(|| vec![latest], of_run))
        }
    }
}

fn read_steps(home: &RecorderHome, chosen: &[&SessionLine]) -> Result<Vec<Step>, CliError> {
    let mut steps = Vec::new();
    visit_records(home, &mut |record| {
        let LogRecord::Row(row) = record else {
            return;
        };
        let Ok(stored) = StoredRow::parse(&row.canonical) else {
            return;
        };
        let session = chosen.iter().find(|line| line.id == stored.session);
        let spoken = session.is_some()
            && matches!(
                stored.kind.as_str(),
                KIND_PROMPT | KIND_TOOL_CALL | KIND_TOOL_RESULT
            );
        let gap_inside = stored.kind == KIND_GAP
            && chosen
                .iter()
                .any(|line| row.chain_seq > line.first_seq && row.chain_seq < line.last_seq);
        if spoken || gap_inside {
            let reported_by_agent =
                session.is_some_and(|line| line.source.as_deref() == Some(SOURCE_AGENT));
            steps.push(Step {
                chain_seq: row.chain_seq,
                row: stored,
                reported_by_agent,
                text: None,
                state: None,
            });
        }
    })?;
    Ok(steps)
}

fn content_of(row: &StoredRow) -> Option<&StoredContent> {
    match row.kind.as_str() {
        KIND_PROMPT => row.data.content.as_ref(),
        KIND_TOOL_CALL => row.data.input.as_ref(),
        KIND_TOOL_RESULT => row.data.output.as_ref(),
        _ => None,
    }
}

/// A text is printed only when its fingerprint is the one in the signed row.
fn attach_text(home: &RecorderHome, steps: &mut [Step]) -> Result<(), CliError> {
    let positions: HashMap<i64, usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, step)| content_of(&step.row).is_some())
        .map(|(position, step)| (step.chain_seq, position))
        .collect();
    visit_details(home, &mut |record| {
        let step = positions
            .get(&record.chain_seq)
            .and_then(|position| steps.get_mut(*position));
        let Some(step) = step else {
            return;
        };
        if step.state == Some(TextState::MatchesRecord) {
            return;
        }
        let matching = record.detail().filter(|detail| {
            content_of(&step.row).is_some_and(|content| content.matches(detail, &AwsLcHmacSha256))
        });
        match matching {
            Some(detail) => {
                step.text = Some(detail.text);
                step.state = Some(TextState::MatchesRecord);
            }
            None => step.state = Some(TextState::DoesNotMatch),
        }
    })?;
    for step in steps.iter_mut() {
        if step.state.is_none() && content_of(&step.row).is_some() {
            step.state = Some(TextState::NotKept);
        }
    }
    Ok(())
}

fn step_line(number: u64, step: &Step) -> StepLine<'_> {
    let row = &step.row;
    StepLine {
        step: number,
        ts: &row.ts,
        agent: &row.agent,
        session: &row.session,
        kind: &row.kind,
        reported_by_agent: step.reported_by_agent,
        tool: row.data.tool.as_deref(),
        call_id: row.data.call_id.as_deref(),
        ok: row.data.ok,
        missed: row.data.missed,
        reason: row.data.reason.as_deref(),
        redactions: content_of(row).map(|content| content.redactions),
        text_state: step.state,
        text: step.text.as_deref(),
    }
}
