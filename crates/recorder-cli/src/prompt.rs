//! `recorder prompt`: records the prompt an agent says it was given. The recorder did
//! not see the prompt arrive, so the session is marked as reported by the agent.

use std::io::{self, Read};

use recorder_core::label::Label;
use recorder_core::row::{Agent, Prompt, RowData, SOURCE_AGENT, SessionStart, SessionStop};
use recorder_store::home::RecorderHome;
use recorder_store::log::note_missed_event;

use crate::error::CliError;
use crate::hook::report;
use crate::journal::{Journal, Origin};

pub(crate) const PROMPT_RECORDED: &str = "prompt_recorded";

#[derive(Debug, thiserror::Error)]
pub(crate) enum PromptError {
    #[error("the prompt could not be read: {0}")]
    Read(io::Error),
    #[error("the prompt is larger than hook.max_event_bytes and was not recorded")]
    TooLong,
    #[error("the prompt is not UTF-8 text")]
    NotText,
    #[error("no prompt was given on standard input")]
    Empty,
    #[error("the prompt could not be recorded")]
    NotRecorded,
}

pub(crate) fn run(agent: Agent, run: Option<&Label>) -> Result<(), CliError> {
    let journal = Journal::open(RecorderHome::from_environment()?, Origin::here(agent)?)?;
    Ok(record(&journal, run, &mut io::stdin().lock())?)
}

pub(crate) fn record(
    journal: &Journal,
    run: Option<&Label>,
    input: &mut impl Read,
) -> Result<(), PromptError> {
    let max_bytes = journal.config().max_event_bytes;
    let mut bytes = Vec::new();
    input
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(PromptError::Read)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        let _ = note_missed_event(journal.home());
        report(
            journal.home(),
            "a prompt was not recorded: it is larger than hook.max_event_bytes",
        );
        return Err(PromptError::TooLong);
    }
    let text = String::from_utf8(bytes).map_err(|_| PromptError::NotText)?;
    if text.trim().is_empty() {
        return Err(PromptError::Empty);
    }
    let captured = journal
        .capture()
        .ok_or(PromptError::NotRecorded)?
        .content(&text);
    let start = RowData::SessionStart(SessionStart {
        source: Some(SOURCE_AGENT.to_owned()),
        run: run.map(|run| run.as_str().to_owned()),
        ..SessionStart::default()
    });
    let prompt = RowData::Prompt(Prompt {
        content: captured.content,
    });
    let stop = RowData::SessionStop(SessionStop {
        reason: Some(PROMPT_RECORDED.to_owned()),
        transcript: None,
    });
    let wait = journal.config().mcp.write_budget;
    for (row, detail) in [(start, None), (prompt, captured.detail), (stop, None)] {
        if !journal.write(row, detail, wait) {
            return Err(PromptError::NotRecorded);
        }
    }
    Ok(())
}
