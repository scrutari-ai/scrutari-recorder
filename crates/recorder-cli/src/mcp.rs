//! `recorder mcp`: runs an MCP tool server behind the recorder. A tool call is on record
//! before the server sees it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use recorder_adapters::mcp::{self, AgentLine, MessageId};
use recorder_core::content::Detail;
use recorder_core::label::Label;
use recorder_core::row::{Agent, RowData};
use recorder_store::home::RecorderHome;
use recorder_store::log::note_missed_event;

use crate::config::{McpConfig, OnWriteFailure};
use crate::error::CliError;
use crate::hook::report;
use crate::journal::{Journal, Origin};
use crate::mcp_relay;

pub(crate) const AGENT_CLOSED: &str = "agent_closed";
pub(crate) const SERVER_EXITED: &str = "server_exited";
pub(crate) const MESSAGE_TOO_LONG: &str = "message_too_long";
pub(crate) const UNREADABLE_MESSAGE: &str = "unreadable_message";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Names {
    pub(crate) agent: Agent,
    pub(crate) server: Label,
    pub(crate) run: Option<Label>,
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) cwd: String,
    pub(crate) session: String,
}

/// What happens to a line from the agent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Forward,
    /// The line is not passed on and the agent gets this answer.
    Answer(String),
    End(&'static str),
}

#[derive(Debug, Default)]
struct State {
    started: bool,
    closed: bool,
    /// Calls that wait for a reply, with the tool name their rows carry.
    open: HashMap<MessageId, String>,
}

#[derive(Debug)]
pub(crate) struct Recording {
    journal: Journal,
    server: Label,
    run: Option<Label>,
    state: Mutex<State>,
}

pub(crate) fn run(
    agent: Agent,
    server: Label,
    run: Option<Label>,
    command: &[OsString],
) -> Result<(), CliError> {
    let (program, arguments) = command.split_first().ok_or(CliError::NoServerCommand)?;
    let origin = Origin::here(agent)?;
    let names = Names {
        agent: origin.agent,
        server,
        run,
        user: origin.user,
        host: origin.host,
        cwd: origin.cwd,
        session: origin.session,
    };
    let recording = Recording::open(RecorderHome::from_environment()?, names)?;
    let server = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(CliError::ServerStart)?;
    mcp_relay::relay(&Arc::new(recording), io::stdin(), io::stdout(), server);
    Ok(())
}

impl Recording {
    pub(crate) fn open(home: RecorderHome, names: Names) -> Result<Self, CliError> {
        let origin = Origin {
            agent: names.agent,
            user: names.user,
            host: names.host,
            cwd: names.cwd,
            session: names.session,
        };
        Ok(Self {
            journal: Journal::open(home, origin)?,
            server: names.server,
            run: names.run,
            state: Mutex::new(State::default()),
        })
    }

    pub(crate) const fn limits(&self) -> McpConfig {
        self.journal.config().mcp
    }

    pub(crate) fn on_agent_line(&self, line: &[u8]) -> Step {
        if line.iter().all(u8::is_ascii_whitespace) {
            return Step::Forward;
        }
        let Ok(AgentLine { client, call }) = mcp::read_agent_line(line) else {
            return Step::End(UNREADABLE_MESSAGE);
        };
        let mut state = self.state();
        if state.closed {
            return Step::End(SERVER_EXITED);
        }
        if !state.started {
            state.started = true;
            let start = mcp::session_start(&self.server, self.run.as_ref(), client);
            self.write(start, None);
        }
        let Some(call) = call else {
            return Step::Forward;
        };
        if state.open.len() >= self.limits().max_open_calls {
            report(
                self.journal.home(),
                "a tool call was refused: too many calls wait for a reply",
            );
            return Step::Answer(mcp::refusal(call.raw_id));
        }
        let written = self.journal.capture().is_some_and(|capture| {
            let (row, detail) = mcp::tool_call(&self.server, &call, &capture);
            self.write(row, detail)
        });
        if !written && self.limits().on_write_failure == OnWriteFailure::Refuse {
            return Step::Answer(mcp::refusal(call.raw_id));
        }
        if let Some(id) = call.id {
            let tool = mcp::tool_name(&self.server, &call.tool);
            state.open.insert(id, tool);
        }
        Step::Forward
    }

    pub(crate) fn on_server_line(&self, line: &[u8]) {
        if line.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let reply = match mcp::read_server_line(line) {
            Ok(Some(reply)) => reply,
            Ok(None) => return,
            Err(error) => {
                let _ = note_missed_event(self.journal.home());
                let message = format!("a line from the server could not be read: {error}");
                report(self.journal.home(), &message);
                return;
            }
        };
        let mut state = self.state();
        if state.closed {
            return;
        }
        let Some(tool) = state.open.remove(&reply.id) else {
            return;
        };
        if let Some(capture) = self.journal.capture() {
            let (row, detail) = mcp::tool_result(tool, &reply, &capture);
            self.write(row, detail);
        }
    }

    /// Ends the session. Nothing is recorded after this.
    pub(crate) fn close(&self, reason: &str) {
        let mut state = self.state();
        if state.closed {
            return;
        }
        state.closed = true;
        if state.started {
            self.write(mcp::session_stop(reason), None);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the row is on disk.
    fn write(&self, data: RowData, detail: Option<Detail>) -> bool {
        self.journal.write(data, detail, self.limits().write_budget)
    }
}
