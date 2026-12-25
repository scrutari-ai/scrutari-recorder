//! `recorder mcp`: runs an MCP tool server behind the recorder. A tool call is on record
//! before the server sees it.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use recorder_adapters::event::Capture;
use recorder_adapters::mcp::{self, AgentLine, MessageId};
use recorder_core::content::Detail;
use recorder_core::hex::lower_hex;
use recorder_core::label::Label;
use recorder_core::redact::Redactor;
use recorder_core::row::{Agent, RowContext, RowData};
use recorder_crypto::digest::{AwsLcHmacSha256, new_fingerprint_key, random_bytes};
use recorder_store::home::RecorderHome;
use recorder_store::keys::FileKeyStore;
use recorder_store::log::{AnchorOutcome, Entry, EventLog, note_missed_event};

use crate::config::{Config, McpConfig, OnWriteFailure};
use crate::error::CliError;
use crate::hook::{ensure_key, report};
use crate::{identity, mcp_relay};

pub(crate) const AGENT_CLOSED: &str = "agent_closed";
pub(crate) const SERVER_EXITED: &str = "server_exited";
pub(crate) const MESSAGE_TOO_LONG: &str = "message_too_long";
pub(crate) const UNREADABLE_MESSAGE: &str = "unreadable_message";

const SESSION_ID_BYTES: usize = 16;
const MAX_CWD_CHARS: usize = 4_096;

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
    home: RecorderHome,
    config: Config,
    redactor: Redactor,
    keys: FileKeyStore,
    names: Names,
    state: Mutex<State>,
}

pub(crate) fn run(
    agent: Agent,
    server: Label,
    run: Option<Label>,
    command: &[OsString],
) -> Result<(), CliError> {
    let (program, arguments) = command.split_first().ok_or(CliError::NoServerCommand)?;
    let names = Names {
        agent,
        server,
        run,
        user: identity::user_name(),
        host: identity::host_name(),
        cwd: working_directory(),
        session: lower_hex(&random_bytes::<SESSION_ID_BYTES>()?),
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

fn working_directory() -> String {
    std::env::current_dir().map_or_else(
        |_| String::new(),
        |path| path.to_string_lossy().chars().take(MAX_CWD_CHARS).collect(),
    )
}

impl Recording {
    pub(crate) fn open(home: RecorderHome, names: Names) -> Result<Self, CliError> {
        home.prepare()?;
        let config = Config::load(&home.config_path())?;
        let redactor = config.redactor()?;
        let keys = FileKeyStore::new(home.keys_dir());
        ensure_key(&home, &keys, &config);
        Ok(Self {
            home,
            config,
            redactor,
            keys,
            names,
            state: Mutex::new(State::default()),
        })
    }

    pub(crate) const fn limits(&self) -> McpConfig {
        self.config.mcp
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
            let run = self.names.run.as_ref();
            self.write(mcp::session_start(&self.names.server, run, client), None);
        }
        let Some(call) = call else {
            return Step::Forward;
        };
        if state.open.len() >= self.config.mcp.max_open_calls {
            report(
                &self.home,
                "a tool call was refused: too many calls wait for a reply",
            );
            return Step::Answer(mcp::refusal(call.raw_id));
        }
        let written = self.capture().is_some_and(|capture| {
            let (row, detail) = mcp::tool_call(&self.names.server, &call, &capture);
            self.write(row, detail)
        });
        if !written && self.config.mcp.on_write_failure == OnWriteFailure::Refuse {
            return Step::Answer(mcp::refusal(call.raw_id));
        }
        if let Some(id) = call.id {
            let tool = mcp::tool_name(&self.names.server, &call.tool);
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
                let _ = note_missed_event(&self.home);
                let message = format!("a line from the server could not be read: {error}");
                report(&self.home, &message);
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
        if let Some(capture) = self.capture() {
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

    fn capture(&self) -> Option<Capture<'_, AwsLcHmacSha256>> {
        match new_fingerprint_key() {
            Ok(key) => Some(Capture {
                policy: self.config.content,
                redactor: &self.redactor,
                mac: &AwsLcHmacSha256,
                key,
            }),
            Err(error) => {
                let _ = note_missed_event(&self.home);
                report(&self.home, &format!("row not written: {error}"));
                None
            }
        }
    }

    /// Whether the row is on disk.
    fn write(&self, data: RowData, detail: Option<Detail>) -> bool {
        let entry = Entry {
            context: RowContext {
                timestamp: identity::now(),
                agent: self.names.agent.clone(),
                session: self.names.session.clone(),
                user: self.names.user.clone(),
                host: self.names.host.clone(),
                cwd: self.names.cwd.clone(),
            },
            data,
            detail,
        };
        let log_config = self.config.log_config(self.config.mcp.write_budget);
        match EventLog::new(&self.home, &self.keys, log_config).record(&entry) {
            Ok(recorded) => {
                if let Some(error) = recorded.detail_error {
                    let message = format!("text not kept beside the log: {error}");
                    report(&self.home, &message);
                }
                if let AnchorOutcome::Failed(error) = recorded.anchor {
                    report(&self.home, &format!("anchor not written: {error}"));
                }
                true
            }
            Err(error) => {
                report(&self.home, &format!("row not written: {error}"));
                false
            }
        }
    }
}
