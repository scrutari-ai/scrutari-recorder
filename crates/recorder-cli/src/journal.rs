//! Writes the rows of one session into the log. The proxy and `recorder prompt` both
//! record through it.

use std::time::Duration;

use recorder_adapters::event::Capture;
use recorder_core::content::Detail;
use recorder_core::hex::lower_hex;
use recorder_core::redact::Redactor;
use recorder_core::row::{Agent, RowContext, RowData};
use recorder_crypto::digest::{AwsLcHmacSha256, new_fingerprint_key, random_bytes};
use recorder_store::home::RecorderHome;
use recorder_store::keys::FileKeyStore;
use recorder_store::log::{AnchorOutcome, Entry, EventLog, note_missed_event};

use crate::config::Config;
use crate::error::CliError;
use crate::hook::{ensure_key, report};
use crate::identity;

const SESSION_ID_BYTES: usize = 16;
const MAX_CWD_CHARS: usize = 4_096;

/// Who a session's rows are written for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) agent: Agent,
    pub(crate) user: String,
    pub(crate) host: String,
    pub(crate) cwd: String,
    pub(crate) session: String,
}

impl Origin {
    /// This process: its user, host and folder, and a new session id.
    pub(crate) fn here(agent: Agent) -> Result<Self, CliError> {
        Ok(Self {
            agent,
            user: identity::user_name(),
            host: identity::host_name(),
            cwd: working_directory(),
            session: lower_hex(&random_bytes::<SESSION_ID_BYTES>()?),
        })
    }
}

fn working_directory() -> String {
    std::env::current_dir().map_or_else(
        |_| String::new(),
        |path| path.to_string_lossy().chars().take(MAX_CWD_CHARS).collect(),
    )
}

#[derive(Debug)]
pub(crate) struct Journal {
    home: RecorderHome,
    config: Config,
    redactor: Redactor,
    keys: FileKeyStore,
    origin: Origin,
}

impl Journal {
    pub(crate) fn open(home: RecorderHome, origin: Origin) -> Result<Self, CliError> {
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
            origin,
        })
    }

    pub(crate) const fn home(&self) -> &RecorderHome {
        &self.home
    }

    pub(crate) const fn config(&self) -> &Config {
        &self.config
    }

    /// What turns a text into its fingerprint and its kept copy, under a new key.
    pub(crate) fn capture(&self) -> Option<Capture<'_, AwsLcHmacSha256>> {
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
    pub(crate) fn write(&self, data: RowData, detail: Option<Detail>, lock_wait: Duration) -> bool {
        let entry = Entry {
            context: RowContext {
                timestamp: identity::now(),
                agent: self.origin.agent.clone(),
                session: self.origin.session.clone(),
                user: self.origin.user.clone(),
                host: self.origin.host.clone(),
                cwd: self.origin.cwd.clone(),
            },
            data,
            detail,
        };
        let log_config = self.config.log_config(lock_wait);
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
