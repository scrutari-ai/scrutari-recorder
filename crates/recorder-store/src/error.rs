use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use recorder_core::anchor::AnchorError;
use recorder_core::chain::ChainError;
use recorder_core::row::RowError;
use recorder_crypto::key::KeyError;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not safe to use: {reason}", .path.display())]
    Unsafe { path: PathBuf, reason: &'static str },
    #[error("no recorder home: set SCRUTARI_RECORDER_HOME to an absolute path, or set HOME")]
    NoHome,
    #[error("no signing key is installed")]
    NoActiveKey,
    #[error("key file {} is not valid: {reason}", .path.display())]
    KeyFile { path: PathBuf, reason: &'static str },
    #[error("the log lock was not free within {0:?}")]
    LockTimeout(Duration),
    #[error("the log cannot be continued: {0}")]
    Log(&'static str),
    #[error("the export could not be written: {0}")]
    Export(#[source] io::Error),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Chain(#[from] ChainError),
    #[error(transparent)]
    Anchor(#[from] AnchorError),
    #[error(transparent)]
    Row(#[from] RowError),
    #[error("record could not be encoded: {0}")]
    Encode(#[from] serde_json::Error),
}

impl StoreError {
    pub(crate) fn io(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        let path = path.to_path_buf();
        move |source| Self::Io {
            action,
            path,
            source,
        }
    }

    pub(crate) fn unsafe_path(path: &Path, reason: &'static str) -> Self {
        Self::Unsafe {
            path: path.to_path_buf(),
            reason,
        }
    }

    pub(crate) fn is_not_found(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }
}
