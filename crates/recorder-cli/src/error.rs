use std::io;

use recorder_store::error::StoreError;

use crate::config::ConfigError;
use crate::export::ExportError;
use crate::program::ProgramError;
use crate::report::ReportError;
use crate::settings::SettingsError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Settings(#[from] SettingsError),
    #[error(transparent)]
    Program(#[from] ProgramError),
    #[error(transparent)]
    Export(#[from] ExportError),
    #[error(transparent)]
    Report(#[from] ReportError),
    #[error("the Claude Code data directory is not known: set HOME or CLAUDE_CONFIG_DIR")]
    NoClaudeDir,
    #[error("the path of this program could not be read: {0}")]
    ProgramPath(io::Error),
    #[error("output could not be written: {0}")]
    Output(#[from] io::Error),
}
