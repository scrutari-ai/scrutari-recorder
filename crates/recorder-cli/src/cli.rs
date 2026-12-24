use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(name = "recorder", version, about = "Flight recorder for AI agents")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AgentName {
    ClaudeCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub(crate) enum Command {
    /// Create the recorder home and key, and add the hook to Claude Code
    Install {
        /// Print the hooks block for managed settings and change nothing
        #[arg(long)]
        print_settings: bool,
    },
    /// Remove the hook from Claude Code. The key and the log are kept
    Uninstall,
    /// Read one agent event from stdin and append it to the log
    Hook {
        /// The agent that sends the event
        #[arg(long, value_enum)]
        agent: AgentName,
    },
    /// Sign what is left and write the log as an evidence pack
    Export {
        /// File to write the pack to. An existing file is never overwritten
        #[arg(long)]
        out: PathBuf,
    },
    /// Check an evidence pack with the scrutari-verify library
    Verify,
    /// Show on one page what a recorded session did
    Report {
        /// The session to show. The latest one when not given
        #[arg(long)]
        session: Option<String>,
        /// List the sessions in the log
        #[arg(long, conflicts_with_all = ["session", "share"])]
        list: bool,
        /// Print the form for someone else, with no prompt, command, path or output text
        #[arg(long)]
        share: bool,
    },
    /// Show the key, the log and which hooks are in place
    Status,
}

impl Command {
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Install { .. } => "install",
            Self::Uninstall => "uninstall",
            Self::Hook { .. } => "hook",
            Self::Export { .. } => "export",
            Self::Verify => "verify",
            Self::Report { .. } => "report",
            Self::Status => "status",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::{CommandFactory, Parser};

    use super::{AgentName, Cli, Command};

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_subcommand_parses_under_its_own_name() {
        let parse = |arguments: &[&str]| Cli::try_parse_from(arguments).unwrap().command;
        let hook = parse(&["recorder", "hook", "--agent", "claude-code"]);
        assert_eq!(
            hook,
            Command::Hook {
                agent: AgentName::ClaudeCode
            }
        );
        assert_eq!(hook.name(), "hook");
        let export = parse(&["recorder", "export", "--out", "pack.jsonl"]);
        assert_eq!(
            export,
            Command::Export {
                out: PathBuf::from("pack.jsonl")
            }
        );
        assert_eq!(export.name(), "export");
        let install = Command::Install {
            print_settings: false,
        };
        let report = Command::Report {
            session: None,
            list: false,
            share: false,
        };
        for command in [
            install,
            Command::Uninstall,
            Command::Verify,
            report,
            Command::Status,
        ] {
            assert_eq!(parse(&["recorder", command.name()]), command);
        }
        assert_eq!(
            parse(&["recorder", "report", "--session", "abc", "--share"]),
            Command::Report {
                session: Some("abc".to_owned()),
                list: false,
                share: true,
            }
        );
        assert!(Cli::try_parse_from(["recorder", "report", "--list", "--share"]).is_err());
        let printed = parse(&["recorder", "install", "--print-settings"]);
        assert_eq!(
            printed,
            Command::Install {
                print_settings: true
            }
        );
        assert!(Cli::try_parse_from(["recorder", "export"]).is_err());
    }

    #[test]
    fn the_hook_needs_a_known_agent() {
        assert!(Cli::try_parse_from(["recorder", "hook"]).is_err());
        assert!(Cli::try_parse_from(["recorder", "hook", "--agent", "other"]).is_err());
    }
}
