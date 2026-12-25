use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use recorder_core::label::Label;
use recorder_core::row::Agent;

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

fn label(text: &str) -> Result<Label, String> {
    Label::parse(text).map_err(|error| error.to_string())
}

fn agent(text: &str) -> Result<Agent, String> {
    Agent::named(label(text)?).ok_or_else(|| "this name belongs to the recorder".to_owned())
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
    /// Run an MCP tool server behind the recorder and record every tool call
    Mcp {
        /// A name for the agent that uses the server
        #[arg(long, value_parser = agent)]
        agent: Agent,
        /// A name for the server
        #[arg(long, value_parser = label)]
        server: Label,
        /// One id shared by every server of one agent run, so their sessions can be joined
        #[arg(long, value_parser = label)]
        run: Option<Label>,
        /// The server's own command and its arguments
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Record the prompt an agent was given. The text is read from standard input
    Prompt {
        /// The name of the agent, the same one it gives to `recorder mcp`
        #[arg(long, value_parser = agent)]
        agent: Agent,
        /// The run the prompt belongs to, the same id it gives to `recorder mcp`
        #[arg(long, value_parser = label)]
        run: Option<Label>,
    },
    /// Print the steps of a recorded session or run as JSON lines, with the kept text
    Steps {
        /// The session to print. The latest session or run when neither is given
        #[arg(long, conflicts_with = "run")]
        session: Option<String>,
        /// Print every session of this run, in the order things happened
        #[arg(long, value_parser = label)]
        run: Option<Label>,
    },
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
            Self::Mcp { .. } => "mcp",
            Self::Prompt { .. } => "prompt",
            Self::Steps { .. } => "steps",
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
    fn the_proxy_takes_two_names_and_the_command_of_the_server() {
        let parsed = Cli::try_parse_from([
            "recorder",
            "mcp",
            "--agent",
            "billing-bot",
            "--server",
            "files",
            "--",
            "npx",
            "-y",
            "server",
            "--root",
            "/tmp",
        ]);
        let Command::Mcp {
            agent,
            server,
            run,
            command,
        } = parsed.unwrap().command
        else {
            panic!("not the mcp command");
        };
        assert_eq!(agent.as_str(), "billing-bot");
        assert_eq!(server.as_str(), "files");
        assert_eq!(run, None);
        assert_eq!(command, ["npx", "-y", "server", "--root", "/tmp"]);
        let with_run = Cli::try_parse_from([
            "recorder", "mcp", "--agent", "a", "--server", "s", "--run", "run-7", "--", "cat",
        ]);
        let Command::Mcp { run, .. } = with_run.unwrap().command else {
            panic!("not the mcp command");
        };
        assert_eq!(run.unwrap().as_str(), "run-7");
        for arguments in [
            &["recorder", "mcp", "--agent", "a", "--server", "s"][..],
            &["recorder", "mcp", "--agent", "a", "--server", "s", "--"],
            &["recorder", "mcp", "--server", "s", "--", "cat"],
            &["recorder", "mcp", "--agent", "a", "--", "cat"],
            &[
                "recorder", "mcp", "--agent", "recorder", "--server", "s", "--", "cat",
            ],
            &[
                "recorder",
                "mcp",
                "--agent",
                "Billing Bot",
                "--server",
                "s",
                "--",
                "cat",
            ],
            &[
                "recorder", "mcp", "--agent", "a", "--server", "a__b", "--", "cat",
            ],
            &[
                "recorder", "mcp", "--agent", "a", "--server", "s", "--run", "Run 7", "--", "cat",
            ],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn the_prompt_command_needs_the_name_of_the_agent() {
        let parsed = Cli::try_parse_from(["recorder", "prompt", "--agent", "billing-bot"]);
        let Command::Prompt { agent, run } = parsed.unwrap().command else {
            panic!("not the prompt command");
        };
        assert_eq!((agent.as_str(), run), ("billing-bot", None));
        let with_run = ["recorder", "prompt", "--agent", "a", "--run", "run-7"];
        let Command::Prompt { run, .. } = Cli::try_parse_from(with_run).unwrap().command else {
            panic!("not the prompt command");
        };
        assert_eq!(run.unwrap().as_str(), "run-7");
        for arguments in [
            &["recorder", "prompt"][..],
            &["recorder", "prompt", "--agent", "recorder"],
            &["recorder", "prompt", "--agent", "a", "--run", "Run 7"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err(), "{arguments:?}");
        }
    }

    #[test]
    fn steps_take_a_session_or_a_run() {
        let parse = |arguments: &[&str]| Cli::try_parse_from(arguments).unwrap().command;
        let latest = parse(&["recorder", "steps"]);
        assert_eq!(
            latest,
            Command::Steps {
                session: None,
                run: None
            }
        );
        assert_eq!(latest.name(), "steps");
        let Command::Steps { session, run } = parse(&["recorder", "steps", "--run", "run-7"])
        else {
            panic!("not the steps command");
        };
        assert_eq!((session, run.unwrap().as_str()), (None, "run-7"));
        let both = ["recorder", "steps", "--session", "abc", "--run", "run-7"];
        assert!(Cli::try_parse_from(both).is_err());
    }

    #[test]
    fn the_hook_needs_a_known_agent() {
        assert!(Cli::try_parse_from(["recorder", "hook"]).is_err());
        assert!(Cli::try_parse_from(["recorder", "hook", "--agent", "other"]).is_err());
    }
}
