//! `recorder`: flight recorder for AI agents.

mod claude;
mod cli;
mod config;
mod error;
mod export;
mod hook;
mod identity;
mod install;
mod journal;
mod mcp;
mod mcp_relay;
mod ordered_json;
mod output;
mod program;
mod prompt;
mod report;
mod report_view;
mod settings;
mod status;
mod steps;
mod transcript;
mod ui;

#[cfg(test)]
mod mcp_tests;
#[cfg(test)]
mod prompt_tests;
#[cfg(test)]
mod report_tests;
#[cfg(test)]
mod steps_tests;
#[cfg(test)]
mod testing;

use std::panic;
use std::process::ExitCode;

use clap::Parser;

use crate::cli::{Cli, Command};
use crate::error::CliError;

const EXIT_FAILURE: u8 = 1;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::from(EXIT_FAILURE)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match cli.command {
        Command::Hook { agent } => {
            panic::set_hook(Box::new(|_| {}));
            let _ = panic::catch_unwind(|| hook::run(agent));
            ExitCode::SUCCESS
        }
        Command::Install { print_settings } => finish(install::install(print_settings)),
        Command::Uninstall => finish(install::uninstall()),
        Command::Status => finish(status::status()),
        Command::Mcp {
            agent,
            server,
            run,
            command,
        } => finish(mcp::run(agent, server, run, &command)),
        Command::Prompt { agent, run } => finish(prompt::run(agent, run.as_ref())),
        Command::Steps { session, run } => finish(steps::steps(session, run.as_ref())),
        Command::Export { out } => finish(export::export(&out)),
        Command::Report {
            session,
            list,
            share,
        } => finish(report::report(session, list, share)),
        command @ Command::Verify => {
            output::error(&format!("`{}` is not implemented yet", command.name()));
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

fn finish(result: Result<(), CliError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            output::error(&error.to_string());
            ExitCode::from(EXIT_FAILURE)
        }
    }
}
