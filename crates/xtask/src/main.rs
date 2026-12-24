#![allow(clippy::print_stdout, clippy::print_stderr)]

mod boundaries;
mod error;
mod file_lengths;
mod forbidden;
mod holds;
mod outdated;
mod plugin;
mod registry;
mod toolchain;
mod vectors;
mod workspace;

use std::process::ExitCode;

use error::GateError;
use workspace::Workspace;

type Check = fn(&Workspace) -> Result<Vec<String>, GateError>;

const CHECKS: &[(&str, Check)] = &[
    ("file-lengths", file_lengths::run),
    ("forbidden", forbidden::run),
    ("boundaries", boundaries::run),
    ("toolchain", toolchain::run),
    ("outdated", outdated::run),
    ("vectors", vectors::run),
];

const WRITE_VECTORS: &str = "write-vectors";
const BUILD_PLUGIN: &str = "plugin";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), GateError> {
    let [check_name] = args else {
        return Err(GateError::Usage);
    };
    let workspace = Workspace::locate()?;
    if check_name == WRITE_VECTORS {
        return vectors::write(&workspace);
    }
    if check_name == BUILD_PLUGIN {
        return plugin::build(&workspace);
    }
    let selected: Vec<&(&str, Check)> = if check_name == "all" {
        CHECKS.iter().collect()
    } else {
        let check = CHECKS
            .iter()
            .find(|(name, _)| name == check_name)
            .ok_or_else(|| GateError::UnknownCheck(check_name.clone()))?;
        vec![check]
    };

    let mut total_findings = 0usize;
    for (name, check) in selected {
        let findings = check(&workspace)?;
        if findings.is_empty() {
            println!("ok {name}");
        } else {
            println!("FAIL {name}");
            for finding in &findings {
                println!("  {finding}");
            }
            total_findings = total_findings.saturating_add(findings.len());
        }
    }

    if total_findings == 0 {
        Ok(())
    } else {
        Err(GateError::Findings {
            count: total_findings,
        })
    }
}
