use std::fs;

use crate::error::GateError;
use crate::workspace::Workspace;

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    let max_lines = workspace.rules.file_lengths.max_lines;
    let mut findings = Vec::new();
    for path in workspace.source_files("rs")? {
        let text = fs::read_to_string(&path).map_err(|source| GateError::io(&path, source))?;
        let line_count = text.lines().count();
        if line_count > max_lines {
            findings.push(format!(
                "{}: {line_count} lines, limit is {max_lines}",
                workspace.relative(&path)
            ));
        }
    }
    Ok(findings)
}
