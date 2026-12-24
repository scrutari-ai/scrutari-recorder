use std::fs;

use crate::error::GateError;
use crate::workspace::Workspace;

pub(crate) fn run(workspace: &Workspace) -> Result<Vec<String>, GateError> {
    let mut findings = Vec::new();
    scan(
        workspace,
        "rs",
        &workspace.rules.forbidden.rust,
        &mut findings,
    )?;
    scan(
        workspace,
        "md",
        &workspace.rules.forbidden.markdown,
        &mut findings,
    )?;
    Ok(findings)
}

fn scan(
    workspace: &Workspace,
    extension: &str,
    patterns: &[String],
    findings: &mut Vec<String>,
) -> Result<(), GateError> {
    for path in workspace.source_files(extension)? {
        let text = fs::read_to_string(&path).map_err(|source| GateError::io(&path, source))?;
        findings.extend(matches_in(&workspace.relative(&path), &text, patterns));
    }
    Ok(())
}

fn matches_in(display_path: &str, text: &str, patterns: &[String]) -> Vec<String> {
    let mut findings = Vec::new();
    for (index, line) in text.lines().enumerate() {
        for pattern in patterns {
            if line.contains(pattern.as_str()) {
                findings.push(format!(
                    "{display_path}:{}: contains `{pattern}`",
                    index.saturating_add(1)
                ));
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_each_pattern_with_its_line() {
        let patterns = vec!["alpha!(".to_owned(), "ZZZ".to_owned()];
        let text = "fn a() {}\nfn b() { alpha!() }\n// ZZZ later\n";
        let found = matches_in("src/lib.rs", text, &patterns);
        assert_eq!(found.len(), 2);
        assert!(found[0].starts_with("src/lib.rs:2:"));
        assert!(found[1].starts_with("src/lib.rs:3:"));
    }

    #[test]
    fn clean_text_has_no_findings() {
        let patterns = vec!["QQQ".to_owned()];
        let found = matches_in("a.rs", "fn clean() {}\n", &patterns);
        assert_eq!(found, Vec::<String>::new());
    }
}
