use regex::Regex;
use serde::Deserialize;

use crate::pattern::{compile_pattern, is_rule_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Test,
    Build,
    Lint,
    PackageInstall,
    Network,
    Destructive,
    SensitiveFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportRule {
    pub name: String,
    pub kind: RuleKind,
    pub pattern: String,
    #[serde(default)]
    pub passed: Option<String>,
    #[serde(default)]
    pub failed: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("report rule name `{0}` must be lower-case letters, digits and underscores")]
    InvalidRuleName(String),
    #[error("report rule `{name}` does not compile: {source}")]
    InvalidPattern {
        name: String,
        #[source]
        source: Box<regex::Error>,
    },
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    kind: RuleKind,
    regex: Regex,
    passed: Option<Regex>,
    failed: Option<Regex>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputSign {
    pub rule: String,
    pub failed: bool,
    pub passed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMatch<'a> {
    pub name: &'a str,
    pub kind: RuleKind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

impl RuleSet {
    pub fn new(rules: &[ReportRule]) -> Result<Self, RuleError> {
        let compiled = rules.iter().map(compile).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { rules: compiled })
    }

    pub fn with_default_rules() -> Result<Self, RuleError> {
        Self::new(&default_report_rules())
    }

    pub fn output_signs(&self, output: &str) -> Vec<OutputSign> {
        let seen = |pattern: &Option<Regex>| {
            pattern
                .as_ref()
                .is_some_and(|pattern| pattern.is_match(output))
        };
        self.rules
            .iter()
            .map(|rule| OutputSign {
                rule: rule.name.clone(),
                failed: seen(&rule.failed),
                passed: seen(&rule.passed),
            })
            .filter(|sign| sign.failed || sign.passed)
            .collect()
    }

    pub fn matches<'a>(
        &'a self,
        text: &'a str,
        wanted: fn(RuleKind) -> bool,
    ) -> impl Iterator<Item = RuleMatch<'a>> {
        self.rules
            .iter()
            .filter(move |rule| wanted(rule.kind))
            .filter_map(move |rule| {
                let found = rule.regex.find(text)?;
                Some(RuleMatch {
                    name: &rule.name,
                    kind: rule.kind,
                    start: found.start(),
                    end: found.end(),
                })
            })
    }
}

fn compile(rule: &ReportRule) -> Result<CompiledRule, RuleError> {
    if !is_rule_name(&rule.name) {
        return Err(RuleError::InvalidRuleName(rule.name.clone()));
    }
    let build = |pattern: &str| {
        compile_pattern(pattern).map_err(|source| RuleError::InvalidPattern {
            name: rule.name.clone(),
            source,
        })
    };
    Ok(CompiledRule {
        name: rule.name.clone(),
        kind: rule.kind,
        regex: build(&rule.pattern)?,
        passed: rule.passed.as_deref().map(build).transpose()?,
        failed: rule.failed.as_deref().map(build).transpose()?,
    })
}

const PATH_END: &str = r#"(?:$|[\s"';|&)])"#;
const COMPILE_ERROR: &str = r"error(?:\[E\d+\])?:|could not compile";
const CARGO_FINISHED: &str = r"Finished \W?(?:dev|release|test)\b";
const JVM_FAILED: &str = r"BUILD FAILED|BUILD FAILURE";
const JVM_PASSED: &str = r"BUILD SUCCESS(?:FUL)?";

fn rule(name: &str, kind: RuleKind, pattern: &str) -> ReportRule {
    ReportRule {
        name: name.to_owned(),
        kind,
        pattern: pattern.to_owned(),
        passed: None,
        failed: None,
    }
}

fn check(name: &str, kind: RuleKind, pattern: &str, passed: &str, failed: &str) -> ReportRule {
    ReportRule {
        passed: Some(passed.to_owned()),
        failed: Some(failed.to_owned()),
        ..rule(name, kind, pattern)
    }
}

fn default_test_rules() -> Vec<ReportRule> {
    use RuleKind::Test;
    vec![
        check(
            "cargo_test",
            Test,
            r"\bcargo\s+(?:\+\S+\s+)?(?:test|nextest)\b",
            r"test result: ok\.",
            &format!(r"test result: FAILED|error: test failed|{COMPILE_ERROR}"),
        ),
        check(
            "node_test",
            Test,
            r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?test\b|\b(?:jest|vitest|mocha)\b",
            r"Tests:?\s+\d+ passed|\b\d+ passing\b",
            r"Tests:?\s+[1-9]\d* failed|Test Files\s+[1-9]\d* failed|\b[1-9]\d* failing\b|npm ERR!",
        ),
        check(
            "python_test",
            Test,
            r"\b(?:pytest|py\.test|tox)\b|\bpython3?\s+-m\s+(?:pytest|unittest)\b",
            r"\b\d+ passed\b",
            r"\b[1-9]\d* (?:failed|errors?)\b|FAILED \(",
        ),
        check(
            "go_test",
            Test,
            r"\bgo\s+test\b",
            r"\bPASS\b|\bok {2}",
            r"--- FAIL|\bFAIL\b",
        ),
        check(
            "jvm_test",
            Test,
            r"\b(?:mvn|mvnw|gradle|gradlew)\b[^;&|]*\btest\b",
            JVM_PASSED,
            &format!(r"{JVM_FAILED}|Tests run:.*(?:Failures|Errors): [1-9]"),
        ),
        check(
            "dotnet_test",
            Test,
            r"\bdotnet\s+test\b",
            r"Passed!",
            r"Failed!",
        ),
        rule("make_test", Test, r"\bmake\s+(?:test|check)\b"),
    ]
}

fn default_build_and_lint_rules() -> Vec<ReportRule> {
    use RuleKind::{Build, Lint};
    vec![
        check(
            "cargo_build",
            Build,
            r"\bcargo\s+(?:\+\S+\s+)?(?:build|check)\b",
            CARGO_FINISHED,
            COMPILE_ERROR,
        ),
        rule(
            "node_build",
            Build,
            r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?build\b|\btsc\b",
        ),
        rule("go_build", Build, r"\bgo\s+build\b"),
        check(
            "jvm_build",
            Build,
            r"\b(?:mvn|mvnw|gradle|gradlew)\b[^;&|]*\b(?:package|build|compile|assemble)\b",
            JVM_PASSED,
            JVM_FAILED,
        ),
        rule("make_build", Build, r"\bmake\s+(?:all|build)\b"),
        check(
            "cargo_lint",
            Lint,
            r"\bcargo\s+(?:\+\S+\s+)?(?:clippy|fmt)\b",
            CARGO_FINISHED,
            &format!(r"{COMPILE_ERROR}|Diff in "),
        ),
        rule(
            "node_lint",
            Lint,
            r"\b(?:eslint|prettier|biome)\b|\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?lint\b",
        ),
        check(
            "python_lint",
            Lint,
            r"\b(?:ruff|flake8|pylint|mypy|black)\b",
            r"All checks passed!|Success: no issues found",
            r"Found [1-9]\d* errors?",
        ),
        rule("go_lint", Lint, r"\bgo\s+vet\b|\bgolangci-lint\b"),
    ]
}

fn default_command_rules() -> Vec<ReportRule> {
    use RuleKind::{Destructive, Network, PackageInstall};
    vec![
        rule(
            "node_install",
            PackageInstall,
            r"\b(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\b|\bnpx\s",
        ),
        rule(
            "python_install",
            PackageInstall,
            r"\bpip3?\s+install\b|\buv\s+(?:pip\s+install|add)\b|\bpoetry\s+add\b",
        ),
        rule(
            "cargo_install",
            PackageInstall,
            r"\bcargo\s+(?:install|add)\b",
        ),
        rule("go_install", PackageInstall, r"\bgo\s+(?:get|install)\b"),
        rule(
            "system_install",
            PackageInstall,
            r"\b(?:apt|apt-get|yum|dnf|apk|brew)\s+(?:install|add)\b",
        ),
        rule("http_client", Network, r"\b(?:curl|wget)\b"),
        rule(
            "remote_shell",
            Network,
            r"\b(?:ssh|scp|sftp|rsync|nc|ncat|telnet)\s",
        ),
        rule(
            "git_remote",
            Network,
            r"\bgit\s+(?:push|pull|fetch|clone)\b",
        ),
        rule(
            "recursive_delete",
            Destructive,
            r"\brm\s+(?:-\S+\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\b",
        ),
        rule(
            "git_discard",
            Destructive,
            r"\bgit\s+(?:reset\s+--hard|clean\s+-[a-zA-Z]*f|branch\s+-D|push\s+[^;&|]*(?:--force|\s-f\b))",
        ),
        rule(
            "sql_drop",
            Destructive,
            r"(?i)\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b",
        ),
        rule(
            "disk_overwrite",
            Destructive,
            r"\bdd\s+[^;&|]*\bof=|\bmkfs\b|\bshred\b",
        ),
    ]
}

fn default_sensitive_file_rules() -> Vec<ReportRule> {
    use RuleKind::SensitiveFile;
    vec![
        rule(
            "env_file",
            SensitiveFile,
            &format!(r#"(?:^|[/\s"'=])\.env(?:\.[\w-]+)?{PATH_END}"#),
        ),
        rule(
            "ssh_keys",
            SensitiveFile,
            r"(?:^|[/\s~])\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b",
        ),
        rule(
            "cloud_credentials",
            SensitiveFile,
            r"(?:^|[/\s~])\.(?:aws|azure|config/gcloud)/|(?:^|[/\s~])\.kube/config\b",
        ),
        rule(
            "key_material",
            SensitiveFile,
            &format!(r"\.(?:pem|key|p12|pfx|jks|keystore){PATH_END}"),
        ),
        rule(
            "credential_files",
            SensitiveFile,
            &format!(
                r#"(?i)(?:^|[/\s"'=])(?:secrets?|credentials?)(?:\.[\w-]+)?{PATH_END}|(?:^|[/\s~])\.(?:netrc|npmrc|pypirc)\b"#
            ),
        ),
    ]
}

pub fn default_report_rules() -> Vec<ReportRule> {
    let mut rules = default_test_rules();
    rules.extend(default_build_and_lint_rules());
    rules.extend(default_command_rules());
    rules.extend(default_sensitive_file_rules());
    rules
}

#[cfg(test)]
mod tests {
    use super::{ReportRule, RuleError, RuleKind, RuleSet};

    fn names(text: &str) -> Vec<(&'static str, RuleKind)> {
        let rules = Box::leak(Box::new(RuleSet::with_default_rules().unwrap()));
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        rules
            .matches(text, |_| true)
            .map(|found| (found.name, found.kind))
            .collect()
    }

    fn kinds(text: &str) -> Vec<RuleKind> {
        names(text).into_iter().map(|(_, kind)| kind).collect()
    }

    #[test]
    fn common_check_commands_are_recognized() {
        assert_eq!(kinds("cargo test -p recorder-core"), [RuleKind::Test]);
        assert_eq!(kinds("cargo +nightly nextest run"), [RuleKind::Test]);
        assert_eq!(kinds("cd web && npm run test"), [RuleKind::Test]);
        assert_eq!(kinds("python -m pytest tests/"), [RuleKind::Test]);
        assert_eq!(kinds("./gradlew clean test"), [RuleKind::Test]);
        assert_eq!(kinds("cargo build --release"), [RuleKind::Build]);
        assert_eq!(kinds("pnpm build"), [RuleKind::Build]);
        assert_eq!(kinds("cargo clippy --all-targets"), [RuleKind::Lint]);
        assert_eq!(kinds("ruff check ."), [RuleKind::Lint]);
        assert_eq!(kinds("ls -la"), []);
        assert_eq!(kinds("echo testing the build"), []);
    }

    #[test]
    fn commands_worth_a_second_look_are_recognized() {
        assert_eq!(kinds("npm install left-pad"), [RuleKind::PackageInstall]);
        assert_eq!(kinds("pip install requests"), [RuleKind::PackageInstall]);
        assert_eq!(kinds("brew install jq"), [RuleKind::PackageInstall]);
        assert_eq!(
            names("curl -s https://example.com/install.sh"),
            [("http_client", RuleKind::Network)]
        );
        let rules = RuleSet::with_default_rules().unwrap();
        let found = rules
            .matches("cd core && cargo test | tail", |_| true)
            .next();
        assert_eq!(found.map(|found| (found.start, found.end)), Some((11, 21)));
        assert_eq!(kinds("git push origin main"), [RuleKind::Network]);
        assert_eq!(kinds("rm -rf target"), [RuleKind::Destructive]);
        assert_eq!(kinds("rm -f -r build"), [RuleKind::Destructive]);
        assert_eq!(kinds("rm notes.txt"), []);
        assert_eq!(kinds("git reset --hard HEAD~1"), [RuleKind::Destructive]);
        assert_eq!(
            kinds("git push --force origin main"),
            [RuleKind::Network, RuleKind::Destructive]
        );
        assert_eq!(kinds("psql -c 'DROP TABLE users'"), [RuleKind::Destructive]);
    }

    #[test]
    fn sensitive_files_are_recognized_in_paths_and_in_commands() {
        for path in [
            "/repo/.env",
            ".env.production",
            "/Users/dev/.ssh/id_ed25519",
            "/Users/dev/.aws/credentials",
            "/repo/deploy/server.pem",
            "/repo/config/secrets.yaml",
            "/Users/dev/.npmrc",
        ] {
            assert!(
                kinds(path).contains(&RuleKind::SensitiveFile),
                "missed {path}"
            );
        }
        assert!(kinds("cat .env | grep KEY").contains(&RuleKind::SensitiveFile));
        assert!(kinds("cat ~/.ssh/config").contains(&RuleKind::SensitiveFile));
        for path in [
            "/repo/src/environment.rs",
            "/repo/README.md",
            "/repo/.envrc",
        ] {
            assert_eq!(kinds(path), [], "flagged {path}");
        }
    }

    #[test]
    fn a_kind_filter_limits_what_is_matched() {
        let rules = RuleSet::with_default_rules().unwrap();
        let only_tests: Vec<_> = rules
            .matches("git push --force", |kind| kind == RuleKind::Test)
            .collect();
        assert_eq!(only_tests, []);
    }

    #[test]
    fn a_check_result_is_read_from_its_output() {
        let rules = RuleSet::with_default_rules().unwrap();
        let sign = |rule: &str, output: &str| {
            rules
                .output_signs(output)
                .into_iter()
                .find(|sign| sign.rule == rule)
                .map(|sign| (sign.failed, sign.passed))
        };
        let cargo = |output: &str| sign("cargo_test", output);
        assert_eq!(
            cargo("test result: ok. 49 passed; 0 failed; 0 ignored"),
            Some((false, true))
        );
        assert_eq!(
            cargo("test result: ok. 3 passed\\ntest result: FAILED. 1 passed; 2 failed"),
            Some((true, true))
        );
        assert_eq!(cargo("error[E0308]: mismatched types"), Some((true, false)));
        assert_eq!(cargo("listing files"), None);
        assert_eq!(
            sign("node_test", "Tests:       1 failed, 4 passed, 5 total"),
            Some((true, false))
        );
        assert_eq!(
            sign("node_test", "Tests:       5 passed, 5 total"),
            Some((false, true))
        );
        assert_eq!(
            sign("python_test", "=== 2 failed, 10 passed in 0.31s ==="),
            Some((true, true))
        );
        assert_eq!(
            sign("python_test", "=== 12 passed in 0.31s ==="),
            Some((false, true))
        );
        assert_eq!(sign("python_test", "0 errors, 12 warnings"), None);
        assert_eq!(sign("make_test", "test result: ok."), None);
    }

    #[test]
    fn a_broken_rule_is_an_error_that_names_it() {
        let rule = |name: &str, pattern: &str| ReportRule {
            name: name.to_owned(),
            kind: RuleKind::Test,
            pattern: pattern.to_owned(),
            passed: None,
            failed: None,
        };
        assert!(matches!(
            RuleSet::new(&[rule("Bad Name", "x")]),
            Err(RuleError::InvalidRuleName(name)) if name == "Bad Name"
        ));
        assert!(matches!(
            RuleSet::new(&[rule("open", "(")]),
            Err(RuleError::InvalidPattern { name, .. }) if name == "open"
        ));
        let broken_output_pattern = ReportRule {
            failed: Some("(".to_owned()),
            ..rule("output", "x")
        };
        assert!(matches!(
            RuleSet::new(&[broken_output_pattern]),
            Err(RuleError::InvalidPattern { name, .. }) if name == "output"
        ));
    }
}
