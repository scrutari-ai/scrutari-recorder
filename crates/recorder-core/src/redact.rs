use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::pattern::{compile_pattern, is_rule_name};

const KEEP_GROUP: &str = "keep";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRule {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RedactError {
    #[error("redaction rule name `{0}` must be lower-case letters, digits and underscores")]
    InvalidRuleName(String),
    #[error("redaction rule `{name}` does not compile: {source}")]
    InvalidPattern {
        name: String,
        #[source]
        source: Box<regex::Error>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    pub text: String,
    pub count: u64,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    regex: Regex,
}

#[derive(Debug, Clone)]
pub struct Redactor {
    rules: Vec<CompiledRule>,
}

impl Redactor {
    pub fn new(rules: &[RedactionRule]) -> Result<Self, RedactError> {
        let compiled = rules.iter().map(compile).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { rules: compiled })
    }

    pub fn with_default_rules() -> Result<Self, RedactError> {
        Self::new(&default_rules())
    }

    pub fn redact(&self, input: &str) -> Redacted {
        let mut text = input.to_owned();
        let mut count: u64 = 0;
        for rule in &self.rules {
            let replaced = rule.regex.replace_all(&text, |captures: &Captures<'_>| {
                count = count.saturating_add(1);
                let kept = captures.name(KEEP_GROUP).map_or("", |group| group.as_str());
                format!("{kept}[REDACTED:{}]", rule.name)
            });
            text = replaced.into_owned();
        }
        Redacted { text, count }
    }
}

fn compile(rule: &RedactionRule) -> Result<CompiledRule, RedactError> {
    if !is_rule_name(&rule.name) {
        return Err(RedactError::InvalidRuleName(rule.name.clone()));
    }
    let regex = compile_pattern(&rule.pattern).map_err(|source| RedactError::InvalidPattern {
        name: rule.name.clone(),
        source,
    })?;
    Ok(CompiledRule {
        name: rule.name.clone(),
        regex,
    })
}

pub fn default_rules() -> Vec<RedactionRule> {
    const RULES: [(&str, &str); 10] = [
        (
            "private_key_block",
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        ),
        ("aws_access_key_id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        (
            "github_token",
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
        ),
        ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
        ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}"),
        ("stripe_key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
        ("provider_api_key", r"\bsk-[A-Za-z0-9_-]{20,}"),
        (
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        ),
        (
            "bearer_header",
            r"(?i)(?P<keep>\bbearer\s+)[A-Za-z0-9._~+/=-]{16,}",
        ),
        (
            "secret_assignment",
            r#"(?i)(?P<keep>\b[a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[a-z0-9_.-]*["']?\s*[:=]\s*["']?)[^\s"',;\[][^\s"',;]{5,}"#,
        ),
    ];
    RULES
        .iter()
        .map(|(name, pattern)| RedactionRule {
            name: (*name).to_owned(),
            pattern: (*pattern).to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{RedactError, RedactionRule, Redactor};

    fn redact(input: &str) -> (String, u64) {
        let redacted = Redactor::with_default_rules().unwrap().redact(input);
        (redacted.text, redacted.count)
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let input = "list the files in src and explain what main.rs does";
        assert_eq!(redact(input), (input.to_owned(), 0));
    }

    #[test]
    fn redacts_a_private_key_block() {
        let block = format!(
            "-----BEGIN {kind} PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQ\n-----END {kind} PRIVATE KEY-----",
            kind = "RSA"
        );
        let (text, count) = redact(&format!("key:\n{block}\ndone"));
        assert_eq!(text, "key:\n[REDACTED:private_key_block]\ndone");
        assert_eq!(count, 1);
    }

    #[test]
    fn redacts_vendor_tokens() {
        let samples = [
            ("aws_access_key_id", format!("AKIA{}", "IOSFODNN7EXAMPLE")),
            ("github_token", format!("gh{}_{}", "p", "a1B2".repeat(9))),
            (
                "github_token",
                format!("github_{}_{}", "pat", "a1B2_".repeat(6)),
            ),
            (
                "slack_token",
                format!("xox{}-{}", "b", "1234567890-abcdefghij"),
            ),
            (
                "google_api_key",
                format!("AI{}{}", "za", "Sy".repeat(17) + "A"),
            ),
            ("stripe_key", format!("sk_{}_{}", "live", "a1B2".repeat(6))),
            (
                "provider_api_key",
                format!("sk-{}", "ant-a1B2c3D4e5F6g7H8i9J0"),
            ),
        ];
        for (rule, secret) in samples {
            let (text, count) = redact(&format!("use {secret} here"));
            assert_eq!(text, format!("use [REDACTED:{rule}] here"), "rule {rule}");
            assert_eq!(count, 1, "rule {rule}");
        }
    }

    #[test]
    fn redacts_a_jwt() {
        let jwt = format!(
            "{}.{}.{}",
            "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "c2lnbmF0dXJlLWJ5dGVz"
        );
        let (text, count) = redact(&format!("cookie={jwt};"));
        assert_eq!(text, "cookie=[REDACTED:jwt];");
        assert_eq!(count, 1);
    }

    #[test]
    fn keeps_the_scheme_of_a_bearer_header() {
        let (text, count) = redact("Authorization: Bearer abcdef0123456789abcdef");
        assert_eq!(text, "Authorization: Bearer [REDACTED:bearer_header]");
        assert_eq!(count, 1);
    }

    #[test]
    fn keeps_the_name_of_an_assigned_secret() {
        let cases = [
            (
                "password = hunter2-long",
                "password = [REDACTED:secret_assignment]",
            ),
            (
                "\"api_key\": \"abc123def456\"",
                "\"api_key\": \"[REDACTED:secret_assignment]\"",
            ),
            (
                "AWS_SECRET_ACCESS_KEY=wJalrUtnFEMIK7MDENGbPxRfiCY",
                "AWS_SECRET_ACCESS_KEY=[REDACTED:secret_assignment]",
            ),
            (
                "db.password: s3cr3t-value",
                "db.password: [REDACTED:secret_assignment]",
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(redact(input), (expected.to_owned(), 1), "input {input}");
        }
    }

    #[test]
    fn counts_a_token_inside_an_assignment_once() {
        let token = format!("gh{}_{}", "p", "a1B2".repeat(9));
        let (text, count) = redact(&format!("token={token}"));
        assert_eq!(text, "token=[REDACTED:github_token]");
        assert_eq!(count, 1);
    }

    #[test]
    fn applies_custom_rules() {
        let rules = [RedactionRule {
            name: "employee_id".to_owned(),
            pattern: r"\bE-\d{6}\b".to_owned(),
        }];
        let redacted = Redactor::new(&rules)
            .unwrap()
            .redact("ticket for E-123456 and E-654321");
        assert_eq!(
            redacted.text,
            "ticket for [REDACTED:employee_id] and [REDACTED:employee_id]"
        );
        assert_eq!(redacted.count, 2);
    }

    #[test]
    fn rejects_bad_rules() {
        let bad_name = [RedactionRule {
            name: "Has Space".to_owned(),
            pattern: "a".to_owned(),
        }];
        assert!(matches!(
            Redactor::new(&bad_name),
            Err(RedactError::InvalidRuleName(_))
        ));
        let bad_pattern = [RedactionRule {
            name: "broken".to_owned(),
            pattern: "(".to_owned(),
        }];
        assert!(matches!(
            Redactor::new(&bad_pattern),
            Err(RedactError::InvalidPattern { .. })
        ));
    }
}
