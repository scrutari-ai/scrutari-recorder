use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use recorder_core::content::{ContentMode, ContentPolicy};
use recorder_core::redact::{RedactError, RedactionRule, Redactor, default_rules};
use recorder_core::rules::{ReportRule, RuleError, RuleSet, default_report_rules};
use recorder_crypto::key::SigAlg;
use recorder_store::log::LogConfig;
use serde::Deserialize;

const DEFAULT_BUDGET_MS: u64 = 1_000;
const DEFAULT_MAX_EVENT_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_MAX_TRANSCRIPT_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_REPORT_MAX_LISTED: usize = 8;
const DEFAULT_REPORT_MAX_TEXT_CHARS: usize = 96;
const DEFAULT_MCP_MAX_MESSAGE_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_MCP_MAX_OPEN_CALLS: usize = 1_024;
const DEFAULT_MCP_WRITE_BUDGET_MS: u64 = 1_000;
const DEFAULT_MCP_STOP_WAIT_MS: u64 = 5_000;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error("could not read {}: {source}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not valid: {message}", .path.display())]
    Parse { path: PathBuf, message: String },
    #[error("configuration is not valid: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Redaction(#[from] RedactError),
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    content: ContentSection,
    redaction: RedactionSection,
    anchor: AnchorSection,
    log: LogSection,
    hook: HookSection,
    report: ReportSection,
    mcp: McpSection,
}

/// What the MCP proxy does with a tool call whose row cannot be written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum OnWriteFailure {
    /// The call is not sent to the server and the agent gets an error.
    #[default]
    Refuse,
    /// The call goes through and counts as a missed event.
    Pass,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct McpSection {
    on_write_failure: OnWriteFailure,
    max_message_bytes: u64,
    max_open_calls: usize,
    write_budget_ms: u64,
    stop_wait_ms: u64,
}

impl Default for McpSection {
    fn default() -> Self {
        Self {
            on_write_failure: OnWriteFailure::default(),
            max_message_bytes: DEFAULT_MCP_MAX_MESSAGE_BYTES,
            max_open_calls: DEFAULT_MCP_MAX_OPEN_CALLS,
            write_budget_ms: DEFAULT_MCP_WRITE_BUDGET_MS,
            stop_wait_ms: DEFAULT_MCP_STOP_WAIT_MS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct McpConfig {
    pub(crate) on_write_failure: OnWriteFailure,
    pub(crate) max_message_bytes: u64,
    pub(crate) max_open_calls: usize,
    pub(crate) write_budget: Duration,
    pub(crate) stop_wait: Duration,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ReportSection {
    use_defaults: bool,
    rules: Vec<ReportRule>,
    max_listed: usize,
    max_text_chars: usize,
}

impl Default for ReportSection {
    fn default() -> Self {
        Self {
            use_defaults: true,
            rules: Vec::new(),
            max_listed: DEFAULT_REPORT_MAX_LISTED,
            max_text_chars: DEFAULT_REPORT_MAX_TEXT_CHARS,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ContentSection {
    mode: ContentMode,
    max_bytes: usize,
}

impl Default for ContentSection {
    fn default() -> Self {
        let policy = ContentPolicy::default();
        Self {
            mode: policy.mode,
            max_bytes: policy.max_bytes,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RedactionSection {
    use_defaults: bool,
    rules: Vec<RedactionRule>,
}

impl Default for RedactionSection {
    fn default() -> Self {
        Self {
            use_defaults: true,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AnchorSection {
    algorithm: SigAlg,
    every: u64,
}

impl Default for AnchorSection {
    fn default() -> Self {
        Self {
            algorithm: SigAlg::MlDsa87,
            every: LogConfig::default().anchor_every,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LogSection {
    segment_max_bytes: u64,
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            segment_max_bytes: LogConfig::default().segment_max_bytes,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HookSection {
    budget_ms: u64,
    max_event_bytes: u64,
    max_transcript_bytes: u64,
}

impl Default for HookSection {
    fn default() -> Self {
        Self {
            budget_ms: DEFAULT_BUDGET_MS,
            max_event_bytes: DEFAULT_MAX_EVENT_BYTES,
            max_transcript_bytes: DEFAULT_MAX_TRANSCRIPT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) content: ContentPolicy,
    pub(crate) sig_alg: SigAlg,
    pub(crate) anchor_every: u64,
    pub(crate) segment_max_bytes: u64,
    pub(crate) hook_budget: Duration,
    pub(crate) max_event_bytes: u64,
    pub(crate) max_transcript_bytes: u64,
    pub(crate) from_file: bool,
    pub(crate) report_max_listed: usize,
    pub(crate) report_max_text_chars: usize,
    pub(crate) mcp: McpConfig,
    redaction_rules: Vec<RedactionRule>,
    report_rules: Vec<ReportRule>,
}

impl Config {
    pub(crate) fn load(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Self::from_file_config(FileConfig::default(), false)
            }
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let file: FileConfig = toml::from_str(text).map_err(|error| ConfigError::Parse {
            path: path.to_path_buf(),
            message: error.message().to_owned(),
        })?;
        Self::from_file_config(file, true)
    }

    fn from_file_config(file: FileConfig, from_file: bool) -> Result<Self, ConfigError> {
        if file.anchor.every == 0 {
            return Err(ConfigError::Invalid("anchor.every must be at least 1"));
        }
        if file.hook.budget_ms == 0 {
            return Err(ConfigError::Invalid("hook.budget_ms must be at least 1"));
        }
        if file.mcp.max_message_bytes == 0 {
            return Err(ConfigError::Invalid(
                "mcp.max_message_bytes must be at least 1",
            ));
        }
        if file.mcp.max_open_calls == 0 {
            return Err(ConfigError::Invalid(
                "mcp.max_open_calls must be at least 1",
            ));
        }
        if file.mcp.write_budget_ms == 0 {
            return Err(ConfigError::Invalid(
                "mcp.write_budget_ms must be at least 1",
            ));
        }
        let mut redaction_rules = if file.redaction.use_defaults {
            default_rules()
        } else {
            Vec::new()
        };
        redaction_rules.extend(file.redaction.rules);
        let mut report_rules = if file.report.use_defaults {
            default_report_rules()
        } else {
            Vec::new()
        };
        report_rules.extend(file.report.rules);
        let config = Self {
            content: ContentPolicy {
                mode: file.content.mode,
                max_bytes: file.content.max_bytes,
            },
            sig_alg: file.anchor.algorithm,
            anchor_every: file.anchor.every,
            segment_max_bytes: file.log.segment_max_bytes,
            hook_budget: Duration::from_millis(file.hook.budget_ms),
            max_event_bytes: file.hook.max_event_bytes,
            max_transcript_bytes: file.hook.max_transcript_bytes,
            from_file,
            report_max_listed: file.report.max_listed,
            report_max_text_chars: file.report.max_text_chars,
            mcp: McpConfig {
                on_write_failure: file.mcp.on_write_failure,
                max_message_bytes: file.mcp.max_message_bytes,
                max_open_calls: file.mcp.max_open_calls,
                write_budget: Duration::from_millis(file.mcp.write_budget_ms),
                stop_wait: Duration::from_millis(file.mcp.stop_wait_ms),
            },
            redaction_rules,
            report_rules,
        };
        config.redactor()?;
        Ok(config)
    }

    pub(crate) fn redactor(&self) -> Result<Redactor, ConfigError> {
        Ok(Redactor::new(&self.redaction_rules)?)
    }

    pub(crate) fn report_rules(&self) -> Result<RuleSet, RuleError> {
        RuleSet::new(&self.report_rules)
    }

    pub(crate) const fn log_config(&self, lock_wait: Duration) -> LogConfig {
        LogConfig {
            segment_max_bytes: self.segment_max_bytes,
            anchor_every: self.anchor_every,
            lock_wait,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use recorder_core::content::ContentMode;
    use recorder_crypto::key::SigAlg;

    use super::{Config, ConfigError, OnWriteFailure};
    use crate::testing::TestDir;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("config.toml"))
    }

    #[test]
    fn a_missing_file_gives_the_defaults() {
        let scratch = TestDir::new();
        let config = Config::load(&scratch.path().join("config.toml")).unwrap();
        assert!(!config.from_file);
        assert_eq!(config.content.mode, ContentMode::Redacted);
        assert_eq!(config.content.max_bytes, 65_536);
        assert_eq!(config.sig_alg, SigAlg::MlDsa87);
        assert_eq!(config.anchor_every, 100);
        assert_eq!(config.segment_max_bytes, 64 * 1024 * 1024);
        assert_eq!(config.hook_budget, Duration::from_secs(1));
        assert_eq!(config.max_event_bytes, 16 * 1024 * 1024);
        assert_eq!(config.mcp.on_write_failure, OnWriteFailure::Refuse);
        assert_eq!(config.mcp.max_message_bytes, 16 * 1024 * 1024);
        assert_eq!(config.mcp.max_open_calls, 1024);
        assert_eq!(config.mcp.write_budget, Duration::from_secs(1));
        assert_eq!(config.mcp.stop_wait, Duration::from_secs(5));
        assert_eq!(config.redactor().unwrap().redact("nothing secret").count, 0);
    }

    #[test]
    fn every_key_can_be_set() {
        let config = parse(
            r#"
            [content]
            mode = "fingerprint"
            max_bytes = 1024

            [redaction]
            use_defaults = false

            [[redaction.rules]]
            name = "ticket"
            pattern = "TICKET-[0-9]+"

            [anchor]
            algorithm = "ed25519"
            every = 10

            [log]
            segment_max_bytes = 4096

            [hook]
            budget_ms = 250
            max_event_bytes = 2048
            max_transcript_bytes = 8192

            [mcp]
            on_write_failure = "pass"
            max_message_bytes = 4096
            max_open_calls = 8
            write_budget_ms = 50
            stop_wait_ms = 0

            [report]
            use_defaults = false
            max_listed = 3
            max_text_chars = 40

            [[report.rules]]
            name = "deploy"
            kind = "destructive"
            pattern = "\\bdeploy\\.sh\\b"
            passed = "deployed"
            failed = "rolled back"
            "#,
        )
        .unwrap();
        assert_eq!(
            (config.report_max_listed, config.report_max_text_chars),
            (3, 40)
        );
        let rules = config.report_rules().unwrap();
        let found: Vec<_> = rules.matches("./deploy.sh prod", |_| true).collect();
        assert_eq!(found.len(), 1);
        assert_eq!(rules.matches("cargo test", |_| true).count(), 0);
        let signs = rules.output_signs("deploy rolled back");
        assert_eq!(signs.len(), 1);
        assert!(signs[0].failed && !signs[0].passed);
        assert!(config.from_file);
        assert_eq!(config.content.mode, ContentMode::Fingerprint);
        assert_eq!(config.sig_alg, SigAlg::Ed25519);
        assert_eq!((config.anchor_every, config.segment_max_bytes), (10, 4096));
        assert_eq!(config.hook_budget, Duration::from_millis(250));
        assert_eq!(
            (config.max_event_bytes, config.max_transcript_bytes),
            (2048, 8192)
        );
        assert_eq!(config.mcp.on_write_failure, OnWriteFailure::Pass);
        assert_eq!(
            (config.mcp.max_message_bytes, config.mcp.max_open_calls),
            (4096, 8)
        );
        assert_eq!(
            (config.mcp.write_budget, config.mcp.stop_wait),
            (Duration::from_millis(50), Duration::ZERO)
        );
        let redacted = config.redactor().unwrap().redact("see TICKET-42");
        assert_eq!(redacted.text, "see [REDACTED:ticket]");
    }

    #[test]
    fn mistakes_are_errors_and_never_fall_back_to_defaults() {
        for broken in [
            "[content]\nmod = \"fingerprint\"",
            "[contents]\nmode = \"fingerprint\"",
            "[content]\nmode = \"plain\"",
            "[content]\nmode = \"full\"",
            "[content]\nmode = \"hash\"",
            "[anchor]\nevery = 0",
            "[hook]\nbudget_ms = 0",
            "[mcp]\non_write_failure = \"block\"",
            "[mcp]\nmax_message_bytes = 0",
            "[mcp]\nmax_open_calls = 0",
            "[mcp]\nwrite_budget_ms = 0",
            "[mcp]\nrules = []",
            "[anchor]\nalgorithm = \"rsa\"",
            "[[redaction.rules]]\nname = \"Bad Name\"\npattern = \"x\"",
            "[[redaction.rules]]\nname = \"open\"\npattern = \"(\"",
            "[[report.rules]]\nname = \"x\"\nkind = \"unknown\"\npattern = \"x\"",
            "[report]\nlimit = 3",
            "not toml",
        ] {
            assert!(parse(broken).is_err(), "accepted: {broken}");
        }
    }

    #[test]
    fn a_report_rule_that_does_not_compile_stops_the_report_and_not_the_recording() {
        let config =
            parse("[[report.rules]]\nname = \"open\"\nkind = \"test\"\npattern = \"(\"").unwrap();
        assert!(config.redactor().is_ok());
        assert!(config.report_rules().is_err());
    }
}
