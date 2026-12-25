use serde::{Serialize, Serializer};

use crate::content::Content;
use crate::label::Label;
use crate::stored::StoredRow;
use crate::time::Timestamp;

pub const ROW_VERSION: u8 = 2;
/// The `source` of a session that was recorded by the MCP proxy.
pub const SOURCE_MCP_PROXY: &str = "mcp";
/// The session holds what an agent reported about itself. The recorder did not see it.
pub const SOURCE_AGENT: &str = "agent";
pub const TABLE: &str = "agent_events";

const RECORDER_NAME: &str = "recorder";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Agent {
    ClaudeCode,
    Kiro,
    CopilotCli,
    Recorder,
    /// An agent recorded from outside, under the name its operator gave.
    Named(Label),
}

impl Agent {
    /// The recorder's own name is not open to another agent.
    pub fn named(label: Label) -> Option<Self> {
        (label.as_str() != RECORDER_NAME).then_some(Self::Named(label))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Kiro => "kiro",
            Self::CopilotCli => "copilot-cli",
            Self::Recorder => RECORDER_NAME,
            Self::Named(label) => label.as_str(),
        }
    }
}

impl Serialize for Agent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowKind {
    SessionStart,
    Prompt,
    ToolCall,
    ToolResult,
    SessionStop,
    Gap,
    KeyChange,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowContext {
    pub timestamp: Timestamp,
    pub agent: Agent,
    pub session: String,
    pub user: String,
    pub host: String,
    pub cwd: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionStart {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Prompt {
    pub content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCall {
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    pub input: Content,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolResult {
    pub tool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    pub output: Content,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TranscriptDigest {
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SessionStop {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript: Option<TranscriptDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub missed: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyChange {
    pub new_key_id: String,
    pub sig_alg: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RowData {
    SessionStart(SessionStart),
    Prompt(Prompt),
    ToolCall(ToolCall),
    ToolResult(ToolResult),
    SessionStop(SessionStop),
    Gap(Gap),
    KeyChange(KeyChange),
}

impl RowData {
    pub const fn kind(&self) -> RowKind {
        match self {
            Self::SessionStart(_) => RowKind::SessionStart,
            Self::Prompt(_) => RowKind::Prompt,
            Self::ToolCall(_) => RowKind::ToolCall,
            Self::ToolResult(_) => RowKind::ToolResult,
            Self::SessionStop(_) => RowKind::SessionStop,
            Self::Gap(_) => RowKind::Gap,
            Self::KeyChange(_) => RowKind::KeyChange,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RowError {
    #[error("row could not be serialized: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("row could not be read: {0}")]
    Unreadable(#[source] serde_json::Error),
}

#[derive(Serialize)]
struct Envelope<'a> {
    v: u8,
    kind: RowKind,
    ts: String,
    agent: &'a Agent,
    session: &'a str,
    user: &'a str,
    host: &'a str,
    cwd: &'a str,
    data: &'a RowData,
}

pub fn canonical_row(context: &RowContext, data: &RowData) -> Result<String, RowError> {
    let envelope = Envelope {
        v: ROW_VERSION,
        kind: data.kind(),
        ts: context.timestamp.to_rfc3339(),
        agent: &context.agent,
        session: &context.session,
        user: &context.user,
        host: &context.host,
        cwd: &context.cwd,
        data,
    };
    Ok(serde_json::to_string(&envelope)?)
}

pub fn predates_keyed_fingerprints(canonical: &str) -> Result<bool, RowError> {
    Ok(StoredRow::parse(canonical)?.predates_keyed_fingerprints())
}

#[cfg(test)]
mod tests {
    use super::{
        Agent, Gap, KeyChange, Prompt, RowContext, RowData, SessionStart, SessionStop, ToolCall,
        ToolResult, TranscriptDigest, canonical_row, predates_keyed_fingerprints,
    };
    use crate::content::Content;
    use crate::label::Label;
    use crate::time::Timestamp;

    fn context(agent: Agent, session: &str) -> RowContext {
        RowContext {
            timestamp: Timestamp::from_unix_millis(1_797_688_805_123),
            agent,
            session: session.to_owned(),
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            cwd: "/repo".to_owned(),
        }
    }

    fn fingerprint(bytes: u64) -> Content {
        Content {
            hmac_sha256: "ab".repeat(32),
            bytes,
            redactions: 0,
        }
    }

    fn content_json(bytes: u64) -> String {
        format!(
            r#"{{"hmac_sha256":"{}","bytes":{bytes},"redactions":0}}"#,
            "ab".repeat(32)
        )
    }

    const PREFIX: &str = r#""ts":"2026-12-19T14:00:05.123Z","agent":"claude-code","session":"s-1","user":"dev","host":"mac","cwd":"/repo","data":"#;

    fn claude(data: &RowData) -> String {
        canonical_row(&context(Agent::ClaudeCode, "s-1"), data).unwrap()
    }

    #[test]
    fn session_rows_have_a_pinned_shape() {
        let start = RowData::SessionStart(SessionStart {
            agent_version: Some("2.4.1".to_owned()),
            model: Some("model-x".to_owned()),
            ..SessionStart::default()
        });
        assert_eq!(
            claude(&start),
            format!(
                r#"{{"v":2,"kind":"session_start",{PREFIX}{{"agent_version":"2.4.1","model":"model-x"}}}}"#
            )
        );
        let stop = RowData::SessionStop(SessionStop {
            reason: None,
            transcript: Some(TranscriptDigest {
                sha256: "ab".to_owned(),
                bytes: 7,
            }),
        });
        assert_eq!(
            claude(&stop),
            format!(
                r#"{{"v":2,"kind":"session_stop",{PREFIX}{{"transcript":{{"sha256":"ab","bytes":7}}}}}}"#
            )
        );
    }

    #[test]
    fn prompt_and_tool_rows_have_a_pinned_shape() {
        let prompt = RowData::Prompt(Prompt {
            content: fingerprint(2),
        });
        assert_eq!(
            claude(&prompt),
            format!(
                r#"{{"v":2,"kind":"prompt",{PREFIX}{{"content":{}}}}}"#,
                content_json(2)
            )
        );
        let call = RowData::ToolCall(ToolCall {
            tool: "Bash".to_owned(),
            call_id: Some("c-9".to_owned()),
            input: fingerprint(3),
            permission_mode: None,
        });
        assert_eq!(
            claude(&call),
            format!(
                r#"{{"v":2,"kind":"tool_call",{PREFIX}{{"tool":"Bash","call_id":"c-9","input":{}}}}}"#,
                content_json(3)
            )
        );
        let call_with_mode = RowData::ToolCall(ToolCall {
            tool: "Edit".to_owned(),
            call_id: None,
            input: fingerprint(3),
            permission_mode: Some("acceptEdits".to_owned()),
        });
        assert_eq!(
            claude(&call_with_mode),
            format!(
                r#"{{"v":2,"kind":"tool_call",{PREFIX}{{"tool":"Edit","input":{},"permission_mode":"acceptEdits"}}}}"#,
                content_json(3)
            )
        );
        let result = RowData::ToolResult(ToolResult {
            tool: "Bash".to_owned(),
            call_id: None,
            output: fingerprint(4),
            ok: Some(true),
        });
        assert_eq!(
            claude(&result),
            format!(
                r#"{{"v":2,"kind":"tool_result",{PREFIX}{{"tool":"Bash","output":{},"ok":true}}}}"#,
                content_json(4)
            )
        );
    }

    #[test]
    fn rows_from_before_keyed_fingerprints_are_told_apart() {
        let current = [
            claude(&RowData::Prompt(Prompt {
                content: fingerprint(2),
            })),
            claude(&RowData::SessionStart(SessionStart::default())),
            canonical_row(
                &context(Agent::Recorder, ""),
                &RowData::Gap(Gap {
                    missed: 1,
                    reason: "log locked".to_owned(),
                }),
            )
            .unwrap(),
        ];
        for row in current {
            assert!(!predates_keyed_fingerprints(&row).unwrap(), "{row}");
        }
        let older = [
            r#"{"v":1,"kind":"prompt","data":{"content":{"mode":"redacted","text":"hi","bytes":2,"redactions":0}}}"#,
            r#"{"v":1,"kind":"tool_call","data":{"tool":"Bash","input":{"mode":"full","text":"ls","bytes":2}}}"#,
            r#"{"v":1,"kind":"tool_result","data":{"tool":"Bash","output":{"mode":"hash","sha256":"00","bytes":2,"redactions":0}}}"#,
        ];
        for row in older {
            assert!(predates_keyed_fingerprints(row).unwrap(), "{row}");
        }
        assert!(predates_keyed_fingerprints("not json").is_err());
    }

    #[test]
    fn a_proxied_session_names_its_agent_and_its_server() {
        let agent = Agent::named(Label::parse("billing-bot").unwrap()).unwrap();
        let start = RowData::SessionStart(SessionStart {
            agent_version: Some("1.2.0".to_owned()),
            source: Some("mcp".to_owned()),
            server: Some("files".to_owned()),
            client: Some("billing".to_owned()),
            protocol: Some("2026-07-28".to_owned()),
            ..SessionStart::default()
        });
        assert_eq!(
            canonical_row(&context(agent, "s-1"), &start).unwrap(),
            r#"{"v":2,"kind":"session_start","ts":"2026-12-19T14:00:05.123Z","agent":"billing-bot","session":"s-1","user":"dev","host":"mac","cwd":"/repo","data":{"agent_version":"1.2.0","source":"mcp","server":"files","client":"billing","protocol":"2026-07-28"}}"#
        );
        assert_eq!(Agent::named(Label::parse("recorder").unwrap()), None);
        assert_eq!(Agent::ClaudeCode.as_str(), "claude-code");
        assert_eq!(Agent::CopilotCli.as_str(), "copilot-cli");
    }

    #[test]
    fn recorder_rows_have_a_pinned_shape() {
        let recorder = context(Agent::Recorder, "");
        let gap = RowData::Gap(Gap {
            missed: 3,
            reason: "log locked".to_owned(),
        });
        assert_eq!(
            canonical_row(&recorder, &gap).unwrap(),
            r#"{"v":2,"kind":"gap","ts":"2026-12-19T14:00:05.123Z","agent":"recorder","session":"","user":"dev","host":"mac","cwd":"/repo","data":{"missed":3,"reason":"log locked"}}"#
        );
        let change = RowData::KeyChange(KeyChange {
            new_key_id: "0011223344556677".to_owned(),
            sig_alg: "ML-DSA-87".to_owned(),
        });
        assert_eq!(
            canonical_row(&recorder, &change).unwrap(),
            r#"{"v":2,"kind":"key_change","ts":"2026-12-19T14:00:05.123Z","agent":"recorder","session":"","user":"dev","host":"mac","cwd":"/repo","data":{"new_key_id":"0011223344556677","sig_alg":"ML-DSA-87"}}"#
        );
    }

    #[test]
    fn untrusted_strings_are_escaped() {
        let mut odd = context(Agent::Kiro, "s\"1");
        odd.cwd = "/tmp/a\nb".to_owned();
        let row = canonical_row(&odd, &RowData::SessionStart(SessionStart::default())).unwrap();
        assert!(row.contains(r#""agent":"kiro","session":"s\"1""#));
        assert!(row.contains(r#""cwd":"/tmp/a\nb""#));
        assert!(serde_json::from_str::<serde_json::Value>(&row).is_ok());
    }
}
