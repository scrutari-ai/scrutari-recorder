use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::content::{Content, Detail};
use crate::hash::HmacSha256;
use crate::row::RowError;

pub const KIND_SESSION_START: &str = "session_start";
pub const KIND_PROMPT: &str = "prompt";
pub const KIND_TOOL_CALL: &str = "tool_call";
pub const KIND_TOOL_RESULT: &str = "tool_result";
pub const KIND_SESSION_STOP: &str = "session_stop";
pub const KIND_GAP: &str = "gap";

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoredRow {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub data: StoredData,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoredData {
    pub agent_version: Option<String>,
    pub model: Option<String>,
    pub source: Option<String>,
    pub run: Option<String>,
    pub content: Option<StoredContent>,
    pub input: Option<StoredContent>,
    pub output: Option<StoredContent>,
    pub tool: Option<String>,
    pub call_id: Option<String>,
    pub ok: Option<bool>,
    pub permission_mode: Option<String>,
    pub missed: Option<u64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StoredContent {
    pub hmac_sha256: Option<String>,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub redactions: u64,
    text: Option<IgnoredAny>,
    sha256: Option<IgnoredAny>,
}

impl StoredContent {
    pub fn matches(&self, detail: &Detail, mac: &impl HmacSha256) -> bool {
        self.hmac_sha256.as_ref().is_some_and(|hmac_sha256| {
            Content {
                hmac_sha256: hmac_sha256.clone(),
                bytes: self.bytes,
                redactions: self.redactions,
            }
            .matches(detail, mac)
        })
    }
}

impl StoredRow {
    pub fn parse(canonical: &str) -> Result<Self, RowError> {
        serde_json::from_str(canonical).map_err(RowError::Unreadable)
    }

    pub fn predates_keyed_fingerprints(&self) -> bool {
        [&self.data.content, &self.data.input, &self.data.output]
            .into_iter()
            .flatten()
            .any(|content| content.text.is_some() || content.sha256.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::{KIND_TOOL_CALL, StoredRow};
    use crate::content::Detail;
    use crate::hash::Digest;

    fn fixed_mac(key: &[u8], bytes: &[u8]) -> Digest {
        let mut digest = [0u8; 32];
        digest[0] = key.first().copied().unwrap_or_default();
        digest[1] = bytes.first().copied().unwrap_or_default();
        digest
    }

    #[test]
    fn a_tool_call_row_is_read_back_with_its_optional_fields() {
        let fingerprint = format!("076c{}", "00".repeat(30));
        let row = StoredRow::parse(&format!(
            r#"{{"v":2,"kind":"tool_call","ts":"2026-12-19T14:00:05.123Z","agent":"claude-code","session":"s-1","user":"dev","host":"mac","cwd":"/repo","data":{{"tool":"Bash","call_id":"c-9","input":{{"hmac_sha256":"{fingerprint}","bytes":2,"redactions":0}},"permission_mode":"default"}}}}"#
        ))
        .unwrap();
        assert_eq!(row.kind, KIND_TOOL_CALL);
        assert_eq!((row.session.as_str(), row.cwd.as_str()), ("s-1", "/repo"));
        assert_eq!(row.data.tool.as_deref(), Some("Bash"));
        assert_eq!(row.data.permission_mode.as_deref(), Some("default"));
        let input = row.data.input.unwrap();
        let detail = |text: &str| Detail {
            key: [7u8; 32],
            text: text.to_owned(),
        };
        assert!(input.matches(&detail("ls"), &fixed_mac));
        assert!(!input.matches(&detail("rm"), &fixed_mac));
    }

    #[test]
    fn a_row_with_fields_this_version_does_not_know_is_still_read() {
        let row = StoredRow::parse(r#"{"v":9,"kind":"later","data":{"new_field":[1,2]}}"#).unwrap();
        assert_eq!(row.kind, "later");
        assert!(!row.predates_keyed_fingerprints());
    }
}
