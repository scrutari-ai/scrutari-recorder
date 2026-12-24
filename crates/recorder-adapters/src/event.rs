use recorder_core::content::{Captured, Content, ContentPolicy, Detail};
use recorder_core::hash::{FingerprintKey, HmacSha256};
use recorder_core::redact::Redactor;
use recorder_core::row::{Agent, RowData};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::error::Category;

#[derive(Debug)]
pub struct Capture<'a, M> {
    pub policy: ContentPolicy,
    pub redactor: &'a Redactor,
    pub mac: &'a M,
    pub key: FingerprintKey,
}

impl<M: HmacSha256> Capture<'_, M> {
    pub fn content(&self, raw: &str) -> Captured {
        Content::capture(raw, self.policy, self.redactor, &self.key, self.mac)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEvent {
    pub agent: Agent,
    pub session: String,
    pub cwd: String,
    pub data: RowData,
    pub detail: Option<Detail>,
    pub transcript_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdapterError {
    #[error("event is not usable JSON ({problem} at line {line}, column {column})")]
    Malformed {
        problem: &'static str,
        line: usize,
        column: usize,
    },
    #[error("event is not a JSON object")]
    NotAnObject,
    #[error("event does not name its hook event")]
    NoEventName,
}

impl AdapterError {
    pub(crate) fn malformed(error: &serde_json::Error) -> Self {
        let problem = match error.classify() {
            Category::Io => "read failure",
            Category::Syntax => "syntax error",
            Category::Data => "unexpected shape",
            Category::Eof => "unexpected end",
        };
        Self::Malformed {
            problem,
            line: error.line(),
            column: error.column(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Is(T),
    Other(IgnoredAny),
}

/// A field of the wanted shape, or nothing when the sender put something else there.
pub(crate) fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(match Lenient::<T>::deserialize(deserializer)? {
        Lenient::Is(value) => Some(value),
        Lenient::Other(_) => None,
    })
}

pub(crate) fn text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    lenient(deserializer)
}

pub(crate) fn bounded(mut text: String, max_bytes: usize) -> String {
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::bounded;

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        assert_eq!(bounded("short".to_owned(), 8), "short");
        assert_eq!(bounded("abcdefghij".to_owned(), 4), "abcd");
        assert_eq!(bounded("aé".repeat(3), 4), "aéa");
        assert_eq!(bounded("é".to_owned(), 1), "");
    }
}
