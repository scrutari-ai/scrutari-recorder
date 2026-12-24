use serde::{Deserialize, Serialize};

use crate::hash::{FingerprintKey, HmacSha256};
use crate::hex::lower_hex;
use crate::redact::Redactor;

pub const DEFAULT_MAX_CONTENT_BYTES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentMode {
    Redacted,
    Fingerprint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentPolicy {
    pub mode: ContentMode,
    pub max_bytes: usize,
}

impl Default for ContentPolicy {
    fn default() -> Self {
        Self {
            mode: ContentMode::Redacted,
            max_bytes: DEFAULT_MAX_CONTENT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Content {
    pub hmac_sha256: String,
    pub bytes: u64,
    pub redactions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub key: FingerprintKey,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub content: Content,
    pub detail: Option<Detail>,
}

impl Content {
    pub fn capture(
        raw: &str,
        policy: ContentPolicy,
        redactor: &Redactor,
        key: &FingerprintKey,
        mac: &impl HmacSha256,
    ) -> Captured {
        let redacted = redactor.redact(raw);
        let content = Self {
            hmac_sha256: fingerprint(key, &redacted.text, mac),
            bytes: u64::try_from(redacted.text.len()).unwrap_or(u64::MAX),
            redactions: redacted.count,
        };
        let kept = policy.mode == ContentMode::Redacted && redacted.text.len() <= policy.max_bytes;
        let detail = kept.then_some(Detail {
            key: *key,
            text: redacted.text,
        });
        Captured { content, detail }
    }

    pub fn matches(&self, detail: &Detail, mac: &impl HmacSha256) -> bool {
        self.hmac_sha256 == fingerprint(&detail.key, &detail.text, mac)
    }
}

fn fingerprint(key: &FingerprintKey, text: &str, mac: &impl HmacSha256) -> String {
    lower_hex(&mac.hmac_sha256(key, text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{Captured, Content, ContentMode, ContentPolicy, Detail};
    use crate::hash::{Digest, FingerprintKey};
    use crate::redact::Redactor;

    const KEY: FingerprintKey = [9u8; 32];

    fn fixed_mac(key: &[u8], bytes: &[u8]) -> Digest {
        let mut digest = [0u8; 32];
        digest[0] = key.first().copied().unwrap_or_default();
        digest[1] = u8::try_from(bytes.len() % 251).unwrap();
        digest[2] = bytes.first().copied().unwrap_or_default();
        digest
    }

    fn capture(raw: &str, mode: ContentMode, max_bytes: usize) -> Captured {
        let redactor = Redactor::with_default_rules().unwrap();
        Content::capture(
            raw,
            ContentPolicy { mode, max_bytes },
            &redactor,
            &KEY,
            &fixed_mac,
        )
    }

    #[test]
    fn the_row_gets_a_fingerprint_and_the_text_stays_beside_it() {
        let captured = capture("password = hunter2-long", ContentMode::Redacted, 1_000);
        assert_eq!(captured.content.bytes, 39);
        assert_eq!(captured.content.redactions, 1);
        assert!(captured.content.hmac_sha256.starts_with("092770"));
        assert_eq!(
            captured.detail,
            Some(Detail {
                key: KEY,
                text: "password = [REDACTED:secret_assignment]".to_owned(),
            })
        );
    }

    #[test]
    fn fingerprint_mode_keeps_no_text() {
        let captured = capture("password = hunter2-long", ContentMode::Fingerprint, 1_000);
        assert_eq!(captured.detail, None);
        assert_eq!(
            captured.content,
            capture("password = hunter2-long", ContentMode::Redacted, 1_000).content
        );
    }

    #[test]
    fn oversize_text_is_not_kept() {
        assert_eq!(capture("0123456789", ContentMode::Redacted, 9).detail, None);
        let within = capture("0123456789", ContentMode::Redacted, 10);
        assert_eq!(within.content.bytes, 10);
        assert!(within.detail.is_some());
    }

    #[test]
    fn kept_text_recomputes_to_the_fingerprint_and_other_text_does_not() {
        let captured = capture("run the tests", ContentMode::Redacted, 1_000);
        let detail = captured.detail.unwrap();
        assert!(captured.content.matches(&detail, &fixed_mac));
        let other_text = Detail {
            text: "skip the tests".to_owned(),
            ..detail.clone()
        };
        assert!(!captured.content.matches(&other_text, &fixed_mac));
        let other_key = Detail {
            key: [1u8; 32],
            ..detail
        };
        assert!(!captured.content.matches(&other_key, &fixed_mac));
    }

    #[test]
    fn a_row_content_has_no_field_that_holds_text() {
        let captured = capture("hello", ContentMode::Redacted, 1_000);
        assert_eq!(
            serde_json::to_string(&captured.content).unwrap(),
            r#"{"hmac_sha256":"0905680000000000000000000000000000000000000000000000000000000000","bytes":5,"redactions":0}"#
        );
    }
}
