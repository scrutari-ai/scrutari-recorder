use serde::{Deserialize, Serialize};

use crate::hash::{Digest, Sha256};

pub const ANCHOR_PAYLOAD_VERSION: u8 = 1;
pub const ANCHOR_KIND: &str = "chain_head";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorRange {
    pub from_seq: i64,
    pub to_seq: i64,
    pub chain_head: String,
}

impl AnchorRange {
    pub fn row_count(&self) -> Result<i64, AnchorError> {
        let width = self
            .to_seq
            .checked_sub(self.from_seq)
            .and_then(|difference| difference.checked_add(1))
            .ok_or(AnchorError::InvalidRange)?;
        if width < 1 {
            return Err(AnchorError::InvalidRange);
        }
        Ok(width)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousAnchor {
    pub id: i64,
    pub chain_head: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AnchorError {
    #[error("anchor range is empty or overflows")]
    InvalidRange,
    #[error("anchor payload could not be serialized: {0}")]
    Serialize(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename = "chain_anchor")]
pub struct ChainAnchor {
    pub id: i64,
    pub from_seq: i64,
    pub to_seq: i64,
    pub row_count: i64,
    pub chain_head: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_anchor_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_head: Option<String>,
    pub signature: String,
    pub signing_key_id: String,
    pub sig_alg: String,
}

#[derive(Serialize)]
struct AnchorPayload<'a> {
    v: u8,
    kind: &'a str,
    table: &'a str,
    from_seq: i64,
    to_seq: i64,
    row_count: i64,
    chain_head: &'a str,
    prev_anchor_id: Option<i64>,
    prev_head: Option<&'a str>,
}

fn anchor_payload_canonical(
    table: &str,
    range: &AnchorRange,
    previous: Option<&PreviousAnchor>,
) -> Result<String, AnchorError> {
    let payload = AnchorPayload {
        v: ANCHOR_PAYLOAD_VERSION,
        kind: ANCHOR_KIND,
        table,
        from_seq: range.from_seq,
        to_seq: range.to_seq,
        row_count: range.row_count()?,
        chain_head: &range.chain_head,
        prev_anchor_id: previous.map(|anchor| anchor.id),
        prev_head: previous.map(|anchor| anchor.chain_head.as_str()),
    };
    Ok(serde_json::to_string(&payload)?)
}

pub fn anchor_payload_hash(
    table: &str,
    range: &AnchorRange,
    previous: Option<&PreviousAnchor>,
    hasher: &impl Sha256,
) -> Result<Digest, AnchorError> {
    let canonical = anchor_payload_canonical(table, range, previous)?;
    Ok(hasher.sha256(canonical.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{AnchorError, AnchorRange, ChainAnchor, PreviousAnchor, anchor_payload_canonical};

    fn range(from_seq: i64, to_seq: i64) -> AnchorRange {
        AnchorRange {
            from_seq,
            to_seq,
            chain_head: "abcd".to_owned(),
        }
    }

    #[test]
    fn the_first_anchor_payload_has_a_pinned_shape() {
        assert_eq!(
            anchor_payload_canonical("agent_events", &range(1, 3), None).unwrap(),
            r#"{"v":1,"kind":"chain_head","table":"agent_events","from_seq":1,"to_seq":3,"row_count":3,"chain_head":"abcd","prev_anchor_id":null,"prev_head":null}"#
        );
    }

    #[test]
    fn a_later_anchor_payload_names_the_one_before() {
        let previous = PreviousAnchor {
            id: 7,
            chain_head: "0011".to_owned(),
        };
        assert_eq!(
            anchor_payload_canonical("agent_events", &range(4, 4), Some(&previous)).unwrap(),
            r#"{"v":1,"kind":"chain_head","table":"agent_events","from_seq":4,"to_seq":4,"row_count":1,"chain_head":"abcd","prev_anchor_id":7,"prev_head":"0011"}"#
        );
    }

    #[test]
    fn an_empty_or_overflowing_range_is_refused() {
        assert!(matches!(
            range(5, 4).row_count(),
            Err(AnchorError::InvalidRange)
        ));
        assert!(matches!(
            range(i64::MIN, i64::MAX).row_count(),
            Err(AnchorError::InvalidRange)
        ));
        assert_eq!(range(5, 5).row_count().unwrap(), 1);
    }

    #[test]
    fn an_anchor_round_trips_as_a_pack_line() {
        let anchor = ChainAnchor {
            id: 1,
            from_seq: 1,
            to_seq: 2,
            row_count: 2,
            chain_head: "abcd".to_owned(),
            prev_anchor_id: None,
            prev_head: None,
            signature: "00ff".to_owned(),
            signing_key_id: "0011223344556677".to_owned(),
            sig_alg: "ML-DSA-87".to_owned(),
        };
        let line = serde_json::to_string(&anchor).unwrap();
        assert_eq!(
            line,
            r#"{"record":"chain_anchor","id":1,"from_seq":1,"to_seq":2,"row_count":2,"chain_head":"abcd","signature":"00ff","signing_key_id":"0011223344556677","sig_alg":"ML-DSA-87"}"#
        );
        assert_eq!(serde_json::from_str::<ChainAnchor>(&line).unwrap(), anchor);
    }
}
