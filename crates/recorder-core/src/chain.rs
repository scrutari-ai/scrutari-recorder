use serde::{Deserialize, Serialize};

use crate::hash::{Digest, Sha256};
use crate::hex::{decode_lower_hex, lower_hex};

pub const FIRST_CHAIN_SEQ: i64 = 1;
pub const GENESIS_PREV_HASH: &str = "00";
const GENESIS_PREV_BYTES: [u8; 1] = [0];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainHead {
    pub chain_seq: i64,
    pub entry_hash: Digest,
}

impl ChainHead {
    pub fn from_hex(chain_seq: i64, entry_hash: &str) -> Option<Self> {
        let bytes = decode_lower_hex(entry_hash)?;
        let entry_hash = Digest::try_from(bytes.as_slice()).ok()?;
        Some(Self {
            chain_seq,
            entry_hash,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "record", rename = "chain_row")]
pub struct ChainRow {
    pub chain_seq: i64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub canonical: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("chain sequence number overflow")]
    SequenceOverflow,
}

pub fn append(
    head: Option<&ChainHead>,
    canonical: String,
    hasher: &impl Sha256,
) -> Result<(ChainRow, ChainHead), ChainError> {
    let (chain_seq, prev_bytes, prev_hash): (i64, &[u8], String) = match head {
        None => (
            FIRST_CHAIN_SEQ,
            &GENESIS_PREV_BYTES,
            GENESIS_PREV_HASH.to_owned(),
        ),
        Some(head) => (
            head.chain_seq
                .checked_add(1)
                .ok_or(ChainError::SequenceOverflow)?,
            &head.entry_hash,
            lower_hex(&head.entry_hash),
        ),
    };
    let mut message = Vec::with_capacity(prev_bytes.len().saturating_add(canonical.len()));
    message.extend_from_slice(prev_bytes);
    message.extend_from_slice(canonical.as_bytes());
    let entry_hash = hasher.sha256(&message);
    let row = ChainRow {
        chain_seq,
        prev_hash,
        entry_hash: lower_hex(&entry_hash),
        canonical,
    };
    Ok((
        row,
        ChainHead {
            chain_seq,
            entry_hash,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::{ChainError, ChainHead, ChainRow, append};
    use crate::hash::Digest;

    fn length_hasher(bytes: &[u8]) -> Digest {
        let mut digest = [0u8; 32];
        digest[31] = u8::try_from(bytes.len() % 251).unwrap();
        digest
    }

    #[test]
    fn the_first_row_starts_from_the_genesis_marker() {
        let (row, head) = append(None, "abc".to_owned(), &length_hasher).unwrap();
        assert_eq!(row.chain_seq, 1);
        assert_eq!(row.prev_hash, "00");
        assert_eq!(row.entry_hash, format!("{}04", "00".repeat(31)));
        assert_eq!(head.chain_seq, 1);
    }

    #[test]
    fn each_row_links_to_the_one_before() {
        let (first, head) = append(None, "abc".to_owned(), &length_hasher).unwrap();
        let (second, next) = append(Some(&head), "de".to_owned(), &length_hasher).unwrap();
        assert_eq!(second.chain_seq, 2);
        assert_eq!(second.prev_hash, first.entry_hash);
        assert_eq!(second.entry_hash, format!("{}22", "00".repeat(31)));
        assert_eq!(next.chain_seq, 2);
    }

    #[test]
    fn the_sequence_number_cannot_wrap() {
        let head = ChainHead {
            chain_seq: i64::MAX,
            entry_hash: [0u8; 32],
        };
        assert_eq!(
            append(Some(&head), String::new(), &length_hasher).unwrap_err(),
            ChainError::SequenceOverflow
        );
    }

    #[test]
    fn a_head_is_rebuilt_from_a_stored_row() {
        let (row, head) = append(None, "abc".to_owned(), &length_hasher).unwrap();
        assert_eq!(
            ChainHead::from_hex(row.chain_seq, &row.entry_hash).unwrap(),
            head
        );
        assert!(ChainHead::from_hex(1, "00ff").is_none());
        assert!(ChainHead::from_hex(1, "not hex").is_none());
    }

    #[test]
    fn a_row_round_trips_as_a_pack_line() {
        let (row, _) = append(None, "{\"v\":1}".to_owned(), &length_hasher).unwrap();
        let line = serde_json::to_string(&row).unwrap();
        assert!(line.starts_with(r#"{"record":"chain_row","chain_seq":1,"prev_hash":"00","#));
        assert_eq!(serde_json::from_str::<ChainRow>(&line).unwrap(), row);
    }
}
