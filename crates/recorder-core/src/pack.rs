use serde::Serialize;

use crate::anchor::ChainAnchor;
use crate::chain::ChainRow;
use crate::row::TABLE;

pub const PACK_FORMAT_VERSION: u8 = 1;
pub const PACK_PROFILE: &str = "chain/v1";
const KEY_USAGE: &str = "anchor";
const KEY_ORIGIN: &str = "customer";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "record", rename = "header")]
pub struct PackHeader {
    pub format_version: u8,
    pub profile: &'static str,
    pub table: &'static str,
    pub emitter: String,
    pub generated_at: String,
    pub crypto: String,
    pub fips_module: bool,
}

impl PackHeader {
    pub fn new(emitter: String, generated_at: String, crypto: String, fips_module: bool) -> Self {
        Self {
            format_version: PACK_FORMAT_VERSION,
            profile: PACK_PROFILE,
            table: TABLE,
            emitter,
            generated_at,
            crypto,
            fips_module,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackSigningKey {
    pub key_id: String,
    pub sig_alg: String,
    pub usage: &'static str,
    pub key_origin: &'static str,
    pub public_key_hex: String,
}

impl PackSigningKey {
    pub const fn new(key_id: String, sig_alg: String, public_key_hex: String) -> Self {
        Self {
            key_id,
            sig_alg,
            usage: KEY_USAGE,
            key_origin: KEY_ORIGIN,
            public_key_hex,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "record", rename = "signing_keys")]
pub struct PackSigningKeys {
    pub keys: Vec<PackSigningKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PackCounts {
    pub rows: u64,
    pub anchors: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "record", rename = "manifest")]
pub struct PackManifest {
    pub format_version: u8,
    pub profile: &'static str,
    pub table: &'static str,
    pub counts: PackCounts,
    pub seq_range: [i64; 2],
    pub unanchored_tail: i64,
    pub signing_key_ids: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackTally {
    counts: Option<PackCounts>,
    first_seq: i64,
    last_seq: i64,
    anchored_through: i64,
    signing_key_ids: Vec<String>,
}

impl PackTally {
    pub fn row(&mut self, row: &ChainRow) {
        let counts = self.counts.get_or_insert(PackCounts {
            rows: 0,
            anchors: 0,
        });
        if counts.rows == 0 {
            self.first_seq = row.chain_seq;
        }
        counts.rows = counts.rows.saturating_add(1);
        self.last_seq = row.chain_seq;
    }

    pub fn anchor(&mut self, anchor: &ChainAnchor) {
        let counts = self.counts.get_or_insert(PackCounts {
            rows: 0,
            anchors: 0,
        });
        counts.anchors = counts.anchors.saturating_add(1);
        self.anchored_through = anchor.to_seq;
        if !self.signing_key_ids.contains(&anchor.signing_key_id) {
            self.signing_key_ids.push(anchor.signing_key_id.clone());
        }
    }

    pub fn signing_key_ids(&self) -> &[String] {
        &self.signing_key_ids
    }

    pub fn manifest(&self) -> Option<PackManifest> {
        let counts = self.counts.filter(|counts| counts.rows > 0)?;
        Some(PackManifest {
            format_version: PACK_FORMAT_VERSION,
            profile: PACK_PROFILE,
            table: TABLE,
            counts,
            seq_range: [self.first_seq, self.last_seq],
            unanchored_tail: self.last_seq.saturating_sub(self.anchored_through).max(0),
            signing_key_ids: self.signing_key_ids.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{PackHeader, PackSigningKey, PackSigningKeys, PackTally};
    use crate::anchor::ChainAnchor;
    use crate::chain::ChainRow;

    fn row(chain_seq: i64) -> ChainRow {
        ChainRow {
            chain_seq,
            prev_hash: "00".to_owned(),
            entry_hash: "aa".to_owned(),
            canonical: "{}".to_owned(),
        }
    }

    fn anchor(to_seq: i64, signing_key_id: &str) -> ChainAnchor {
        ChainAnchor {
            id: 1,
            from_seq: 1,
            to_seq,
            row_count: to_seq,
            chain_head: "aa".to_owned(),
            prev_anchor_id: None,
            prev_head: None,
            signature: "00".to_owned(),
            signing_key_id: signing_key_id.to_owned(),
            sig_alg: "ed25519".to_owned(),
        }
    }

    #[test]
    fn the_header_and_key_list_have_pinned_shapes() {
        let header = PackHeader::new(
            "scrutari-recorder/0.1.0".to_owned(),
            "2026-12-19T16:00:00.000Z".to_owned(),
            "aws-lc-rs".to_owned(),
            false,
        );
        assert_eq!(
            serde_json::to_string(&header).unwrap(),
            r#"{"record":"header","format_version":1,"profile":"chain/v1","table":"agent_events","emitter":"scrutari-recorder/0.1.0","generated_at":"2026-12-19T16:00:00.000Z","crypto":"aws-lc-rs","fips_module":false}"#
        );
        let keys = PackSigningKeys {
            keys: vec![PackSigningKey::new(
                "0011".to_owned(),
                "ed25519".to_owned(),
                "abcd".to_owned(),
            )],
        };
        assert_eq!(
            serde_json::to_string(&keys).unwrap(),
            r#"{"record":"signing_keys","keys":[{"key_id":"0011","sig_alg":"ed25519","usage":"anchor","key_origin":"customer","public_key_hex":"abcd"}]}"#
        );
    }

    #[test]
    fn the_manifest_counts_what_was_seen() {
        let mut tally = PackTally::default();
        assert!(tally.manifest().is_none());
        tally.row(&row(1));
        tally.anchor(&anchor(1, "key-a"));
        tally.row(&row(2));
        tally.row(&row(3));
        tally.anchor(&anchor(3, "key-b"));
        tally.anchor(&anchor(3, "key-a"));
        tally.row(&row(4));
        assert_eq!(tally.signing_key_ids(), ["key-a", "key-b"]);
        assert_eq!(
            serde_json::to_string(&tally.manifest().unwrap()).unwrap(),
            r#"{"record":"manifest","format_version":1,"profile":"chain/v1","table":"agent_events","counts":{"rows":4,"anchors":3},"seq_range":[1,4],"unanchored_tail":1,"signing_key_ids":["key-a","key-b"]}"#
        );
    }
}
