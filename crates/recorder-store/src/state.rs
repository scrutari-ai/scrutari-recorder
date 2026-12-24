use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::fs::{Durability, read_private_if_present, replace_private};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadState {
    pub chain_seq: i64,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorState {
    pub id: i64,
    pub to_seq: i64,
    pub chain_head: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentState {
    pub name: String,
    pub len: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogState {
    pub head: Option<HeadState>,
    pub last_anchor: Option<AnchorState>,
    pub segment: Option<SegmentState>,
}

impl LogState {
    pub(crate) fn load(path: &Path) -> Option<Self> {
        let contents = read_private_if_present(path).ok()??;
        serde_json::from_slice(&contents).ok()
    }

    pub(crate) fn save(&self, path: &Path) -> Result<(), StoreError> {
        replace_private(path, &serde_json::to_vec(self)?, Durability::Cached)
    }

    pub fn head_seq(&self) -> i64 {
        self.head.as_ref().map_or(0, |head| head.chain_seq)
    }

    pub fn anchored_through(&self) -> i64 {
        self.last_anchor.as_ref().map_or(0, |anchor| anchor.to_seq)
    }

    pub fn unanchored_rows(&self) -> u64 {
        u64::try_from(self.head_seq().saturating_sub(self.anchored_through())).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{AnchorState, HeadState, LogState, SegmentState};
    use crate::testing::TestDir;

    #[test]
    fn the_cache_round_trips_and_a_broken_one_reads_as_missing() {
        let scratch = TestDir::new();
        let path = scratch.path().join("state.json");
        assert!(LogState::load(&path).is_none());
        let state = LogState {
            head: Some(HeadState {
                chain_seq: 9,
                entry_hash: "ab".to_owned(),
            }),
            last_anchor: Some(AnchorState {
                id: 2,
                to_seq: 6,
                chain_head: "cd".to_owned(),
            }),
            segment: Some(SegmentState {
                name: "segment".to_owned(),
                len: 120,
            }),
        };
        state.save(&path).unwrap();
        assert_eq!(LogState::load(&path).unwrap(), state);
        assert_eq!(state.unanchored_rows(), 3);
        std::fs::write(&path, "{not json").unwrap();
        assert!(LogState::load(&path).is_none());
    }

    #[test]
    fn an_empty_log_has_nothing_to_anchor() {
        assert_eq!(LogState::default().unanchored_rows(), 0);
    }
}
