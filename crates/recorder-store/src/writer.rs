use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

use recorder_core::anchor::{AnchorRange, ChainAnchor, PreviousAnchor, anchor_payload_hash};
use recorder_core::chain::{ChainError, ChainHead, append};
use recorder_core::content::Detail;
use recorder_core::hex::lower_hex;
use recorder_core::row::{RowContext, RowData, TABLE, canonical_row};
use recorder_crypto::digest::AwsLcSha256;

use crate::detail::append_detail;
use crate::error::StoreError;
use crate::fs::{Durability, open_private_append, replace_private};
use crate::home::RecorderHome;
use crate::keys::KeyStore;
use crate::segment::{detail_name, detail_name_for, segment_name, set_aside};
use crate::state::{AnchorState, HeadState, LogState, SegmentState};

pub(crate) struct Writer {
    log_dir: PathBuf,
    state_path: PathBuf,
    state: LogState,
    segment_max_bytes: u64,
    file: Option<File>,
}

impl Writer {
    pub(crate) fn new(home: &RecorderHome, state: LogState, segment_max_bytes: u64) -> Self {
        Self {
            log_dir: home.log_dir(),
            state_path: home.state_path(),
            state,
            segment_max_bytes,
            file: None,
        }
    }

    pub(crate) const fn state(&self) -> &LogState {
        &self.state
    }

    pub(crate) fn save_state(&self) -> Result<(), StoreError> {
        self.state.save(&self.state_path)
    }

    pub(crate) fn append_row(
        &mut self,
        context: &RowContext,
        data: &RowData,
    ) -> Result<i64, StoreError> {
        let canonical = canonical_row(context, data)?;
        let head = self.chain_head()?;
        let (row, _) = append(head.as_ref(), canonical, &AwsLcSha256)?;
        self.write_record(serde_json::to_string(&row)?, row.chain_seq)?;
        self.state.head = Some(HeadState {
            chain_seq: row.chain_seq,
            entry_hash: row.entry_hash,
        });
        Ok(row.chain_seq)
    }

    pub(crate) fn append_detail(&self, chain_seq: i64, detail: &Detail) -> Result<(), StoreError> {
        let segment = self
            .state
            .segment
            .as_ref()
            .ok_or(StoreError::Log("no segment is open"))?;
        let name = detail_name_for(&segment.name)
            .ok_or(StoreError::Log("the open segment has an unexpected name"))?;
        append_detail(&self.log_dir.join(name), chain_seq, detail)
    }

    pub(crate) fn append_anchor(
        &mut self,
        keys: &impl KeyStore,
    ) -> Result<Option<AnchorState>, StoreError> {
        let Some(head) = self.state.head.clone() else {
            return Ok(None);
        };
        if self.state.unanchored_rows() == 0 {
            return Ok(None);
        }
        let record = keys.active()?.ok_or(StoreError::NoActiveKey)?;
        let key = keys.signer(&record)?;
        let previous = self
            .state
            .last_anchor
            .as_ref()
            .map(|anchor| PreviousAnchor {
                id: anchor.id,
                chain_head: anchor.chain_head.clone(),
            });
        let id = previous
            .as_ref()
            .map_or(Some(1), |anchor| anchor.id.checked_add(1));
        let id = id.ok_or(ChainError::SequenceOverflow)?;
        let from_seq = next_seq(self.state.anchored_through())?;
        let range = AnchorRange {
            from_seq,
            to_seq: head.chain_seq,
            chain_head: head.entry_hash,
        };
        let digest = anchor_payload_hash(TABLE, &range, previous.as_ref(), &AwsLcSha256)?;
        let anchor = ChainAnchor {
            id,
            from_seq,
            to_seq: range.to_seq,
            row_count: range.row_count()?,
            chain_head: range.chain_head.clone(),
            prev_anchor_id: previous.as_ref().map(|anchor| anchor.id),
            prev_head: previous.map(|anchor| anchor.chain_head),
            signature: lower_hex(&key.sign(&digest)?),
            signing_key_id: record.key_id,
            sig_alg: record.sig_alg.as_str().to_owned(),
        };
        self.write_record(serde_json::to_string(&anchor)?, next_seq(range.to_seq)?)?;
        self.sync_segment()?;
        let written = AnchorState {
            id,
            to_seq: range.to_seq,
            chain_head: range.chain_head,
        };
        self.state.last_anchor = Some(written.clone());
        Ok(Some(written))
    }

    fn chain_head(&self) -> Result<Option<ChainHead>, StoreError> {
        self.state
            .head
            .as_ref()
            .map(|head| {
                ChainHead::from_hex(head.chain_seq, &head.entry_hash).ok_or(StoreError::Log(
                    "the last row does not hold a SHA-256 value",
                ))
            })
            .transpose()
    }

    fn starts_new_segment(&self) -> bool {
        self.state.segment.as_ref().is_none_or(|segment| {
            segment.len >= self.segment_max_bytes && self.state.unanchored_rows() == 0
        })
    }

    fn write_record(&mut self, line: String, next_row_seq: i64) -> Result<(), StoreError> {
        let mut bytes = line.into_bytes();
        bytes.push(b'\n');
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if self.starts_new_segment() {
            let name = segment_name(next_row_seq);
            let path = self.log_dir.join(&name);
            for stale in [path.clone(), self.log_dir.join(detail_name(next_row_seq))] {
                if fs::symlink_metadata(&stale).is_ok() {
                    set_aside(&stale)?;
                }
            }
            replace_private(&path, &bytes, Durability::Cached)?;
            self.file = None;
            self.state.segment = Some(SegmentState { name, len: length });
            return Ok(());
        }
        let path = self.segment_path()?;
        self.segment_file()?
            .write_all(&bytes)
            .map_err(StoreError::io("append to", &path))?;
        if let Some(segment) = self.state.segment.as_mut() {
            segment.len = segment.len.saturating_add(length);
        }
        Ok(())
    }

    fn segment_path(&self) -> Result<PathBuf, StoreError> {
        let segment = self
            .state
            .segment
            .as_ref()
            .ok_or(StoreError::Log("no segment is open"))?;
        Ok(self.log_dir.join(&segment.name))
    }

    fn segment_file(&mut self) -> Result<&mut File, StoreError> {
        let path = self.segment_path()?;
        match &mut self.file {
            Some(file) => Ok(file),
            vacant => Ok(vacant.insert(open_private_append(&path)?)),
        }
    }

    fn sync_segment(&mut self) -> Result<(), StoreError> {
        let path = self.segment_path()?;
        self.segment_file()?
            .sync_data()
            .map_err(StoreError::io("sync", &path))
    }
}

fn next_seq(chain_seq: i64) -> Result<i64, StoreError> {
    Ok(chain_seq
        .checked_add(1)
        .ok_or(ChainError::SequenceOverflow)?)
}
