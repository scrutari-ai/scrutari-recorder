use std::fs;
use std::path::Path;

use recorder_core::row::Gap;

use crate::error::StoreError;
use crate::segment::{list_segments, scan_segment};
use crate::state::{AnchorState, HeadState, LogState, SegmentState};

pub(crate) const INCOMPLETE_RECORD: &str = "incomplete record at the end of a log segment";
pub(crate) const ROWS_LOST: &str = "rows missing from the log after a crash";

#[derive(Debug)]
pub(crate) struct Recovery {
    pub(crate) state: LogState,
    pub(crate) gaps: Vec<Gap>,
}

pub(crate) fn recover(log_dir: &Path, state_path: &Path) -> Result<Recovery, StoreError> {
    let segments = list_segments(log_dir)?;
    let cached = LogState::load(state_path);
    if let Some(cached) = &cached
        && cache_matches_disk(cached, &segments, log_dir)
    {
        return Ok(Recovery {
            state: cached.clone(),
            gaps: Vec::new(),
        });
    }
    rebuild(log_dir, &segments, cached.as_ref())
}

fn cache_matches_disk(cached: &LogState, segments: &[String], log_dir: &Path) -> bool {
    match (&cached.segment, segments.last()) {
        (None, None) => cached.head.is_none(),
        (Some(segment), Some(latest)) => {
            segment.name == *latest
                && fs::symlink_metadata(log_dir.join(latest))
                    .is_ok_and(|metadata| metadata.is_file() && metadata.len() == segment.len)
        }
        _ => false,
    }
}

fn rebuild(
    log_dir: &Path,
    segments: &[String],
    cached: Option<&LogState>,
) -> Result<Recovery, StoreError> {
    let mut state = LogState::default();
    let mut incomplete_record = false;
    let mut latest_is_usable = None;
    for name in segments.iter().rev() {
        let scan = scan_segment(&log_dir.join(name))?;
        if latest_is_usable.is_none() {
            let usable = !scan.has_ignored_bytes() && scan.records > 0;
            latest_is_usable = Some(usable);
            if usable {
                state.segment = Some(SegmentState {
                    name: name.clone(),
                    len: scan.file_len,
                });
            }
        }
        if state.head.is_none() {
            incomplete_record |= scan.has_ignored_bytes();
            state.head = scan.last_row.map(|row| HeadState {
                chain_seq: row.chain_seq,
                entry_hash: row.entry_hash,
            });
        }
        if state.last_anchor.is_none() {
            state.last_anchor = scan.last_anchor.map(|anchor| AnchorState {
                id: anchor.id,
                to_seq: anchor.to_seq,
                chain_head: anchor.chain_head,
            });
        }
        if state.head.is_some() && state.last_anchor.is_some() {
            break;
        }
    }
    let cached_seq = cached.map_or(0, LogState::head_seq);
    let lost = u64::try_from(cached_seq.saturating_sub(state.head_seq())).unwrap_or(0);
    let mut gaps = Vec::new();
    if incomplete_record {
        gaps.push(Gap {
            missed: lost.max(1),
            reason: INCOMPLETE_RECORD.to_owned(),
        });
    } else if lost > 0 {
        gaps.push(Gap {
            missed: lost,
            reason: ROWS_LOST.to_owned(),
        });
    }
    Ok(Recovery { state, gaps })
}
