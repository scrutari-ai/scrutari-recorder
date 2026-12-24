use std::time::Duration;

use recorder_core::content::Detail;
use recorder_core::row::{Agent, Gap, RowContext, RowData, RowKind};

use crate::error::StoreError;
use crate::fs::check_private_dir;
use crate::home::RecorderHome;
use crate::keys::KeyStore;
use crate::lock::{LogLock, clear_markers, leave_marker, pending_markers};
use crate::recovery::recover;
pub use crate::segment::LogRecord;
use crate::segment::{SegmentScan, list_segments, visit_segment};
use crate::state::AnchorState;
use crate::writer::Writer;

pub const EVENTS_NOT_WRITTEN: &str = "events that could not be written";

const DEFAULT_SEGMENT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_ANCHOR_EVERY: u64 = 100;
const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogConfig {
    pub segment_max_bytes: u64,
    pub anchor_every: u64,
    pub lock_wait: Duration,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            anchor_every: DEFAULT_ANCHOR_EVERY,
            lock_wait: DEFAULT_LOCK_WAIT,
        }
    }
}

pub type RecordSink<'a> = dyn FnMut(&[u8], &LogRecord) -> std::io::Result<()> + 'a;

pub fn note_missed_event(home: &RecorderHome) -> Result<(), StoreError> {
    leave_marker(&home.missed_dir())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub context: RowContext,
    pub data: RowData,
    pub detail: Option<Detail>,
}

#[derive(Debug)]
pub enum AnchorOutcome {
    NotDue,
    Written(AnchorState),
    Failed(StoreError),
}

#[derive(Debug)]
pub struct Recorded {
    pub chain_seq: i64,
    pub gap_rows: usize,
    pub anchor: AnchorOutcome,
    pub detail_error: Option<StoreError>,
}

#[derive(Debug)]
pub struct EventLog<'a, K> {
    home: &'a RecorderHome,
    keys: &'a K,
    config: LogConfig,
}

impl<'a, K: KeyStore> EventLog<'a, K> {
    pub const fn new(home: &'a RecorderHome, keys: &'a K, config: LogConfig) -> Self {
        Self { home, keys, config }
    }

    pub fn record(&self, entry: &Entry) -> Result<Recorded, StoreError> {
        let appended = self
            .begin(&entry.context)
            .and_then(|(lock, mut writer, gap_rows)| {
                let chain_seq = writer.append_row(&entry.context, &entry.data)?;
                Ok((lock, writer, gap_rows, chain_seq))
            });
        let (_lock, mut writer, gap_rows, chain_seq) = match appended {
            Ok(parts) => parts,
            Err(error) => {
                let _ = leave_marker(&self.home.missed_dir());
                return Err(error);
            }
        };
        let detail_error = entry
            .detail
            .as_ref()
            .and_then(|detail| writer.append_detail(chain_seq, detail).err());
        let closes_a_range = matches!(
            entry.data.kind(),
            RowKind::SessionStart | RowKind::SessionStop
        );
        let due = closes_a_range || writer.state().unanchored_rows() >= self.config.anchor_every;
        let anchor = if due {
            self.anchor(&mut writer)
        } else {
            AnchorOutcome::NotDue
        };
        writer.save_state()?;
        Ok(Recorded {
            chain_seq,
            gap_rows,
            anchor,
            detail_error,
        })
    }

    pub fn seal(&self, context: &RowContext) -> Result<AnchorOutcome, StoreError> {
        let (_lock, mut writer, _) = self.begin(context)?;
        let anchor = self.anchor(&mut writer);
        writer.save_state()?;
        Ok(anchor)
    }

    pub fn export(
        &self,
        context: &RowContext,
        sink: &mut RecordSink<'_>,
    ) -> Result<(), StoreError> {
        let (_lock, mut writer, _) = self.begin(context)?;
        let anchor = self.anchor(&mut writer);
        writer.save_state()?;
        if let AnchorOutcome::Failed(error) = anchor {
            return Err(error);
        }
        let log_dir = self.home.log_dir();
        for name in list_segments(&log_dir)? {
            let mut scan = SegmentScan::default();
            visit_segment(&log_dir.join(name), &mut scan, &mut |line, record| {
                sink(line, &record).map_err(StoreError::Export)
            })?;
        }
        Ok(())
    }

    fn begin(&self, context: &RowContext) -> Result<(LogLock, Writer, usize), StoreError> {
        check_private_dir(self.home.root())?;
        check_private_dir(&self.home.log_dir())?;
        let lock = LogLock::acquire(&self.home.lock_path(), self.config.lock_wait)?;
        let recovery = recover(&self.home.log_dir(), &self.home.state_path())?;
        let mut writer = Writer::new(self.home, recovery.state, self.config.segment_max_bytes);
        let mut gaps = recovery.gaps;
        let markers = pending_markers(&self.home.missed_dir())?;
        if !markers.is_empty() {
            gaps.push(Gap {
                missed: u64::try_from(markers.len()).unwrap_or(u64::MAX),
                reason: EVENTS_NOT_WRITTEN.to_owned(),
            });
        }
        let recorder_context = RowContext {
            agent: Agent::Recorder,
            ..context.clone()
        };
        for gap in &gaps {
            writer.append_row(&recorder_context, &RowData::Gap(gap.clone()))?;
        }
        clear_markers(&markers)?;
        Ok((lock, writer, gaps.len()))
    }

    fn anchor(&self, writer: &mut Writer) -> AnchorOutcome {
        match writer.append_anchor(self.keys) {
            Ok(Some(anchor)) => AnchorOutcome::Written(anchor),
            Ok(None) => AnchorOutcome::NotDue,
            Err(error) => AnchorOutcome::Failed(error),
        }
    }
}
