use std::fs;

use recorder_core::chain::ChainRow;

use crate::error::StoreError;
use crate::home::RecorderHome;
use crate::lock::pending_markers;
use crate::recovery::recover;
use crate::segment::{LogRecord, SegmentScan, list_segments, scan_segment, visit_segment};
use crate::state::LogState;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogSummary {
    pub state: LogState,
    pub last_row: Option<ChainRow>,
    pub segments: usize,
    pub missed_events: usize,
    pub error_log_bytes: u64,
}

pub fn summarize(home: &RecorderHome) -> Result<LogSummary, StoreError> {
    let log_dir = home.log_dir();
    if !log_dir.is_dir() {
        return Ok(LogSummary::default());
    }
    let missed_events = match pending_markers(&home.missed_dir()) {
        Ok(markers) => markers.len(),
        Err(error) if error.is_not_found() => 0,
        Err(error) => return Err(error),
    };
    let state = recover(&log_dir, &home.state_path())?.state;
    let last_row = match &state.segment {
        Some(segment) => scan_segment(&log_dir.join(&segment.name))?.last_row,
        None => None,
    };
    Ok(LogSummary {
        state,
        last_row,
        segments: list_segments(&log_dir)?.len(),
        missed_events,
        error_log_bytes: fs::metadata(home.errors_log_path()).map_or(0, |metadata| metadata.len()),
    })
}

pub fn visit_records(
    home: &RecorderHome,
    visit: &mut dyn FnMut(LogRecord),
) -> Result<(), StoreError> {
    let log_dir = home.log_dir();
    if !log_dir.is_dir() {
        return Ok(());
    }
    for name in list_segments(&log_dir)? {
        let mut scan = SegmentScan::default();
        visit_segment(&log_dir.join(name), &mut scan, &mut |_, record| {
            visit(record);
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use recorder_core::row::{Agent, RowContext, RowData, SessionStart};
    use recorder_core::time::Timestamp;
    use recorder_crypto::key::SigAlg;

    use super::{LogSummary, summarize};
    use crate::home::RecorderHome;
    use crate::keys::{FileKeyStore, KeyStore};
    use crate::log::{Entry, EventLog, LogConfig, note_missed_event};
    use crate::testing::TestDir;

    #[test]
    fn a_summary_reads_the_log_without_changing_it() {
        let scratch = TestDir::new();
        let root = scratch.path().join("home").into_os_string();
        let home = RecorderHome::resolve(Some(root), None).unwrap();
        assert_eq!(summarize(&home).unwrap(), LogSummary::default());
        home.prepare().unwrap();
        let keys = FileKeyStore::new(home.keys_dir());
        keys.generate(SigAlg::Ed25519).unwrap();
        let context = RowContext {
            timestamp: Timestamp::from_unix_millis(1_797_688_805_000),
            agent: Agent::ClaudeCode,
            session: "s-1".to_owned(),
            user: "dev".to_owned(),
            host: "mac".to_owned(),
            cwd: "/repo".to_owned(),
        };
        let entry = Entry {
            context,
            data: RowData::SessionStart(SessionStart::default()),
            detail: None,
        };
        EventLog::new(&home, &keys, LogConfig::default())
            .record(&entry)
            .unwrap();
        note_missed_event(&home).unwrap();

        let summary = summarize(&home).unwrap();
        assert_eq!(summary.state.head_seq(), 1);
        assert_eq!(summary.last_row.as_ref().map(|row| row.chain_seq), Some(1));
        assert_eq!(summary.state.unanchored_rows(), 0);
        assert_eq!((summary.segments, summary.missed_events), (1, 1));
        assert_eq!(summarize(&home).unwrap(), summary);
    }
}
