use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use recorder_core::anchor::ChainAnchor;
use recorder_core::chain::{ChainRow, FIRST_CHAIN_SEQ};
use serde::Deserialize;

use crate::error::StoreError;
use crate::fs::open_private_read;

const PREFIX: &str = "segment-";
const DETAIL_PREFIX: &str = "detail-";
const SUFFIX: &str = ".jsonl";
const SET_ASIDE_PREFIX: &str = "torn-";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "record")]
pub enum LogRecord {
    #[serde(rename = "chain_row")]
    Row(ChainRow),
    #[serde(rename = "chain_anchor")]
    Anchor(ChainAnchor),
}

pub(crate) type RecordVisitor<'a> = dyn FnMut(&[u8], LogRecord) -> Result<(), StoreError> + 'a;

fn numbered_name(prefix: &str, first_seq: i64) -> String {
    format!("{prefix}{first_seq:019}{SUFFIX}")
}

pub(crate) fn segment_name(first_seq: i64) -> String {
    numbered_name(PREFIX, first_seq)
}

pub(crate) fn detail_name(first_seq: i64) -> String {
    numbered_name(DETAIL_PREFIX, first_seq)
}

pub(crate) fn detail_name_for(segment: &str) -> Option<String> {
    first_seq_of(PREFIX, segment).map(detail_name)
}

fn first_seq_of(prefix: &str, name: &str) -> Option<i64> {
    let digits = name.strip_prefix(prefix)?.strip_suffix(SUFFIX)?;
    let first_seq: i64 = digits.parse().ok()?;
    (first_seq >= FIRST_CHAIN_SEQ && numbered_name(prefix, first_seq) == name).then_some(first_seq)
}

fn list_numbered(log_dir: &Path, prefix: &str) -> Result<Vec<String>, StoreError> {
    let mut found = Vec::new();
    for entry in fs::read_dir(log_dir).map_err(StoreError::io("list", log_dir))? {
        let name = entry.map_err(StoreError::io("list", log_dir))?.file_name();
        if let Some(name) = name.to_str()
            && let Some(first_seq) = first_seq_of(prefix, name)
        {
            found.push((first_seq, name.to_owned()));
        }
    }
    found.sort();
    Ok(found.into_iter().map(|(_, name)| name).collect())
}

pub(crate) fn list_segments(log_dir: &Path) -> Result<Vec<String>, StoreError> {
    list_numbered(log_dir, PREFIX)
}

pub(crate) fn list_details(log_dir: &Path) -> Result<Vec<String>, StoreError> {
    list_numbered(log_dir, DETAIL_PREFIX)
}

#[derive(Debug, Default)]
pub(crate) struct SegmentScan {
    pub(crate) last_row: Option<ChainRow>,
    pub(crate) last_anchor: Option<ChainAnchor>,
    pub(crate) records: u64,
    pub(crate) valid_len: u64,
    pub(crate) file_len: u64,
}

impl SegmentScan {
    pub(crate) const fn has_ignored_bytes(&self) -> bool {
        self.valid_len < self.file_len
    }
}

pub(crate) fn scan_segment(path: &Path) -> Result<SegmentScan, StoreError> {
    let mut scan = SegmentScan::default();
    let mut last_row = None;
    let mut last_anchor = None;
    visit_segment(path, &mut scan, &mut |_, record| {
        match record {
            LogRecord::Row(row) => last_row = Some(row),
            LogRecord::Anchor(anchor) => last_anchor = Some(anchor),
        }
        Ok(())
    })?;
    scan.last_row = last_row;
    scan.last_anchor = last_anchor;
    Ok(scan)
}

pub(crate) fn visit_segment(
    path: &Path,
    scan: &mut SegmentScan,
    visit: &mut RecordVisitor<'_>,
) -> Result<(), StoreError> {
    let file = open_private_read(path)?;
    scan.file_len = file
        .metadata()
        .map_err(StoreError::io("inspect", path))?
        .len();
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(StoreError::io("read", path))?;
        if line.last() != Some(&b'\n') {
            return Ok(());
        }
        let Ok(record) = serde_json::from_slice::<LogRecord>(&line) else {
            return Ok(());
        };
        visit(&line, record)?;
        scan.records = scan.records.saturating_add(1);
        scan.valid_len = scan
            .valid_len
            .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
}

pub(crate) fn set_aside(path: &Path) -> Result<(), StoreError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let mut name = OsString::from(SET_ASIDE_PREFIX);
    if let Some(original) = path.file_name() {
        name.push(original);
    }
    name.push(format!(".{nanos}"));
    fs::rename(path, path.with_file_name(name)).map_err(StoreError::io("set aside", path))
}

#[cfg(test)]
pub(crate) fn read_records(path: &Path) -> Vec<LogRecord> {
    let mut records = Vec::new();
    let mut scan = SegmentScan::default();
    visit_segment(path, &mut scan, &mut |_, record| {
        records.push(record);
        Ok(())
    })
    .unwrap();
    records
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{list_segments, scan_segment, segment_name, set_aside};
    use crate::fs::write_private_new;
    use crate::testing::TestDir;

    const ROW: &str = r#"{"record":"chain_row","chain_seq":1,"prev_hash":"00","entry_hash":"aa","canonical":"{}"}"#;
    const ANCHOR: &str = r#"{"record":"chain_anchor","id":1,"from_seq":1,"to_seq":1,"row_count":1,"chain_head":"aa","signature":"00","signing_key_id":"0011223344556677","sig_alg":"ed25519"}"#;

    #[test]
    fn names_sort_by_first_sequence_number_and_strays_are_skipped() {
        let scratch = TestDir::new();
        for name in [
            segment_name(120),
            segment_name(3),
            "segment-7.jsonl".to_owned(),
        ] {
            write_private_new(&scratch.path().join(name), b"").unwrap();
        }
        write_private_new(&scratch.path().join("state.json"), b"{}").unwrap();
        assert_eq!(
            list_segments(scratch.path()).unwrap(),
            [
                "segment-0000000000000000003.jsonl",
                "segment-0000000000000000120.jsonl"
            ]
        );
    }

    #[test]
    fn a_scan_keeps_the_last_row_and_anchor() {
        let scratch = TestDir::new();
        let path = scratch.path().join(segment_name(1));
        write_private_new(&path, format!("{ROW}\n{ANCHOR}\n").as_bytes()).unwrap();
        let scan = scan_segment(&path).unwrap();
        assert_eq!(scan.records, 2);
        assert_eq!(scan.last_row.unwrap().chain_seq, 1);
        assert_eq!(scan.last_anchor.unwrap().id, 1);
        assert_eq!(scan.valid_len, scan.file_len);
    }

    #[test]
    fn bytes_after_the_last_complete_record_are_ignored() {
        let scratch = TestDir::new();
        let cut = ROW.get(..40).unwrap();
        for (name, tail) in [(2, cut.to_owned()), (3, format!("{cut}\n{ROW}\n"))] {
            let path = scratch.path().join(segment_name(name));
            write_private_new(&path, format!("{ROW}\n{tail}").as_bytes()).unwrap();
            let scan = scan_segment(&path).unwrap();
            assert_eq!(scan.records, 1);
            assert!(scan.has_ignored_bytes());
            assert_eq!(
                usize::try_from(scan.valid_len).unwrap(),
                ROW.len().saturating_add(1)
            );
        }
    }

    #[test]
    fn a_file_set_aside_keeps_its_bytes_under_another_name() {
        let scratch = TestDir::new();
        let path = scratch.path().join(segment_name(1));
        write_private_new(&path, b"partial").unwrap();
        set_aside(&path).unwrap();
        assert_eq!(list_segments(scratch.path()).unwrap().len(), 0);
        let kept: Vec<_> = fs::read_dir(scratch.path())
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect();
        assert_eq!(kept.len(), 1);
        assert!(
            kept[0]
                .file_name()
                .to_str()
                .unwrap()
                .starts_with("torn-segment-")
        );
        assert_eq!(fs::read(kept[0].path()).unwrap(), b"partial");
    }
}
