use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use recorder_core::anchor::ChainAnchor;
use recorder_core::chain::ChainRow;
use recorder_core::content::{Content, ContentPolicy};
use recorder_core::hash::Sha256;
use recorder_core::hex::{decode_lower_hex, lower_hex};
use recorder_core::redact::Redactor;
use recorder_core::row::{Agent, Prompt, RowContext, RowData, SessionStart, SessionStop};
use recorder_core::time::Timestamp;
use recorder_crypto::digest::{AwsLcHmacSha256, AwsLcSha256};
use recorder_crypto::key::SigAlg;
use serde_json::Value;

use crate::detail::{DetailRecord, visit_details};
use crate::error::StoreError;
use crate::home::RecorderHome;
use crate::keys::{FileKeyStore, KeyStore};
use crate::lock::{LogLock, pending_markers};
use crate::log::{AnchorOutcome, Entry, EventLog, LogConfig};
use crate::recovery::{INCOMPLETE_RECORD, ROWS_LOST};
use crate::segment::{LogRecord, detail_name, list_segments, read_records};
use crate::state::LogState;
use crate::testing::TestDir;

const LARGE_SEGMENT: u64 = 1 << 30;

struct Fixture {
    _scratch: TestDir,
    home: RecorderHome,
    keys: FileKeyStore,
}

fn fixture() -> Fixture {
    let scratch = TestDir::new();
    let root = scratch.path().join("home").into_os_string();
    let home = RecorderHome::resolve(Some(root), None).unwrap();
    home.prepare().unwrap();
    let keys = FileKeyStore::new(home.keys_dir());
    keys.generate(SigAlg::Ed25519).unwrap();
    Fixture {
        _scratch: scratch,
        home,
        keys,
    }
}

const fn config(anchor_every: u64, segment_max_bytes: u64) -> LogConfig {
    LogConfig {
        segment_max_bytes,
        anchor_every,
        lock_wait: Duration::from_secs(30),
    }
}

fn context(session: &str) -> RowContext {
    RowContext {
        timestamp: Timestamp::from_unix_millis(1_797_688_805_000),
        agent: Agent::ClaudeCode,
        session: session.to_owned(),
        user: "dev".to_owned(),
        host: "mac".to_owned(),
        cwd: "/repo".to_owned(),
    }
}

const FINGERPRINT_KEY: [u8; 32] = [5u8; 32];

fn prompt(session: &str, text: &str) -> Entry {
    let redactor = Redactor::with_default_rules().unwrap();
    let captured = Content::capture(
        text,
        ContentPolicy::default(),
        &redactor,
        &FINGERPRINT_KEY,
        &AwsLcHmacSha256,
    );
    Entry {
        context: context(session),
        data: RowData::Prompt(Prompt {
            content: captured.content,
        }),
        detail: captured.detail,
    }
}

fn session_start(session: &str) -> Entry {
    Entry {
        context: context(session),
        data: RowData::SessionStart(SessionStart::default()),
        detail: None,
    }
}

fn session_stop(session: &str) -> Entry {
    Entry {
        context: context(session),
        data: RowData::SessionStop(SessionStop::default()),
        detail: None,
    }
}

fn kept_details(home: &RecorderHome) -> Vec<DetailRecord> {
    let mut details = Vec::new();
    visit_details(home, &mut |record| details.push(record)).unwrap();
    details
}

struct Chain {
    rows: Vec<ChainRow>,
    anchors: Vec<ChainAnchor>,
    segments: Vec<Vec<LogRecord>>,
}

impl Chain {
    fn row_values(&self) -> Vec<Value> {
        self.rows
            .iter()
            .map(|row| serde_json::from_str(&row.canonical).unwrap())
            .collect()
    }

    fn kinds(&self) -> Vec<String> {
        self.row_values()
            .iter()
            .map(|row| row["kind"].as_str().unwrap().to_owned())
            .collect()
    }

    fn anchor_ends(&self) -> Vec<i64> {
        self.anchors.iter().map(|anchor| anchor.to_seq).collect()
    }
}

fn read_chain(home: &RecorderHome) -> Chain {
    let mut chain = Chain {
        rows: Vec::new(),
        anchors: Vec::new(),
        segments: Vec::new(),
    };
    for name in list_segments(&home.log_dir()).unwrap() {
        let records = read_records(&home.log_dir().join(name));
        for record in &records {
            match record {
                LogRecord::Row(row) => {
                    check_row(chain.rows.last(), row);
                    chain.rows.push(row.clone());
                }
                LogRecord::Anchor(anchor) => {
                    check_anchor(chain.anchors.last(), anchor, chain.rows.last().unwrap());
                    chain.anchors.push(anchor.clone());
                }
            }
        }
        chain.segments.push(records);
    }
    chain
}

fn check_row(previous: Option<&ChainRow>, row: &ChainRow) {
    let (expected_seq, prev_hash, mut message) = match previous {
        None => (1, "00".to_owned(), vec![0u8]),
        Some(previous) => (
            previous.chain_seq.saturating_add(1),
            previous.entry_hash.clone(),
            decode_lower_hex(&previous.entry_hash).unwrap(),
        ),
    };
    message.extend_from_slice(row.canonical.as_bytes());
    assert_eq!(row.chain_seq, expected_seq);
    assert_eq!(row.prev_hash, prev_hash);
    assert_eq!(row.entry_hash, lower_hex(&AwsLcSha256.sha256(&message)));
}

fn check_anchor(previous: Option<&ChainAnchor>, anchor: &ChainAnchor, last_row: &ChainRow) {
    let from_seq = previous.map_or(1, |previous| previous.to_seq.saturating_add(1));
    assert_eq!(
        anchor.id,
        previous.map_or(1, |previous| previous.id.saturating_add(1))
    );
    assert_eq!(anchor.from_seq, from_seq);
    assert_eq!(anchor.to_seq, last_row.chain_seq);
    assert_eq!(
        anchor.row_count,
        anchor.to_seq.saturating_sub(from_seq).saturating_add(1)
    );
    assert_eq!(anchor.chain_head, last_row.entry_hash);
    assert_eq!(anchor.prev_anchor_id, previous.map(|previous| previous.id));
    assert_eq!(
        anchor.prev_head,
        previous.map(|previous| previous.chain_head.clone())
    );
    assert_ne!(anchor.signature, "");
}

fn latest_segment(home: &RecorderHome) -> PathBuf {
    home.log_dir()
        .join(list_segments(&home.log_dir()).unwrap().last().unwrap())
}

#[test]
fn a_session_is_chained_and_anchored_at_both_ends() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    let started = log.record(&session_start("s-1")).unwrap();
    assert!(matches!(started.anchor, AnchorOutcome::Written(_)));
    let asked = log.record(&prompt("s-1", "list the files")).unwrap();
    assert!(matches!(asked.anchor, AnchorOutcome::NotDue));
    assert_eq!(
        log.record(&prompt("s-1", "now deploy")).unwrap().chain_seq,
        3
    );
    log.record(&session_stop("s-1")).unwrap();

    let chain = read_chain(&fixture.home);
    assert_eq!(
        chain.kinds(),
        ["session_start", "prompt", "prompt", "session_stop"]
    );
    assert_eq!(chain.anchor_ends(), [1, 4]);
    assert_eq!(chain.segments.len(), 1);
    let active = fixture.keys.active().unwrap().unwrap();
    assert!(
        chain
            .anchors
            .iter()
            .all(|anchor| anchor.signing_key_id == active.key_id)
    );
    let state = LogState::load(&fixture.home.state_path()).unwrap();
    assert_eq!(state.head_seq(), 4);
    assert_eq!(state.unanchored_rows(), 0);
    assert_eq!(
        fs::metadata(latest_segment(&fixture.home)).unwrap().len(),
        state.segment.unwrap().len
    );
}

#[test]
fn an_anchor_is_written_after_every_set_number_of_rows() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(3, LARGE_SEGMENT));
    for number in 0..7 {
        log.record(&prompt("s-1", &format!("prompt {number}")))
            .unwrap();
    }
    assert_eq!(read_chain(&fixture.home).anchor_ends(), [3, 6]);
    assert!(matches!(
        log.seal(&context("s-1")).unwrap(),
        AnchorOutcome::Written(_)
    ));
    assert!(matches!(
        log.seal(&context("s-1")).unwrap(),
        AnchorOutcome::NotDue
    ));
    assert_eq!(read_chain(&fixture.home).anchor_ends(), [3, 6, 7]);
}

#[test]
fn a_full_segment_is_closed_directly_after_an_anchor() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(2, 700));
    for number in 0..9 {
        log.record(&prompt("s-1", &format!("prompt {number}")))
            .unwrap();
    }
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.rows.len(), 9);
    assert!(chain.segments.len() > 2);
    let names = list_segments(&fixture.home.log_dir()).unwrap();
    for (name, records) in names.iter().zip(&chain.segments) {
        let Some(LogRecord::Row(first)) = records.first() else {
            panic!("a segment must start with a row");
        };
        assert!(name.ends_with(&format!("{:019}.jsonl", first.chain_seq)));
    }
    for records in chain.segments.iter().rev().skip(1) {
        assert!(matches!(records.last(), Some(LogRecord::Anchor(_))));
    }
}

#[test]
fn concurrent_writers_keep_one_chain() {
    const WRITERS: usize = 8;
    const ROWS_EACH: usize = 20;
    let fixture = fixture();
    thread::scope(|scope| {
        for writer in 0..WRITERS {
            let home = &fixture.home;
            let keys = &fixture.keys;
            scope.spawn(move || {
                let log = EventLog::new(home, keys, config(7, 4_096));
                let session = format!("s-{writer}");
                for number in 0..ROWS_EACH {
                    log.record(&prompt(&session, &format!("prompt {number}")))
                        .unwrap();
                }
            });
        }
    });
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.rows.len(), WRITERS.saturating_mul(ROWS_EACH));
    assert!(chain.kinds().iter().all(|kind| kind == "prompt"));
    assert_eq!(chain.anchors.len(), 22);
    assert!(chain.segments.len() > 1);
    assert_eq!(
        pending_markers(&fixture.home.missed_dir()).unwrap().len(),
        0
    );
}

#[test]
fn an_incomplete_record_is_left_behind_and_reported() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&prompt("s-1", "one")).unwrap();
    log.record(&prompt("s-1", "two")).unwrap();
    let torn_segment = latest_segment(&fixture.home);
    let mut file = OpenOptions::new().append(true).open(&torn_segment).unwrap();
    file.write_all(br#"{"record":"chain_row","chain_seq":3,"prev_h"#)
        .unwrap();
    let length_after_crash = fs::metadata(&torn_segment).unwrap().len();

    let recorded = log.record(&prompt("s-1", "three")).unwrap();
    assert_eq!((recorded.chain_seq, recorded.gap_rows), (4, 1));
    assert_eq!(
        fs::metadata(&torn_segment).unwrap().len(),
        length_after_crash
    );
    assert_ne!(latest_segment(&fixture.home), torn_segment);
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.kinds(), ["prompt", "prompt", "gap", "prompt"]);
    let gap = &chain.row_values()[2];
    assert_eq!(gap["agent"], "recorder");
    assert_eq!(gap["data"]["missed"], 1);
    assert_eq!(gap["data"]["reason"], INCOMPLETE_RECORD);
    assert_eq!(log.record(&prompt("s-1", "four")).unwrap().gap_rows, 0);
    assert_eq!(read_chain(&fixture.home).rows.len(), 5);
}

#[test]
fn a_crash_before_the_first_row_of_a_segment_is_reported_once() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&prompt("s-1", "one")).unwrap();
    let torn_segment = latest_segment(&fixture.home);
    let mut file = OpenOptions::new().append(true).open(&torn_segment).unwrap();
    file.write_all(b"{\"record\"").unwrap();
    fs::remove_file(fixture.home.state_path()).unwrap();

    assert_eq!(log.record(&prompt("s-1", "two")).unwrap().gap_rows, 1);
    assert_eq!(log.record(&prompt("s-1", "three")).unwrap().gap_rows, 0);
    assert_eq!(
        read_chain(&fixture.home).kinds(),
        ["prompt", "gap", "prompt", "prompt"]
    );
}

#[test]
fn a_missing_cache_is_rebuilt_without_a_gap() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(2, LARGE_SEGMENT));
    for number in 0..3 {
        log.record(&prompt("s-1", &format!("prompt {number}")))
            .unwrap();
    }
    let before = LogState::load(&fixture.home.state_path()).unwrap();
    fs::remove_file(fixture.home.state_path()).unwrap();
    let recorded = log
        .record(&prompt("s-1", "after the cache was lost"))
        .unwrap();
    assert_eq!((recorded.chain_seq, recorded.gap_rows), (4, 0));
    assert_eq!(read_chain(&fixture.home).anchor_ends(), [2, 4]);
    assert_eq!(before.last_anchor.unwrap().to_seq, 2);
}

#[test]
fn rows_lost_after_a_crash_are_reported() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    for number in 0..3 {
        log.record(&prompt("s-1", &format!("prompt {number}")))
            .unwrap();
    }
    let segment = latest_segment(&fixture.home);
    let contents = fs::read(&segment).unwrap();
    let first_line_end = contents.iter().position(|byte| *byte == b'\n').unwrap();
    let kept = u64::try_from(first_line_end).unwrap().saturating_add(1);
    OpenOptions::new()
        .write(true)
        .open(&segment)
        .unwrap()
        .set_len(kept)
        .unwrap();

    let recorded = log.record(&prompt("s-1", "after the crash")).unwrap();
    assert_eq!((recorded.chain_seq, recorded.gap_rows), (3, 1));
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.kinds(), ["prompt", "gap", "prompt"]);
    assert_eq!(chain.row_values()[1]["data"]["missed"], 2);
    assert_eq!(chain.row_values()[1]["data"]["reason"], ROWS_LOST);
}

#[test]
fn a_busy_lock_leaves_a_marker_that_the_next_writer_reports() {
    let fixture = fixture();
    let patient = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    let hurried = EventLog::new(
        &fixture.home,
        &fixture.keys,
        LogConfig {
            lock_wait: Duration::from_millis(20),
            ..config(100, LARGE_SEGMENT)
        },
    );
    patient.record(&prompt("s-1", "one")).unwrap();
    let held = LogLock::acquire(&fixture.home.lock_path(), Duration::ZERO).unwrap();
    for _ in 0..2 {
        let refused = hurried.record(&prompt("s-1", "lost"));
        assert!(matches!(refused, Err(StoreError::LockTimeout(_))));
    }
    drop(held);
    assert_eq!(
        pending_markers(&fixture.home.missed_dir()).unwrap().len(),
        2
    );

    let recorded = patient.record(&prompt("s-1", "two")).unwrap();
    assert_eq!((recorded.chain_seq, recorded.gap_rows), (3, 1));
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.kinds(), ["prompt", "gap", "prompt"]);
    assert_eq!(chain.row_values()[1]["data"]["missed"], 2);
    assert_eq!(
        pending_markers(&fixture.home.missed_dir()).unwrap().len(),
        0
    );
}

#[test]
fn rows_are_still_written_when_the_key_cannot_be_used() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    let key_id = fixture.keys.active().unwrap().unwrap().key_id;
    let private_key = fixture.home.keys_dir().join(format!("{key_id}.pk8"));
    fs::set_permissions(&private_key, fs::Permissions::from_mode(0o644)).unwrap();

    let started = log.record(&session_start("s-1")).unwrap();
    assert!(matches!(
        started.anchor,
        AnchorOutcome::Failed(StoreError::Unsafe { .. })
    ));
    log.record(&prompt("s-1", "one")).unwrap();
    assert_eq!(read_chain(&fixture.home).anchors.len(), 0);

    fs::set_permissions(&private_key, fs::Permissions::from_mode(0o600)).unwrap();
    let stopped = log.record(&session_stop("s-1")).unwrap();
    assert!(matches!(stopped.anchor, AnchorOutcome::Written(_)));
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.anchor_ends(), [3]);
    assert_eq!(chain.anchors[0].from_seq, 1);
}

#[test]
fn a_log_directory_open_to_others_is_refused() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    fs::set_permissions(fixture.home.log_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        log.record(&prompt("s-1", "one")),
        Err(StoreError::Unsafe { .. })
    ));
    assert_eq!(list_segments(&fixture.home.log_dir()).unwrap().len(), 0);
}

#[test]
fn recorded_text_is_kept_beside_the_segment_and_never_in_it() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&session_start("s-1")).unwrap();
    let asked = log.record(&prompt("s-1", "list the files")).unwrap();
    assert!(asked.detail_error.is_none());
    log.record(&prompt("s-1", "now deploy")).unwrap();

    let segment = fs::read_to_string(latest_segment(&fixture.home)).unwrap();
    assert!(!segment.contains("list the files"));
    assert!(!segment.contains("now deploy"));
    assert!(!segment.contains(&lower_hex(&FINGERPRINT_KEY)));

    let details = kept_details(&fixture.home);
    assert_eq!(
        details
            .iter()
            .map(|record| (record.chain_seq, record.text.as_str()))
            .collect::<Vec<_>>(),
        [(2, "list the files"), (3, "now deploy")]
    );
    let detail_path = fixture.home.log_dir().join(detail_name(1));
    assert_eq!(
        fs::metadata(detail_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let chain = read_chain(&fixture.home);
    let rows = chain.row_values();
    for record in &details {
        let row = &rows[usize::try_from(record.chain_seq).unwrap() - 1];
        let content: Content = Content {
            hmac_sha256: row["data"]["content"]["hmac_sha256"]
                .as_str()
                .unwrap()
                .to_owned(),
            bytes: row["data"]["content"]["bytes"].as_u64().unwrap(),
            redactions: 0,
        };
        assert!(content.matches(&record.detail().unwrap(), &AwsLcHmacSha256));
    }
}

#[test]
fn a_row_is_still_written_when_its_text_cannot_be_kept() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&session_start("s-1")).unwrap();
    fs::create_dir(fixture.home.log_dir().join(detail_name(1))).unwrap();
    let recorded = log.record(&prompt("s-1", "list the files")).unwrap();
    assert_eq!(recorded.chain_seq, 2);
    assert!(recorded.detail_error.is_some());
    assert_eq!(
        read_chain(&fixture.home).kinds(),
        ["session_start", "prompt"]
    );
    let markers = pending_markers(&fixture.home.missed_dir()).unwrap();
    assert_eq!(markers.len(), 0);
}

#[test]
fn a_segment_swapped_for_a_symbolic_link_is_refused() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&prompt("s-1", "one")).unwrap();
    let segment = latest_segment(&fixture.home);
    let moved = fixture.home.root().join("elsewhere.jsonl");
    fs::rename(&segment, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &segment).unwrap();
    assert!(matches!(
        log.record(&prompt("s-1", "two")),
        Err(StoreError::Unsafe { .. })
    ));
    assert_eq!(read_records(&moved).len(), 1);
}

#[test]
fn an_export_signs_what_is_left_and_yields_every_record_in_order() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(2, 700));
    for number in 0..5 {
        log.record(&prompt("s-1", &format!("prompt {number}")))
            .unwrap();
    }
    let mut lines = Vec::new();
    let mut kinds = Vec::new();
    log.export(&context("export"), &mut |line, record| {
        lines.push(line.to_vec());
        kinds.push(matches!(record, LogRecord::Row(_)));
        Ok(())
    })
    .unwrap();
    assert_eq!(kinds, [true, true, false, true, true, false, true, false]);
    assert!(lines.iter().all(|line| line.ends_with(b"\n")));
    let chain = read_chain(&fixture.home);
    assert_eq!(chain.anchor_ends(), [2, 4, 5]);
    assert_eq!(
        lines.len(),
        chain.rows.len().saturating_add(chain.anchors.len())
    );

    let refused = log.export(&context("export"), &mut |_, _| {
        Err(std::io::Error::other("disk full"))
    });
    assert!(matches!(refused, Err(StoreError::Export(_))));
}

#[test]
fn an_export_fails_when_the_last_rows_cannot_be_signed() {
    let fixture = fixture();
    let log = EventLog::new(&fixture.home, &fixture.keys, config(100, LARGE_SEGMENT));
    log.record(&prompt("s-1", "one")).unwrap();
    let key_id = fixture.keys.active().unwrap().unwrap().key_id;
    let private_key = fixture.home.keys_dir().join(format!("{key_id}.pk8"));
    fs::set_permissions(&private_key, fs::Permissions::from_mode(0o644)).unwrap();
    let mut seen = 0;
    let refused = log.export(&context("export"), &mut |_, _| {
        seen += 1;
        Ok(())
    });
    assert!(matches!(refused, Err(StoreError::Unsafe { .. })));
    assert_eq!(seen, 0);
}
