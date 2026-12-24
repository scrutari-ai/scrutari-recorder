use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use recorder_store::detail::{DetailRecord, visit_details};
use recorder_store::home::RecorderHome;
use serde_json::Value;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub(crate) fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "scrutari-recorder-cli-test-{}-{nanos}-{id}",
            std::process::id()
        );
        let path = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn home(&self) -> RecorderHome {
        RecorderHome::resolve(Some(self.path.join("recorder-home").into_os_string()), None).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn recorded_rows(home: &RecorderHome) -> Vec<Value> {
    let mut names: Vec<PathBuf> = fs::read_dir(home.log_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let is_segment = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("segment-"));
            is_segment
                && path
                    .extension()
                    .is_some_and(|extension| extension == "jsonl")
        })
        .collect();
    names.sort();
    let mut rows = Vec::new();
    for name in names {
        for line in fs::read_to_string(name).unwrap().lines() {
            let record: Value = serde_json::from_str(line).unwrap();
            if record["record"] == "chain_row" {
                rows.push(serde_json::from_str(record["canonical"].as_str().unwrap()).unwrap());
            }
        }
    }
    rows
}

pub(crate) fn kept_details(home: &RecorderHome) -> Vec<DetailRecord> {
    let mut details = Vec::new();
    visit_details(home, &mut |record| details.push(record)).unwrap();
    details
}
