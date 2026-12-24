use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use recorder_core::content::Detail;
use recorder_core::hash::FingerprintKey;
use recorder_core::hex::{decode_lower_hex, lower_hex};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::fs::{open_private_append, open_private_read};
use crate::home::RecorderHome;
use crate::segment::list_details;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailRecord {
    pub chain_seq: i64,
    pub key: String,
    pub text: String,
}

impl DetailRecord {
    pub fn detail(&self) -> Option<Detail> {
        let key = FingerprintKey::try_from(decode_lower_hex(&self.key)?.as_slice()).ok()?;
        Some(Detail {
            key,
            text: self.text.clone(),
        })
    }
}

pub(crate) fn append_detail(
    path: &Path,
    chain_seq: i64,
    detail: &Detail,
) -> Result<(), StoreError> {
    let record = DetailRecord {
        chain_seq,
        key: lower_hex(&detail.key),
        text: detail.text.clone(),
    };
    let mut line = serde_json::to_vec(&record)?;
    line.push(b'\n');
    open_private_append(path)?
        .write_all(&line)
        .map_err(StoreError::io("append to", path))
}

pub fn visit_details(
    home: &RecorderHome,
    visit: &mut dyn FnMut(DetailRecord),
) -> Result<(), StoreError> {
    let log_dir = home.log_dir();
    if !log_dir.is_dir() {
        return Ok(());
    }
    for name in list_details(&log_dir)? {
        let path = log_dir.join(name);
        for line in BufReader::new(open_private_read(&path)?).split(b'\n') {
            let line = line.map_err(StoreError::io("read", &path))?;
            if let Ok(record) = serde_json::from_slice::<DetailRecord>(&line) {
                visit(record);
            }
        }
    }
    Ok(())
}
