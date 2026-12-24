use std::io::Write;

use crate::error::StoreError;
use crate::fs::{Durability, open_private_append, read_private_if_present, replace_private};
use crate::home::RecorderHome;

const MAX_ERROR_LOG_BYTES: u64 = 1024 * 1024;

pub fn append_error(home: &RecorderHome, timestamp: &str, message: &str) -> Result<(), StoreError> {
    let path = home.errors_log_path();
    let line = format!("{timestamp} {}\n", message.replace(['\n', '\r'], " "));
    let mut file = open_private_append(&path)?;
    let length = file
        .metadata()
        .map_err(StoreError::io("inspect", &path))?
        .len();
    if length > MAX_ERROR_LOG_BYTES {
        drop(file);
        return replace_private(&path, line.as_bytes(), Durability::Cached);
    }
    file.write_all(line.as_bytes())
        .map_err(StoreError::io("append to", &path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedError {
    pub timestamp: String,
    pub message: String,
}

pub fn read_errors(home: &RecorderHome) -> Result<Vec<LoggedError>, StoreError> {
    let Some(contents) = read_private_if_present(&home.errors_log_path())? else {
        return Ok(Vec::new());
    };
    let text = String::from_utf8_lossy(&contents);
    Ok(text
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(timestamp, message)| LoggedError {
            timestamp: timestamp.to_owned(),
            message: message.to_owned(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{MAX_ERROR_LOG_BYTES, append_error, read_errors};
    use crate::home::RecorderHome;
    use crate::testing::TestDir;

    #[test]
    fn errors_are_appended_one_per_line_and_the_file_starts_again_when_full() {
        let scratch = TestDir::new();
        let root = scratch.path().join("home").into_os_string();
        let home = RecorderHome::resolve(Some(root), None).unwrap();
        home.prepare().unwrap();
        append_error(&home, "2026-12-19T15:00:00.000Z", "first\nproblem").unwrap();
        append_error(&home, "2026-12-19T15:00:01.000Z", "second").unwrap();
        let path = home.errors_log_path();
        let logged = read_errors(&home).unwrap();
        assert_eq!(logged.len(), 2);
        assert_eq!(logged[1].timestamp, "2026-12-19T15:00:01.000Z");
        assert_eq!(logged[0].message, "first problem");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "2026-12-19T15:00:00.000Z first problem\n2026-12-19T15:00:01.000Z second\n"
        );
        let filler = usize::try_from(MAX_ERROR_LOG_BYTES)
            .unwrap()
            .saturating_add(1);
        fs::write(&path, vec![b'x'; filler]).unwrap();
        append_error(&home, "2026-12-19T15:00:02.000Z", "third").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "2026-12-19T15:00:02.000Z third\n"
        );
    }
}
