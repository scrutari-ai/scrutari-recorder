use std::fs::{self, File, TryLockError};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::StoreError;
use crate::fs::{create_private_new, open_private_append};

const POLL_INTERVAL: Duration = Duration::from_millis(2);

#[derive(Debug)]
pub(crate) struct LogLock {
    _file: File,
}

impl LogLock {
    pub(crate) fn acquire(path: &Path, wait: Duration) -> Result<Self, StoreError> {
        let file = open_private_append(path)?;
        let deadline = Instant::now().checked_add(wait);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(source)) => {
                    return Err(StoreError::io("lock", path)(source));
                }
            }
            if deadline.is_none_or(|deadline| Instant::now() >= deadline) {
                return Err(StoreError::LockTimeout(wait));
            }
            thread::sleep(POLL_INTERVAL);
        }
    }
}

pub(crate) fn leave_marker(missed_dir: &Path) -> Result<(), StoreError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let path = missed_dir.join(format!("{nanos}-{}", std::process::id()));
    create_private_new(&path).map(|_| ())
}

pub(crate) fn pending_markers(missed_dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let mut markers = Vec::new();
    for entry in fs::read_dir(missed_dir).map_err(StoreError::io("list", missed_dir))? {
        markers.push(entry.map_err(StoreError::io("list", missed_dir))?.path());
    }
    Ok(markers)
}

pub(crate) fn clear_markers(markers: &[PathBuf]) -> Result<(), StoreError> {
    for marker in markers {
        fs::remove_file(marker).map_err(StoreError::io("remove", marker))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{LogLock, clear_markers, leave_marker, pending_markers};
    use crate::error::StoreError;
    use crate::testing::TestDir;

    #[test]
    fn a_second_holder_waits_and_then_gives_up() {
        let scratch = TestDir::new();
        let path = scratch.path().join("lock");
        let held = LogLock::acquire(&path, Duration::ZERO).unwrap();
        let wait = Duration::from_millis(20);
        assert!(matches!(
            LogLock::acquire(&path, wait),
            Err(StoreError::LockTimeout(_))
        ));
        drop(held);
        assert!(LogLock::acquire(&path, Duration::ZERO).is_ok());
    }

    #[test]
    fn markers_are_counted_and_cleared() {
        let scratch = TestDir::new();
        leave_marker(scratch.path()).unwrap();
        leave_marker(scratch.path()).unwrap();
        let markers = pending_markers(scratch.path()).unwrap();
        assert_eq!(markers.len(), 2);
        clear_markers(&markers).unwrap();
        assert_eq!(pending_markers(scratch.path()).unwrap().len(), 0);
    }
}
