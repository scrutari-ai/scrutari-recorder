use std::fs::{self, DirBuilder, File, Metadata};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::error::StoreError;

const PRIVATE_DIR_MODE: u32 = 0o700;
const GROUP_AND_OTHER_BITS: u32 = 0o077;
const TEMPORARY_SUFFIX: &str = ".tmp";

pub(crate) fn create_private_dir(path: &Path) -> Result<(), StoreError> {
    DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(path)
        .map_err(StoreError::io("create directory", path))?;
    check_private_dir(path)
}

pub(crate) fn check_private_dir(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(StoreError::io("inspect", path))?;
    if !metadata.file_type().is_dir() {
        return Err(StoreError::unsafe_path(path, "it is not a directory"));
    }
    check_owner_and_mode(path, &metadata)
}

fn check_owner_and_mode(path: &Path, metadata: &Metadata) -> Result<(), StoreError> {
    if metadata.uid() != geteuid().as_raw() {
        return Err(StoreError::unsafe_path(path, "it belongs to another user"));
    }
    if metadata.mode() & GROUP_AND_OTHER_BITS != 0 {
        return Err(StoreError::unsafe_path(
            path,
            "group or others have access to it",
        ));
    }
    Ok(())
}

fn open_checked(path: &Path, flags: OFlags, action: &'static str) -> Result<File, StoreError> {
    let descriptor = open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|errno| {
        if errno == Errno::LOOP {
            StoreError::unsafe_path(path, "it is a symbolic link")
        } else {
            StoreError::io(action, path)(errno.into())
        }
    })?;
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(StoreError::io("inspect", path))?;
    if !metadata.file_type().is_file() {
        return Err(StoreError::unsafe_path(path, "it is not a regular file"));
    }
    check_owner_and_mode(path, &metadata)?;
    Ok(file)
}

pub(crate) fn open_private_read(path: &Path) -> Result<File, StoreError> {
    open_checked(path, OFlags::RDONLY, "open")
}

pub(crate) fn open_private_append(path: &Path) -> Result<File, StoreError> {
    open_checked(
        path,
        OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE,
        "open for append",
    )
}

pub(crate) fn create_private_new(path: &Path) -> Result<File, StoreError> {
    open_checked(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
        "create",
    )
}

pub(crate) fn read_private(path: &Path) -> Result<Vec<u8>, StoreError> {
    let mut contents = Vec::new();
    open_private_read(path)?
        .read_to_end(&mut contents)
        .map_err(StoreError::io("read", path))?;
    Ok(contents)
}

pub(crate) fn read_private_if_present(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    match read_private(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn write_private_new(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    let mut file = create_private_new(path)?;
    file.write_all(contents)
        .map_err(StoreError::io("write", path))?;
    file.sync_all().map_err(StoreError::io("sync", path))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
    Synced,
    Cached,
}

pub(crate) fn replace_private(
    path: &Path,
    contents: &[u8],
    durability: Durability,
) -> Result<(), StoreError> {
    let mut temporary_name = path.as_os_str().to_owned();
    temporary_name.push(TEMPORARY_SUFFIX);
    let temporary = PathBuf::from(temporary_name);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::io("remove", &temporary)(error)),
    }
    let mut file = create_private_new(&temporary)?;
    file.write_all(contents)
        .map_err(StoreError::io("write", &temporary))?;
    if durability == Durability::Synced {
        file.sync_all()
            .map_err(StoreError::io("sync", &temporary))?;
    }
    fs::rename(&temporary, path).map_err(StoreError::io("replace", path))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{
        Durability, check_private_dir, create_private_dir, open_private_append, read_private,
        read_private_if_present, replace_private, write_private_new,
    };
    use crate::error::StoreError;
    use crate::testing::TestDir;

    #[test]
    fn created_directories_and_files_are_private() {
        let scratch = TestDir::new();
        let nested = scratch.path().join("a/b");
        create_private_dir(&nested).unwrap();
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let file = nested.join("file");
        write_private_new(&file, b"one").unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_private(&file).unwrap(), b"one");
    }

    #[test]
    fn a_directory_open_to_others_is_refused() {
        let scratch = TestDir::new();
        let open_dir = scratch.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            check_private_dir(&open_dir),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn a_file_open_to_others_is_refused() {
        let scratch = TestDir::new();
        let file = scratch.path().join("file");
        write_private_new(&file, b"one").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            read_private(&file),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(
            open_private_append(&file),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn a_symbolic_link_is_refused() {
        let scratch = TestDir::new();
        let target = scratch.path().join("target");
        let link = scratch.path().join("link");
        write_private_new(&target, b"one").unwrap();
        symlink(&target, &link).unwrap();
        assert!(matches!(
            read_private(&link),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(
            open_private_append(&link),
            Err(StoreError::Unsafe { .. })
        ));
        assert!(matches!(
            check_private_dir(&link),
            Err(StoreError::Unsafe { .. })
        ));
    }

    #[test]
    fn an_existing_file_is_never_overwritten_by_create() {
        let scratch = TestDir::new();
        let file = scratch.path().join("file");
        write_private_new(&file, b"one").unwrap();
        assert!(matches!(
            write_private_new(&file, b"two"),
            Err(StoreError::Io { .. })
        ));
        assert_eq!(read_private(&file).unwrap(), b"one");
    }

    #[test]
    fn replace_swaps_the_whole_file_and_survives_a_stale_temporary() {
        let scratch = TestDir::new();
        let file = scratch.path().join("file");
        assert!(read_private_if_present(&file).unwrap().is_none());
        replace_private(&file, b"one", Durability::Synced).unwrap();
        write_private_new(&scratch.path().join("file.tmp"), b"stale").unwrap();
        replace_private(&file, b"two", Durability::Cached).unwrap();
        assert_eq!(read_private_if_present(&file).unwrap().unwrap(), b"two");
        assert!(!scratch.path().join("file.tmp").exists());
    }
}
