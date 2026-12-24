use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use recorder_core::hex::lower_hex;
use recorder_core::row::TranscriptDigest;
use recorder_crypto::digest::sha256_of_reader;
use rustix::fs::{Mode, OFlags, open};

const HOME_PREFIX: &str = "~/";

#[derive(Debug, thiserror::Error)]
pub(crate) enum TranscriptError {
    #[error("transcript path could not be resolved: {0}")]
    Resolve(io::Error),
    #[error("transcript path is a symbolic link")]
    SymbolicLink,
    #[error("transcript is not a regular file")]
    NotAFile,
    #[error("transcript is outside the Claude Code data directory")]
    OutsideDataDir,
    #[error("transcript is larger than hook.max_transcript_bytes")]
    TooLarge,
    #[error("transcript could not be read: {0}")]
    Read(io::Error),
}

pub(crate) fn digest(
    reported: &str,
    data_dir: &Path,
    user_home: Option<&Path>,
    max_bytes: u64,
) -> Result<TranscriptDigest, TranscriptError> {
    let path = expand_home(reported, user_home);
    let file_type = fs::symlink_metadata(&path)
        .map_err(TranscriptError::Resolve)?
        .file_type();
    if file_type.is_symlink() {
        return Err(TranscriptError::SymbolicLink);
    }
    if !file_type.is_file() {
        return Err(TranscriptError::NotAFile);
    }
    let resolved = fs::canonicalize(&path).map_err(TranscriptError::Resolve)?;
    let root = fs::canonicalize(data_dir).map_err(TranscriptError::Resolve)?;
    if !resolved.starts_with(&root) {
        return Err(TranscriptError::OutsideDataDir);
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let descriptor = open(&resolved, flags, Mode::empty())
        .map_err(|errno| TranscriptError::Read(errno.into()))?;
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(TranscriptError::Read)?;
    if !metadata.is_file() {
        return Err(TranscriptError::NotAFile);
    }
    if metadata.len() > max_bytes {
        return Err(TranscriptError::TooLarge);
    }
    let mut limited = file.take(max_bytes.saturating_add(1));
    let (sha256, bytes) = sha256_of_reader(&mut limited).map_err(TranscriptError::Read)?;
    if bytes > max_bytes {
        return Err(TranscriptError::TooLarge);
    }
    Ok(TranscriptDigest {
        sha256: lower_hex(&sha256),
        bytes,
    })
}

fn expand_home(reported: &str, user_home: Option<&Path>) -> PathBuf {
    match (reported.strip_prefix(HOME_PREFIX), user_home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(reported),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::{TranscriptError, digest};
    use crate::testing::TestDir;

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn a_transcript_inside_the_data_directory_is_hashed() {
        let scratch = TestDir::new();
        let data_dir = scratch.path().join(".claude");
        fs::create_dir_all(data_dir.join("projects/p")).unwrap();
        let transcript = data_dir.join("projects/p/session.jsonl");
        fs::write(&transcript, "abc").unwrap();
        let hashed = digest(transcript.to_str().unwrap(), &data_dir, None, 1_000).unwrap();
        assert_eq!((hashed.sha256.as_str(), hashed.bytes), (ABC_SHA256, 3));
        let through_home = digest(
            "~/.claude/projects/p/session.jsonl",
            &data_dir,
            Some(scratch.path()),
            1_000,
        );
        assert_eq!(through_home.unwrap().sha256, ABC_SHA256);
    }

    #[test]
    fn anything_else_is_refused() {
        let scratch = TestDir::new();
        let data_dir = scratch.path().join(".claude");
        fs::create_dir_all(data_dir.join("projects")).unwrap();
        let outside = scratch.path().join("outside.txt");
        fs::write(&outside, "abc").unwrap();
        let inside = data_dir.join("projects/session.jsonl");
        fs::write(&inside, "abcdef").unwrap();
        let link = data_dir.join("projects/link.jsonl");
        symlink(&outside, &link).unwrap();
        let escaping = format!("{}/projects/../../outside.txt", data_dir.display());

        let check = |path: &str, limit| digest(path, &data_dir, None, limit);
        assert!(matches!(
            check(outside.to_str().unwrap(), 1_000),
            Err(TranscriptError::OutsideDataDir)
        ));
        assert!(matches!(
            check(&escaping, 1_000),
            Err(TranscriptError::OutsideDataDir)
        ));
        assert!(matches!(
            check(link.to_str().unwrap(), 1_000),
            Err(TranscriptError::SymbolicLink)
        ));
        assert!(matches!(
            check(data_dir.to_str().unwrap(), 1_000),
            Err(TranscriptError::NotAFile)
        ));
        assert!(matches!(
            check(inside.to_str().unwrap(), 5),
            Err(TranscriptError::TooLarge)
        ));
        assert!(matches!(
            check("/does/not/exist", 1_000),
            Err(TranscriptError::Resolve(_))
        ));
    }
}
