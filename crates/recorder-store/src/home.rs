use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::StoreError;
use crate::fs::create_private_dir;

pub const HOME_OVERRIDE_VARIABLE: &str = "SCRUTARI_RECORDER_HOME";
const USER_HOME_VARIABLE: &str = "HOME";
const DEFAULT_DIR_NAME: &str = ".scrutari-recorder";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderHome {
    root: PathBuf,
}

impl RecorderHome {
    pub fn from_environment() -> Result<Self, StoreError> {
        Self::resolve(
            env::var_os(HOME_OVERRIDE_VARIABLE),
            env::var_os(USER_HOME_VARIABLE),
        )
    }

    pub fn resolve(
        override_dir: Option<OsString>,
        user_home: Option<OsString>,
    ) -> Result<Self, StoreError> {
        let chosen = override_dir
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let root = match chosen {
            Some(root) => root,
            None => user_home
                .filter(|value| !value.is_empty())
                .map(|home| PathBuf::from(home).join(DEFAULT_DIR_NAME))
                .ok_or(StoreError::NoHome)?,
        };
        if !root.is_absolute() {
            return Err(StoreError::NoHome);
        }
        Ok(Self { root })
    }

    pub fn prepare(&self) -> Result<(), StoreError> {
        for directory in [
            self.root.clone(),
            self.keys_dir(),
            self.log_dir(),
            self.missed_dir(),
        ] {
            create_private_dir(&directory)?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn errors_log_path(&self) -> PathBuf {
        self.root.join("errors.log")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.root.join("keys")
    }

    pub fn log_dir(&self) -> PathBuf {
        self.root.join("log")
    }

    pub fn missed_dir(&self) -> PathBuf {
        self.log_dir().join("missed")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.log_dir().join("lock")
    }

    pub fn state_path(&self) -> PathBuf {
        self.log_dir().join("state.json")
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::RecorderHome;
    use crate::error::StoreError;
    use crate::testing::TestDir;

    fn resolve(
        override_dir: Option<&str>,
        user_home: Option<&str>,
    ) -> Result<RecorderHome, StoreError> {
        RecorderHome::resolve(
            override_dir.map(OsString::from),
            user_home.map(OsString::from),
        )
    }

    #[test]
    fn the_default_home_sits_under_the_user_home() {
        let home = resolve(None, Some("/Users/dev")).unwrap();
        assert_eq!(home.root(), Path::new("/Users/dev/.scrutari-recorder"));
        assert_eq!(
            home.state_path(),
            Path::new("/Users/dev/.scrutari-recorder/log/state.json")
        );
    }

    #[test]
    fn the_override_wins_and_an_empty_one_is_ignored() {
        let home = resolve(Some("/srv/recorder"), Some("/Users/dev")).unwrap();
        assert_eq!(home.root(), Path::new("/srv/recorder"));
        let home = resolve(Some(""), Some("/Users/dev")).unwrap();
        assert_eq!(home.root(), Path::new("/Users/dev/.scrutari-recorder"));
    }

    #[test]
    fn a_relative_or_missing_home_is_refused() {
        assert!(matches!(
            resolve(Some("relative"), None),
            Err(StoreError::NoHome)
        ));
        assert!(matches!(resolve(None, None), Err(StoreError::NoHome)));
    }

    #[test]
    fn prepare_creates_the_layout() {
        let scratch = TestDir::new();
        let root = scratch.path().join("home");
        let home = RecorderHome::resolve(Some(root.clone().into_os_string()), None).unwrap();
        home.prepare().unwrap();
        home.prepare().unwrap();
        assert!(home.keys_dir().is_dir());
        assert!(home.missed_dir().is_dir());
    }
}
