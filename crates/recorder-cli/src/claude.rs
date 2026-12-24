use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

const DATA_DIR_OVERRIDE_VARIABLE: &str = "CLAUDE_CONFIG_DIR";
const USER_HOME_VARIABLE: &str = "HOME";
const DEFAULT_DATA_DIR_NAME: &str = ".claude";
const SETTINGS_FILE: &str = "settings.json";
const MANAGED_SETTINGS_MACOS: &str =
    "/Library/Application Support/ClaudeCode/managed-settings.json";
const MANAGED_SETTINGS_LINUX: &str = "/etc/claude-code/managed-settings.json";
const PLUGIN_BUILDS_DIR: &str = "libexec";
const PLUGIN_HOOKS_FILE: &str = "hooks/hooks.json";

pub(crate) fn user_home() -> Option<PathBuf> {
    absolute(env::var_os(USER_HOME_VARIABLE))
}

pub(crate) fn data_dir() -> Option<PathBuf> {
    resolve_data_dir(
        env::var_os(DATA_DIR_OVERRIDE_VARIABLE),
        env::var_os(USER_HOME_VARIABLE),
    )
}

fn resolve_data_dir(
    override_dir: Option<OsString>,
    user_home: Option<OsString>,
) -> Option<PathBuf> {
    absolute(override_dir)
        .or_else(|| absolute(user_home).map(|home| home.join(DEFAULT_DATA_DIR_NAME)))
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|path| path.is_absolute())
}

pub(crate) fn user_settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETTINGS_FILE)
}

pub(crate) fn managed_settings_path() -> &'static Path {
    if cfg!(target_os = "macos") {
        Path::new(MANAGED_SETTINGS_MACOS)
    } else {
        Path::new(MANAGED_SETTINGS_LINUX)
    }
}

pub(crate) fn plugin_hooks_path(program: &Path) -> Option<PathBuf> {
    let builds_dir = program.parent()?;
    if !builds_dir.ends_with(PLUGIN_BUILDS_DIR) {
        return None;
    }
    let hooks_file = builds_dir.parent()?.join(PLUGIN_HOOKS_FILE);
    hooks_file.is_file().then_some(hooks_file)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::path::Path;

    use super::{plugin_hooks_path, resolve_data_dir};
    use crate::testing::TestDir;

    #[test]
    fn a_program_inside_a_plugin_finds_the_plugin_hooks_file() {
        let scratch = TestDir::new();
        let plugin = scratch.path().join("scrutari-recorder");
        fs::create_dir_all(plugin.join("libexec")).unwrap();
        fs::create_dir_all(plugin.join("hooks")).unwrap();
        let program = plugin.join("libexec/recorder-linux-x86_64");
        assert!(plugin_hooks_path(&program).is_none());

        fs::write(plugin.join("hooks/hooks.json"), "{}").unwrap();
        assert_eq!(
            plugin_hooks_path(&program).unwrap(),
            plugin.join("hooks/hooks.json")
        );
        assert!(plugin_hooks_path(&plugin.join("hooks/recorder")).is_none());
        assert!(plugin_hooks_path(Path::new("/usr/local/bin/recorder")).is_none());
    }

    fn resolve(override_dir: Option<&str>, user_home: Option<&str>) -> Option<std::path::PathBuf> {
        resolve_data_dir(
            override_dir.map(OsString::from),
            user_home.map(OsString::from),
        )
    }

    #[test]
    fn the_data_directory_follows_the_override_then_the_user_home() {
        assert_eq!(
            resolve(None, Some("/Users/dev")).unwrap(),
            Path::new("/Users/dev/.claude")
        );
        assert_eq!(
            resolve(Some("/srv/claude"), Some("/Users/dev")).unwrap(),
            Path::new("/srv/claude")
        );
        assert_eq!(
            resolve(Some("relative"), Some("/Users/dev")).unwrap(),
            Path::new("/Users/dev/.claude")
        );
        assert!(resolve(None, None).is_none());
        assert!(resolve(Some(""), Some("")).is_none());
    }
}
