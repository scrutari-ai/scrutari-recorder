use std::env;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) const PROGRAM_NAME: &str = "recorder";
const USER_BIN_DIR: &str = ".local/bin";
const TEMPORARY_SUFFIX: &str = ".scrutari-tmp";
const PROGRAM_MODE: u32 = 0o755;

#[derive(Debug, thiserror::Error)]
#[error("could not {action} {}: {source}", .path.display())]
pub(crate) struct ProgramError {
    action: &'static str,
    path: PathBuf,
    #[source]
    source: io::Error,
}

fn failed(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> ProgramError {
    let path = path.to_path_buf();
    move |source| ProgramError {
        action,
        path,
        source,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placement {
    pub(crate) program: PathBuf,
    pub(crate) copied: bool,
    pub(crate) on_path: bool,
}

pub(crate) fn place(
    running: &Path,
    path_variable: Option<&OsStr>,
    user_home: Option<&Path>,
) -> Result<Placement, ProgramError> {
    let path_dirs: Vec<PathBuf> = path_variable.map_or_default(|value| {
        env::split_paths(value)
            .filter_map(|dir| fs::canonicalize(dir).ok())
            .collect()
    });
    let is_on_path =
        |dir: &Path| fs::canonicalize(dir).is_ok_and(|resolved| path_dirs.contains(&resolved));
    let stays = Placement {
        program: running.to_path_buf(),
        copied: false,
        on_path: false,
    };
    if running.parent().is_some_and(&is_on_path) {
        return Ok(Placement {
            on_path: true,
            ..stays
        });
    }
    let Some(user_home) = user_home else {
        return Ok(stays);
    };
    let bin_dir = user_home.join(USER_BIN_DIR);
    fs::create_dir_all(&bin_dir).map_err(failed("create directory", &bin_dir))?;
    let target = bin_dir.join(PROGRAM_NAME);
    let already_there = fs::canonicalize(&target).is_ok_and(|resolved| resolved == running);
    if !already_there {
        copy_program(running, &target)?;
    }
    let program = fs::canonicalize(&target).map_err(failed("resolve", &target))?;
    Ok(Placement {
        program,
        copied: !already_there,
        on_path: is_on_path(&bin_dir),
    })
}

fn copy_program(source: &Path, target: &Path) -> Result<(), ProgramError> {
    let contents = fs::read(source).map_err(failed("read", source))?;
    let mut temporary_name = target.as_os_str().to_owned();
    temporary_name.push(TEMPORARY_SUFFIX);
    let temporary = PathBuf::from(temporary_name);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(failed("remove", &temporary)(error)),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PROGRAM_MODE)
        .open(&temporary)
        .map_err(failed("create", &temporary))?;
    file.write_all(&contents)
        .map_err(failed("write", &temporary))?;
    file.sync_all().map_err(failed("sync", &temporary))?;
    fs::rename(&temporary, target).map_err(failed("replace", target))
}

pub(crate) fn path_hint(shell: Option<&OsStr>) -> String {
    let shell_name = shell
        .map(Path::new)
        .and_then(Path::file_name)
        .and_then(OsStr::to_str);
    let export = r#"export PATH="$HOME/.local/bin:$PATH""#;
    match shell_name {
        Some("zsh") => format!("echo '{export}' >> ~/.zshrc"),
        Some("bash") if cfg!(target_os = "macos") => format!("echo '{export}' >> ~/.bash_profile"),
        Some("bash") => format!("echo '{export}' >> ~/.bashrc"),
        Some("fish") => "fish_add_path ~/.local/bin".to_owned(),
        _ => export.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::{path_hint, place};
    use crate::testing::TestDir;

    fn built_program(scratch: &TestDir) -> std::path::PathBuf {
        let build_dir = scratch.path().join("target/release");
        fs::create_dir_all(&build_dir).unwrap();
        let program = build_dir.join("recorder");
        fs::write(&program, b"program bytes").unwrap();
        program
    }

    #[test]
    fn a_program_outside_the_path_is_copied_to_the_user_bin_folder() {
        let scratch = TestDir::new();
        let program = built_program(&scratch);
        let path_variable = OsString::from("/usr/bin:/bin");
        let placed = place(&program, Some(&path_variable), Some(scratch.path())).unwrap();
        let target = scratch.path().join(".local/bin/recorder");
        assert_eq!(
            (placed.program.as_path(), placed.copied, placed.on_path),
            (target.as_path(), true, false)
        );
        assert_eq!(fs::read(&target).unwrap(), b"program bytes");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o755
        );

        fs::write(&program, b"newer program").unwrap();
        assert!(
            place(&program, Some(&path_variable), Some(scratch.path()))
                .unwrap()
                .copied
        );
        assert_eq!(fs::read(&target).unwrap(), b"newer program");
        let again = place(&target, Some(&path_variable), Some(scratch.path())).unwrap();
        assert_eq!(
            (again.program.as_path(), again.copied, again.on_path),
            (target.as_path(), false, false)
        );
    }

    #[test]
    fn a_program_already_on_the_path_stays_where_it_is() {
        let scratch = TestDir::new();
        let program = built_program(&scratch);
        let path_variable =
            std::env::join_paths([program.parent().unwrap(), std::path::Path::new("/usr/bin")])
                .unwrap();
        let placed = place(&program, Some(&path_variable), Some(scratch.path())).unwrap();
        assert_eq!(
            (placed.program.as_path(), placed.copied, placed.on_path),
            (program.as_path(), false, true)
        );
        assert!(!scratch.path().join(".local").exists());
    }

    #[test]
    fn the_copy_is_found_on_a_path_that_lists_the_user_bin_folder() {
        let scratch = TestDir::new();
        let program = built_program(&scratch);
        let bin_dir = scratch.path().join(".local/bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let path_variable = std::env::join_paths([bin_dir.as_path()]).unwrap();
        let placed = place(&program, Some(&path_variable), Some(scratch.path())).unwrap();
        assert!(placed.copied && placed.on_path);
        let unknown_home = place(&program, None, None).unwrap();
        assert_eq!(
            (
                unknown_home.program,
                unknown_home.copied,
                unknown_home.on_path
            ),
            (program, false, false)
        );
    }

    #[test]
    fn the_path_hint_fits_the_shell() {
        assert!(path_hint(Some(&OsString::from("/bin/zsh"))).ends_with(">> ~/.zshrc"));
        assert_eq!(
            path_hint(Some(&OsString::from("/opt/homebrew/bin/fish"))),
            "fish_add_path ~/.local/bin"
        );
        assert!(path_hint(None).starts_with("export PATH="));
    }
}
