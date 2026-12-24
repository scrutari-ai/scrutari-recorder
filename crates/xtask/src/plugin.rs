use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use recorder_core::hex::lower_hex;
use recorder_crypto::digest::sha256_of_reader;
use serde::Deserialize;

use crate::error::GateError;
use crate::workspace::{Workspace, read_toml};

const SOURCE_DIR: &str = "plugins/scrutari-recorder";
const OUTPUT_DIR: &str = "target/plugin/scrutari-recorder";
const BUILD_DIR: &str = "target/plugin-build";
const MANIFEST: &str = ".claude-plugin/plugin.json";
const BUILDS_DIR: &str = "libexec";
const SUMS_FILE: &str = "SHA256SUMS";
const DIR_CLAUDE_REFUSES: &str = "bin";
const RECORDER_PACKAGE: &str = "recorder-cli";
const RECORDER_BINARY: &str = "recorder";
const CROSS_BUILDER: &str = "cargo-zigbuild";
const SKIPPED_FILES: &[&str] = &[".DS_Store"];
const EXECUTABLE_MODE: u32 = 0o755;
const LICENSE_FILE: &str = "LICENSE";
const DIRECTORY_FILE_LIMIT_BYTES: u64 = 5 * 1024 * 1024;
const HOME_VARIABLE: &str = "HOME";
const CARGO_HOME_VARIABLE: &str = "CARGO_HOME";
const RUSTFLAGS_VARIABLE: &str = "RUSTFLAGS";
const ENCODED_RUSTFLAGS_VARIABLE: &str = "CARGO_ENCODED_RUSTFLAGS";
const ENCODED_RUSTFLAGS_SEPARATOR: &str = "\u{1f}";
const REMAP_FLAG: &str = "--remap-path-prefix";
const HOME_SHOWN_AS: &str = "/home/builder";
const CARGO_HOME_SHOWN_AS: &str = "/cargo";
const WORKSPACE_SHOWN_AS: &str = "/scrutari-recorder";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Builder {
    Zig,
    MacHost,
}

struct Build {
    target: &'static str,
    file: &'static str,
    builder: Builder,
}

const BUILDS: &[Build] = &[
    Build {
        target: "x86_64-unknown-linux-musl",
        file: "recorder-linux-x86_64",
        builder: Builder::Zig,
    },
    Build {
        target: "aarch64-unknown-linux-musl",
        file: "recorder-linux-aarch64",
        builder: Builder::Zig,
    },
    Build {
        target: "aarch64-apple-darwin",
        file: "recorder-darwin-arm64",
        builder: Builder::MacHost,
    },
];

struct PlacedBuild {
    file: &'static str,
    sha256: String,
    bytes: u64,
}

/// A folder of the build machine. The compiler writes `shown_as` in its
/// place, so a published program does not name the person who built it.
struct LocalDir {
    path: PathBuf,
    shown_as: &'static str,
}

#[derive(Deserialize)]
struct PluginManifest {
    version: String,
}

#[derive(Deserialize)]
struct RootManifest {
    workspace: RootWorkspace,
}

#[derive(Deserialize)]
struct RootWorkspace {
    package: RootPackage,
}

#[derive(Deserialize)]
struct RootPackage {
    version: String,
}

pub(crate) fn build(workspace: &Workspace) -> Result<(), GateError> {
    let source = workspace.root.join(SOURCE_DIR);
    check_version(workspace, &source)?;
    refuse_reserved_dirs(&source)?;
    require_cross_builder()?;
    let builds = builds_for_host(cfg!(target_os = "macos"));
    for build in BUILDS {
        if !builds.iter().any(|wanted| wanted.file == build.file) {
            println!("skipping {}: it is built on macOS only", build.file);
        }
    }
    let local_dirs = local_dirs(
        env::var_os(HOME_VARIABLE),
        env::var_os(CARGO_HOME_VARIABLE),
        &workspace.root,
    );
    let rustflags = encoded_rustflags(
        env::var_os(ENCODED_RUSTFLAGS_VARIABLE),
        env::var_os(RUSTFLAGS_VARIABLE),
        &local_dirs,
    );
    for build in &builds {
        compile(workspace, build, &rustflags)?;
    }
    let output = workspace.root.join(OUTPUT_DIR);
    reset_dir(&output)?;
    copy_tree(&source, &output)?;
    let license = workspace.root.join(LICENSE_FILE);
    fs::copy(&license, output.join(LICENSE_FILE))
        .map_err(|error| GateError::io(&license, error))?;
    let placed = place_builds(workspace, &output, &builds, &local_dirs)?;
    println!("plugin folder: {}", workspace.relative(&output));
    for build in &placed {
        println!(
            "  {BUILDS_DIR}/{}  {} bytes  sha256 {}",
            build.file, build.bytes, build.sha256
        );
    }
    match placed
        .iter()
        .find(|build| over_the_directory_limit(build.bytes))
    {
        None => Ok(()),
        Some(build) => Err(GateError::Plugin(format!(
            "{BUILDS_DIR}/{} is {} bytes, and the Claude plugin directory takes no file of {DIRECTORY_FILE_LIMIT_BYTES} bytes or more",
            build.file, build.bytes
        ))),
    }
}

fn builds_for_host(host_is_macos: bool) -> Vec<&'static Build> {
    BUILDS
        .iter()
        .filter(|build| build.builder == Builder::Zig || host_is_macos)
        .collect()
}

const fn over_the_directory_limit(bytes: u64) -> bool {
    bytes >= DIRECTORY_FILE_LIMIT_BYTES
}

/// The folders to hide, least specific first: the compiler uses the last
/// rule that matches a path.
fn local_dirs(
    home: Option<OsString>,
    cargo_home: Option<OsString>,
    workspace_root: &Path,
) -> Vec<LocalDir> {
    let mut dirs = Vec::new();
    if let Some(path) = home.and_then(usable_dir) {
        dirs.push(LocalDir {
            path,
            shown_as: HOME_SHOWN_AS,
        });
    }
    if let Some(path) = cargo_home.and_then(usable_dir) {
        dirs.push(LocalDir {
            path,
            shown_as: CARGO_HOME_SHOWN_AS,
        });
    }
    dirs.push(LocalDir {
        path: workspace_root.to_path_buf(),
        shown_as: WORKSPACE_SHOWN_AS,
    });
    dirs
}

fn usable_dir(value: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    (path.is_absolute() && path.parent().is_some()).then_some(path)
}

/// Compiler flags in Cargo's encoded form, which keeps a path with a
/// space in one piece. Flags already set by the caller are kept.
fn encoded_rustflags(
    encoded: Option<OsString>,
    plain: Option<OsString>,
    dirs: &[LocalDir],
) -> OsString {
    let mut flags = encoded.unwrap_or_else(|| {
        let plain = plain.unwrap_or_default();
        let words: Vec<&str> = plain
            .to_str()
            .map_or_default(|text| text.split_whitespace().collect());
        OsString::from(words.join(ENCODED_RUSTFLAGS_SEPARATOR))
    });
    for dir in dirs {
        if !flags.is_empty() {
            flags.push(ENCODED_RUSTFLAGS_SEPARATOR);
        }
        flags.push(REMAP_FLAG);
        flags.push("=");
        flags.push(dir.path.as_os_str());
        flags.push("=");
        flags.push(dir.shown_as);
    }
    flags
}

/// The check behind the flags: a program that still names a folder of
/// this machine is not placed in the plugin.
fn refuse_local_paths(file: &Path, shown: &str, dirs: &[LocalDir]) -> Result<(), GateError> {
    let bytes = fs::read(file).map_err(|error| GateError::io(file, error))?;
    for dir in dirs {
        let mut inside = dir.path.as_os_str().as_encoded_bytes().to_vec();
        inside.push(b'/');
        if bytes.windows(inside.len()).any(|window| window == inside) {
            return Err(GateError::Plugin(format!(
                "{BUILDS_DIR}/{shown} names the folder {} of this machine, so it is not fit to publish",
                dir.path.display()
            )));
        }
    }
    Ok(())
}

fn check_version(workspace: &Workspace, source: &Path) -> Result<(), GateError> {
    let root: RootManifest = read_toml(&workspace.root_manifest_path())?;
    let manifest_path = source.join(MANIFEST);
    let text =
        fs::read_to_string(&manifest_path).map_err(|error| GateError::io(&manifest_path, error))?;
    let shown = workspace.relative(&manifest_path);
    let plugin_version =
        manifest_version(&text).map_err(|error| GateError::Plugin(format!("{shown}: {error}")))?;
    let workspace_version = root.workspace.package.version;
    if plugin_version == workspace_version {
        return Ok(());
    }
    Err(GateError::Plugin(format!(
        "{shown} has version {plugin_version}, and the workspace is at {workspace_version}"
    )))
}

fn manifest_version(text: &str) -> Result<String, serde_json::Error> {
    serde_json::from_str::<PluginManifest>(text).map(|manifest| manifest.version)
}

fn refuse_reserved_dirs(source: &Path) -> Result<(), GateError> {
    if source.join(DIR_CLAUDE_REFUSES).exists() {
        return Err(GateError::Plugin(format!(
            "{SOURCE_DIR}/{DIR_CLAUDE_REFUSES} exists, and Claude does not install a plugin that has a top-level {DIR_CLAUDE_REFUSES} folder"
        )));
    }
    if source.join(BUILDS_DIR).exists() {
        return Err(GateError::Plugin(format!(
            "{SOURCE_DIR}/{BUILDS_DIR} exists; builds are not kept in the repository, and this command fills {BUILDS_DIR} in the output folder"
        )));
    }
    Ok(())
}

fn require_cross_builder() -> Result<(), GateError> {
    match Command::new(CROSS_BUILDER).arg("--version").output() {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(GateError::Plugin(format!(
            "{CROSS_BUILDER} is not installed; install zig, then run `cargo install {CROSS_BUILDER} --locked`"
        ))),
        Err(error) => Err(GateError::Plugin(format!(
            "{CROSS_BUILDER} could not be run: {error}"
        ))),
    }
}

fn compile(workspace: &Workspace, build: &Build, rustflags: &OsString) -> Result<(), GateError> {
    println!("building {RECORDER_BINARY} for {}", build.target);
    let subcommand = match build.builder {
        Builder::Zig => "zigbuild",
        Builder::MacHost => "build",
    };
    let status = Command::new("cargo")
        .args([
            subcommand,
            "--release",
            "--locked",
            "--package",
            RECORDER_PACKAGE,
            "--target",
            build.target,
            "--target-dir",
        ])
        .arg(workspace.root.join(BUILD_DIR))
        .env_remove(RUSTFLAGS_VARIABLE)
        .env(ENCODED_RUSTFLAGS_VARIABLE, rustflags)
        .current_dir(&workspace.root)
        .status()
        .map_err(|error| GateError::Plugin(format!("cargo could not be run: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(GateError::Plugin(format!(
            "the build for {} failed",
            build.target
        )))
    }
}

fn reset_dir(dir: &Path) -> Result<(), GateError> {
    match fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(GateError::io(dir, error)),
    }
    fs::create_dir_all(dir).map_err(|error| GateError::io(dir, error))
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), GateError> {
    let entries = fs::read_dir(from).map_err(|error| GateError::io(from, error))?;
    for entry in entries {
        let entry = entry.map_err(|error| GateError::io(from, error))?;
        let path = entry.path();
        let target = to.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|error| GateError::io(&path, error))?;
        if file_type.is_dir() {
            fs::create_dir(&target).map_err(|error| GateError::io(&target, error))?;
            copy_tree(&path, &target)?;
        } else if file_type.is_file() {
            if !is_skipped(&path) {
                fs::copy(&path, &target).map_err(|error| GateError::io(&path, error))?;
            }
        } else {
            return Err(GateError::Plugin(format!(
                "{} is neither a regular file nor a folder",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_skipped(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| SKIPPED_FILES.contains(&name))
}

fn place_builds(
    workspace: &Workspace,
    output: &Path,
    builds: &[&'static Build],
    local_dirs: &[LocalDir],
) -> Result<Vec<PlacedBuild>, GateError> {
    let builds_dir = output.join(BUILDS_DIR);
    fs::create_dir_all(&builds_dir).map_err(|error| GateError::io(&builds_dir, error))?;
    let mut placed = Vec::new();
    for build in builds {
        let built = workspace
            .root
            .join(BUILD_DIR)
            .join(build.target)
            .join("release")
            .join(RECORDER_BINARY);
        let destination = builds_dir.join(build.file);
        refuse_local_paths(&built, build.file, local_dirs)?;
        fs::copy(&built, &destination).map_err(|error| GateError::io(&built, error))?;
        fs::set_permissions(&destination, fs::Permissions::from_mode(EXECUTABLE_MODE))
            .map_err(|error| GateError::io(&destination, error))?;
        let mut file =
            fs::File::open(&destination).map_err(|error| GateError::io(&destination, error))?;
        let (digest, bytes) =
            sha256_of_reader(&mut file).map_err(|error| GateError::io(&destination, error))?;
        placed.push(PlacedBuild {
            file: build.file,
            sha256: lower_hex(&digest),
            bytes,
        });
    }
    let sums_path = builds_dir.join(SUMS_FILE);
    fs::write(&sums_path, sums_text(&placed)).map_err(|error| GateError::io(&sums_path, error))?;
    Ok(placed)
}

fn sums_text(placed: &[PlacedBuild]) -> String {
    let mut text = String::new();
    for build in placed {
        text.push_str(&build.sha256);
        text.push_str("  ");
        text.push_str(build.file);
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::{
        MANIFEST, PlacedBuild, RootManifest, SOURCE_DIR, builds_for_host, copy_tree,
        encoded_rustflags, local_dirs, manifest_version, over_the_directory_limit,
        refuse_local_paths, refuse_reserved_dirs, reset_dir, sums_text,
    };
    use crate::workspace::{Workspace, read_toml};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-plugin-{}-{name}", std::process::id()));
        reset_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn the_sums_file_uses_the_sha256sum_layout() {
        let placed = [PlacedBuild {
            file: "recorder-linux-x86_64",
            sha256: "ab".repeat(32),
            bytes: 1,
        }];
        assert_eq!(
            sums_text(&placed),
            format!("{}  recorder-linux-x86_64\n", "ab".repeat(32))
        );
    }

    #[test]
    fn the_macos_build_is_made_only_on_a_mac() {
        let files = |host_is_macos: bool| -> Vec<&str> {
            builds_for_host(host_is_macos)
                .iter()
                .map(|build| build.file)
                .collect()
        };
        assert_eq!(
            files(false),
            ["recorder-linux-x86_64", "recorder-linux-aarch64"]
        );
        assert_eq!(
            files(true),
            [
                "recorder-linux-x86_64",
                "recorder-linux-aarch64",
                "recorder-darwin-arm64"
            ]
        );
    }

    #[test]
    fn a_build_at_the_directory_limit_is_refused() {
        assert!(!over_the_directory_limit(5 * 1024 * 1024 - 1));
        assert!(over_the_directory_limit(5 * 1024 * 1024));
    }

    #[test]
    fn the_compiler_is_told_to_hide_each_local_folder() {
        let dirs = local_dirs(
            Some(OsString::from("/Users/dev name")),
            Some(OsString::from("/opt/cargo")),
            Path::new("/Users/dev name/work/recorder"),
        );
        let flags = encoded_rustflags(None, Some(OsString::from("-C  target-cpu=native")), &dirs);
        assert_eq!(
            flags.to_str().unwrap().split('\u{1f}').collect::<Vec<_>>(),
            [
                "-C",
                "target-cpu=native",
                "--remap-path-prefix=/Users/dev name=/home/builder",
                "--remap-path-prefix=/opt/cargo=/cargo",
                "--remap-path-prefix=/Users/dev name/work/recorder=/scrutari-recorder",
            ]
        );
        let kept = encoded_rustflags(Some(OsString::from("-g")), Some(OsString::from("-O")), &[]);
        assert_eq!(kept, OsString::from("-g"));
    }

    #[test]
    fn a_home_that_is_the_root_folder_is_not_hidden() {
        let dirs = local_dirs(
            Some(OsString::from("/")),
            Some(OsString::from("relative")),
            Path::new("/w"),
        );
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].path, Path::new("/w"));
    }

    #[test]
    fn a_program_that_names_a_local_folder_is_refused() {
        let dir = scratch("local-paths");
        let dirs = local_dirs(
            Some(OsString::from("/Users/dev")),
            None,
            Path::new("/Users/dev/recorder"),
        );
        let leaking = dir.join("leaking");
        fs::write(
            &leaking,
            b"\x00panicked at /Users/dev/.cargo/registry/src/x/lib.rs\x00",
        )
        .unwrap();
        let clean = dir.join("clean");
        fs::write(
            &clean,
            b"\x00panicked at /home/builder/.cargo/registry/src/x/lib.rs /Users/devon\x00",
        )
        .unwrap();

        let refusal = refuse_local_paths(&leaking, "recorder-test", &dirs).unwrap_err();
        assert!(refusal.to_string().contains("/Users/dev"));
        assert!(refuse_local_paths(&clean, "recorder-test", &dirs).is_ok());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_manifest_needs_a_version() {
        assert_eq!(
            manifest_version(r#"{"name":"x","version":"1.2.3"}"#).unwrap(),
            "1.2.3"
        );
        assert!(manifest_version(r#"{"name":"x"}"#).is_err());
    }

    #[test]
    fn the_plugin_manifest_carries_the_workspace_version() {
        let workspace = Workspace::locate().unwrap();
        let root: RootManifest = read_toml(&workspace.root_manifest_path()).unwrap();
        let text = fs::read_to_string(workspace.root.join(SOURCE_DIR).join(MANIFEST)).unwrap();
        assert_eq!(
            manifest_version(&text).unwrap(),
            root.workspace.package.version
        );
    }

    #[test]
    fn copying_keeps_nested_files_and_leaves_finder_files_behind() {
        let from = scratch("copy-from");
        let to = scratch("copy-to");
        fs::create_dir_all(from.join("hooks")).unwrap();
        fs::write(from.join("hooks/hooks.json"), "{}").unwrap();
        fs::write(from.join(".DS_Store"), "x").unwrap();

        copy_tree(&from, &to).unwrap();

        assert_eq!(
            fs::read_to_string(to.join("hooks/hooks.json")).unwrap(),
            "{}"
        );
        assert!(!to.join(".DS_Store").exists());
        fs::remove_dir_all(&from).unwrap();
        fs::remove_dir_all(&to).unwrap();
    }

    #[test]
    fn a_link_in_the_plugin_source_is_refused() {
        let from = scratch("link-from");
        let to = scratch("link-to");
        symlink("/etc/hosts", from.join("hosts")).unwrap();

        assert!(copy_tree(&from, &to).is_err());
        fs::remove_dir_all(&from).unwrap();
        fs::remove_dir_all(&to).unwrap();
    }

    #[test]
    fn a_bin_folder_in_the_plugin_source_is_refused() {
        let source = scratch("reserved");
        assert!(refuse_reserved_dirs(&source).is_ok());
        fs::create_dir(source.join("bin")).unwrap();
        assert!(refuse_reserved_dirs(&source).is_err());
        fs::remove_dir_all(&source).unwrap();
    }
}
