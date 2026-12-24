use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use recorder_adapters::claude_code::RECORDED_EVENTS;
use recorder_store::home::RecorderHome;
use recorder_store::keys::{FileKeyStore, KeyStore};

use crate::config::Config;
use crate::error::CliError;
use crate::ordered_json::{Members, Node};
use crate::settings::{self, SettingsError};
use crate::ui::{Look, Mark};
use crate::{claude, output, program};

#[derive(Debug, Clone)]
pub(crate) struct InstallRequest {
    pub(crate) home: RecorderHome,
    pub(crate) settings_path: PathBuf,
    pub(crate) running_program: PathBuf,
    pub(crate) path_variable: Option<OsString>,
    pub(crate) user_home: Option<PathBuf>,
    pub(crate) shell: Option<OsString>,
    pub(crate) look: Look,
}

pub(crate) fn install(print_settings: bool) -> Result<(), CliError> {
    let running_program = env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(CliError::ProgramPath)?;
    if print_settings {
        let command = settings::hook_command(&running_program)?;
        let mut block = serde_json::to_string_pretty(&settings::hooks_block(&command))
            .map_err(SettingsError::Encode)?;
        block.push('\n');
        return Ok(output::text(&block)?);
    }
    let claude_dir = claude::data_dir().ok_or(CliError::NoClaudeDir)?;
    let request = InstallRequest {
        home: RecorderHome::from_environment()?,
        settings_path: claude::user_settings_path(&claude_dir),
        running_program,
        path_variable: env::var_os("PATH"),
        user_home: claude::user_home(),
        shell: env::var_os("SHELL"),
        look: Look::detect(),
    };
    run_install(&request, &mut io::stdout())
}

pub(crate) fn uninstall() -> Result<(), CliError> {
    let claude_dir = claude::data_dir().ok_or(CliError::NoClaudeDir)?;
    let settings_path = claude::user_settings_path(&claude_dir);
    run_uninstall(
        &settings_path,
        claude::user_home().as_deref(),
        Look::detect(),
        &mut io::stdout(),
    )
}

fn emit(out: &mut impl Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes())?;
    Ok(out.flush()?)
}

pub(crate) fn run_install(request: &InstallRequest, out: &mut impl Write) -> Result<(), CliError> {
    let look = request.look;
    let user_home = request.user_home.as_deref();
    let shown = |path: &std::path::Path| look.path(path, user_home);
    emit(out, &look.banner())?;

    request.home.prepare()?;
    emit(
        out,
        &look.item(Mark::Done, "Recorder home", &shown(request.home.root())),
    )?;

    let config = Config::load(&request.home.config_path())?;
    let keys = FileKeyStore::new(request.home.keys_dir());
    let (key, key_state) = match keys.active()? {
        Some(key) => (key, "already present"),
        None => (keys.generate(config.sig_alg)?, "created"),
    };
    let key_detail = format!("{} ({}), {key_state}", key.key_id, key.sig_alg.as_str());
    emit(out, &look.item(Mark::Done, "Signing key", &key_detail))?;

    let placement = program::place(
        &request.running_program,
        request.path_variable.as_deref(),
        user_home,
    )?;
    let program_state = if placement.copied {
        "copied here"
    } else {
        "already in place"
    };
    let program_detail = format!("{}, {program_state}", shown(&placement.program));
    emit(out, &look.item(Mark::Done, "Program", &program_detail))?;

    let command = settings::hook_command(&placement.program)?;
    let original = settings::read(&request.settings_path)?;
    let mut updated = original
        .clone()
        .unwrap_or_else(|| Node::Object(Members::new()));
    settings::add_hooks(&mut updated, &command)?;
    let location = shown(&request.settings_path);
    if original.as_ref() == Some(&updated) {
        let detail = format!("hooks already in place in {location}");
        emit(out, &look.item(Mark::Done, "Claude Code", &detail))?;
    } else {
        let backup = settings::write(&request.settings_path, &updated)?;
        let detail = format!(
            "hooks added for {} events in {location}",
            RECORDED_EVENTS.len()
        );
        emit(out, &look.item(Mark::Done, "Claude Code", &detail))?;
        if let Some(backup) = backup {
            emit(
                out,
                &look.note(&format!("previous settings kept as {}", shown(&backup))),
            )?;
        }
    }

    if !placement.on_path {
        let folder = placement.program.parent().map_or_default(&shown);
        let detail = format!("{folder} is not on your PATH yet");
        emit(out, &look.item(Mark::Attention, "PATH", &detail))?;
        let hint = look.command(&program::path_hint(request.shell.as_deref()));
        emit(
            out,
            &look.note(&format!("add it with {hint} and open a new terminal")),
        )?;
    }
    let status_command = look.command("recorder status");
    let closing = format!(
        "Recording starts with your next Claude Code session. Check it with {status_command}."
    );
    emit(out, &look.closing(&closing))
}

pub(crate) fn run_uninstall(
    settings_path: &std::path::Path,
    user_home: Option<&std::path::Path>,
    look: Look,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let location = look.path(settings_path, user_home);
    emit(out, &look.banner())?;
    let (mark, detail) = match settings::read(settings_path)? {
        None => (
            Mark::Info,
            format!("{location} not found, nothing to remove"),
        ),
        Some(mut current) => {
            if settings::remove_hooks(&mut current)? {
                settings::write(settings_path, &current)?;
                (
                    Mark::Done,
                    format!("recorder hooks removed from {location}"),
                )
            } else {
                (Mark::Info, format!("no recorder hooks found in {location}"))
            }
        }
    };
    emit(out, &look.item(mark, "Claude Code", &detail))?;
    emit(
        out,
        &look.closing(
            "Recording is off. The recorder home, the key and the log were left in place.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::path::Path;

    use recorder_store::keys::{FileKeyStore, KeyStore};

    use super::{InstallRequest, run_install, run_uninstall};
    use crate::error::CliError;
    use crate::ordered_json::Node;
    use crate::settings::{SettingsError, coverage};
    use crate::testing::TestDir;
    use crate::ui::Look;

    fn request(scratch: &TestDir, look: Look) -> InstallRequest {
        let build_dir = scratch.path().join("target/release");
        fs::create_dir_all(&build_dir).unwrap();
        fs::write(build_dir.join("recorder"), b"program bytes").unwrap();
        InstallRequest {
            home: scratch.home(),
            settings_path: scratch.path().join(".claude/settings.json"),
            running_program: build_dir.join("recorder"),
            path_variable: Some(OsString::from("/usr/bin:/bin")),
            user_home: Some(scratch.path().to_path_buf()),
            shell: Some(OsString::from("/bin/zsh")),
            look,
        }
    }

    fn install(request: &InstallRequest) -> Result<String, CliError> {
        let mut out = Vec::new();
        run_install(request, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn uninstall(path: &Path) -> String {
        let mut out = Vec::new();
        run_uninstall(path, None, Look::Plain, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn settings_at(path: &Path) -> Node {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn install_creates_the_key_the_program_copy_and_the_hooks_once() {
        let scratch = TestDir::new();
        let request = request(&scratch, Look::Plain);
        fs::create_dir_all(request.settings_path.parent().unwrap()).unwrap();
        fs::write(&request.settings_path, r#"{"model":"opus"}"#).unwrap();

        let first = install(&request).unwrap();
        let program = scratch.path().join(".local/bin/recorder");
        assert!(first.starts_with("Recorder home: "));
        assert!(first.contains("(ML-DSA-87), created\n"));
        assert!(first.contains(&format!("Program: {}, copied here\n", program.display())));
        assert!(first.contains("Claude Code: hooks added for 6 events in "));
        assert!(first.contains("settings.json.before-scrutari-recorder\n"));
        assert!(first.contains("PATH: "));
        assert!(first.contains(">> ~/.zshrc` and open a new terminal\n"));
        assert!(first.ends_with("Check it with `recorder status`.\n"));

        let installed = settings_at(&request.settings_path);
        assert_eq!(installed.get("model").and_then(Node::as_str), Some("opus"));
        assert!(coverage(&installed).iter().all(|(_, present)| *present));
        let written = fs::read_to_string(&request.settings_path).unwrap();
        assert!(written.contains(&format!("'{}' hook --agent claude-code", program.display())));
        assert_eq!(fs::read(&program).unwrap(), b"program bytes");

        let second = install(&InstallRequest {
            running_program: program,
            ..request.clone()
        })
        .unwrap();
        assert!(second.contains("already present\n"));
        assert!(second.contains("recorder, already in place\n"));
        assert!(second.contains("Claude Code: hooks already in place in "));
        assert_eq!(fs::read_to_string(&request.settings_path).unwrap(), written);
        assert_eq!(
            FileKeyStore::new(request.home.keys_dir())
                .public_keys()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn a_styled_install_lists_each_step_with_short_paths() {
        let scratch = TestDir::new();
        let text = install(&request(&scratch, Look::Styled)).unwrap();
        assert!(text.contains("scrutari recorder"));
        assert_eq!(text.matches('✓').count(), 4);
        assert!(text.contains("~/.local/bin/recorder, copied here"));
        assert!(text.contains("hooks added for 6 events in ~/.claude/settings.json"));
        assert!(!text.contains("previous settings kept"));
        assert!(!text.contains(scratch.path().to_str().unwrap()));
    }

    #[test]
    fn settings_that_are_not_json_are_left_untouched() {
        let scratch = TestDir::new();
        let request = request(&scratch, Look::Plain);
        fs::create_dir_all(request.settings_path.parent().unwrap()).unwrap();
        fs::write(&request.settings_path, "{ broken").unwrap();
        let refused = install(&request);
        assert!(matches!(
            refused,
            Err(CliError::Settings(SettingsError::NotJson { .. }))
        ));
        assert_eq!(
            fs::read_to_string(&request.settings_path).unwrap(),
            "{ broken"
        );
    }

    #[test]
    fn uninstall_removes_only_our_hooks_and_keeps_the_key() {
        let scratch = TestDir::new();
        let request = request(&scratch, Look::Plain);
        fs::create_dir_all(request.settings_path.parent().unwrap()).unwrap();
        fs::write(&request.settings_path, r#"{"model":"opus"}"#).unwrap();
        install(&request).unwrap();

        assert!(uninstall(&request.settings_path).contains("recorder hooks removed from "));
        assert_eq!(
            fs::read_to_string(&request.settings_path).unwrap(),
            "{\n  \"model\": \"opus\"\n}\n"
        );
        assert!(uninstall(&request.settings_path).contains("no recorder hooks found in "));
        assert!(
            FileKeyStore::new(request.home.keys_dir())
                .active()
                .unwrap()
                .is_some()
        );
        assert!(uninstall(&scratch.path().join("absent.json")).contains("nothing to remove"));
    }
}
