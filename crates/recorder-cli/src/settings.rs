use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::ordered_json::{Members, Node, member_mut, member_or_insert, remove_member};
use crate::program::PROGRAM_NAME;
use recorder_adapters::claude_code::RECORDED_EVENTS;

const HOOKS_KEY: &str = "hooks";
const HANDLERS_KEY: &str = "hooks";
const COMMAND_TYPE: &str = "command";
const HOOK_ARGUMENTS: &str = "hook --agent claude-code";
const HOOK_TIMEOUT_SECONDS: u64 = 5;
const PLUGIN_PROGRAM_MARK: &str = "/libexec/recorder-";
const BACKUP_SUFFIX: &str = ".before-scrutari-recorder";
const TEMPORARY_SUFFIX: &str = ".scrutari-tmp";
const NEW_FILE_MODE: u32 = 0o600;
const PERMISSION_BITS: u32 = 0o777;

#[derive(Debug, thiserror::Error)]
pub(crate) enum SettingsError {
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not valid JSON (line {line}, column {column}); it was left untouched", .path.display())]
    NotJson {
        path: PathBuf,
        line: usize,
        column: usize,
    },
    #[error("Claude Code settings do not have the expected shape at {0}; nothing was changed")]
    Shape(&'static str),
    #[error("the path of this program cannot be used in a hook command: {0}")]
    ProgramPath(&'static str),
    #[error("settings could not be encoded: {0}")]
    Encode(#[from] serde_json::Error),
}

fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> SettingsError {
    let path = path.to_path_buf();
    move |source| SettingsError::Io {
        action,
        path,
        source,
    }
}

pub(crate) fn hook_command(program: &Path) -> Result<String, SettingsError> {
    let text = program
        .to_str()
        .ok_or(SettingsError::ProgramPath("it is not valid UTF-8"))?;
    if !program.is_absolute() {
        return Err(SettingsError::ProgramPath("it is not absolute"));
    }
    if text.chars().any(char::is_control) {
        return Err(SettingsError::ProgramPath("it holds control characters"));
    }
    Ok(format!(
        "'{}' {HOOK_ARGUMENTS}",
        text.replace('\'', "'\\''")
    ))
}

fn handler(command: &str) -> Node {
    Node::object([
        ("type", Node::text(COMMAND_TYPE)),
        ("command", Node::text(command)),
        ("timeout", Node::Number(HOOK_TIMEOUT_SECONDS.into())),
    ])
}

fn group(command: &str) -> Node {
    Node::object([(HANDLERS_KEY, Node::List(vec![handler(command)]))])
}

pub(crate) fn hooks_block(command: &str) -> Node {
    let events = RECORDED_EVENTS
        .iter()
        .map(|event| ((*event).to_owned(), Node::List(vec![group(command)])))
        .collect();
    Node::object([(HOOKS_KEY, Node::Object(events))])
}

fn is_ours(handler: &Node) -> bool {
    let command = handler.get("command").and_then(Node::as_str);
    handler.get("type").and_then(Node::as_str) == Some(COMMAND_TYPE)
        && command
            .and_then(|command| command.strip_suffix(HOOK_ARGUMENTS))
            .is_some_and(|program| {
                program
                    .trim_end()
                    .trim_matches(['\'', '"'])
                    .rsplit('/')
                    .next()
                    == Some(PROGRAM_NAME)
            })
}

fn handlers_of(group: &Node) -> &[Node] {
    group
        .get(HANDLERS_KEY)
        .and_then(Node::as_list)
        .unwrap_or(&[])
}

fn strip_ours(groups: &mut Vec<Node>) -> bool {
    let mut removed = false;
    groups.retain_mut(|group| {
        let handlers = group
            .as_object_mut()
            .and_then(|members| member_mut(members, HANDLERS_KEY))
            .and_then(Node::as_list_mut);
        let Some(handlers) = handlers else {
            return true;
        };
        let before = handlers.len();
        handlers.retain(|handler| !is_ours(handler));
        let stripped = handlers.len() < before;
        removed |= stripped;
        !(stripped && handlers.is_empty())
    });
    removed
}

fn hooks_of(settings: &mut Node) -> Result<Option<&mut Members>, SettingsError> {
    let root = settings
        .as_object_mut()
        .ok_or(SettingsError::Shape("the top level"))?;
    match member_mut(root, HOOKS_KEY) {
        Some(hooks) => hooks
            .as_object_mut()
            .map(Some)
            .ok_or(SettingsError::Shape(HOOKS_KEY)),
        None => Ok(None),
    }
}

pub(crate) fn add_hooks(settings: &mut Node, command: &str) -> Result<(), SettingsError> {
    let wanted = handler(command);
    let root = settings
        .as_object_mut()
        .ok_or(SettingsError::Shape("the top level"))?;
    let hooks = member_or_insert(root, HOOKS_KEY, Node::Object(Members::new()))
        .and_then(Node::as_object_mut)
        .ok_or(SettingsError::Shape(HOOKS_KEY))?;
    for event in RECORDED_EVENTS {
        let groups = member_or_insert(hooks, event, Node::List(Vec::new()))
            .and_then(Node::as_list_mut)
            .ok_or(SettingsError::Shape(event))?;
        let ours: Vec<&Node> = groups
            .iter()
            .flat_map(handlers_of)
            .filter(|handler| is_ours(handler))
            .collect();
        if ours.len() == 1 && ours.first() == Some(&&wanted) {
            continue;
        }
        strip_ours(groups);
        groups.push(group(command));
    }
    Ok(())
}

pub(crate) fn remove_hooks(settings: &mut Node) -> Result<bool, SettingsError> {
    let Some(hooks) = hooks_of(settings)? else {
        return Ok(false);
    };
    let mut removed = false;
    let mut emptied = Vec::new();
    for (event, groups) in hooks.iter_mut() {
        let Some(groups) = groups.as_list_mut() else {
            continue;
        };
        if strip_ours(groups) {
            removed = true;
            if groups.is_empty() {
                emptied.push(event.clone());
            }
        }
    }
    for event in &emptied {
        remove_member(hooks, event);
    }
    let nothing_left = hooks.is_empty();
    if removed
        && nothing_left
        && let Some(root) = settings.as_object_mut()
    {
        remove_member(root, HOOKS_KEY);
    }
    Ok(removed)
}

pub(crate) fn coverage(settings: &Node) -> Vec<(&'static str, bool)> {
    coverage_by(settings, is_ours)
}

pub(crate) fn plugin_coverage(hooks_file: &Node) -> Vec<(&'static str, bool)> {
    coverage_by(hooks_file, is_plugin_hook)
}

fn coverage_by(settings: &Node, wanted: fn(&Node) -> bool) -> Vec<(&'static str, bool)> {
    RECORDED_EVENTS
        .iter()
        .map(|event| {
            let groups = settings.get(HOOKS_KEY).and_then(|hooks| hooks.get(event));
            let groups = groups.and_then(Node::as_list).unwrap_or(&[]);
            (*event, groups.iter().flat_map(handlers_of).any(wanted))
        })
        .collect()
}

fn is_plugin_hook(handler: &Node) -> bool {
    handler.get("type").and_then(Node::as_str) == Some(COMMAND_TYPE)
        && handler
            .get("command")
            .and_then(Node::as_str)
            .is_some_and(|command| {
                command.ends_with(HOOK_ARGUMENTS) && command.contains(PLUGIN_PROGRAM_MARK)
            })
}

pub(crate) fn read(path: &Path) -> Result<Option<Node>, SettingsError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("read", path)(error)),
    };
    if text.trim().is_empty() {
        return Ok(Some(Node::Object(Members::new())));
    }
    serde_json::from_str(&text)
        .map(Some)
        .map_err(|error| SettingsError::NotJson {
            path: path.to_path_buf(),
            line: error.line(),
            column: error.column(),
        })
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

pub(crate) fn write(path: &Path, settings: &Node) -> Result<Option<PathBuf>, SettingsError> {
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(io_error("create directory", parent))?;
    }
    let existing_mode = fs::metadata(&target)
        .ok()
        .map(|metadata| metadata.permissions().mode() & PERMISSION_BITS);
    let backup = with_suffix(&target, BACKUP_SUFFIX);
    let keeps_backup = existing_mode.is_some() && !backup.exists();
    if keeps_backup {
        fs::copy(&target, &backup).map_err(io_error("copy", &target))?;
    }
    let mut text = serde_json::to_string_pretty(settings)?;
    text.push('\n');
    let temporary = with_suffix(&target, TEMPORARY_SUFFIX);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(existing_mode.unwrap_or(NEW_FILE_MODE))
        .open(&temporary)
        .map_err(io_error("create", &temporary))?;
    file.write_all(text.as_bytes())
        .map_err(io_error("write", &temporary))?;
    file.sync_all().map_err(io_error("sync", &temporary))?;
    fs::rename(&temporary, &target).map_err(io_error("replace", &target))?;
    Ok(keeps_backup.then_some(backup))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    use super::{
        COMMAND_TYPE, HOOK_ARGUMENTS, HOOK_TIMEOUT_SECONDS, RECORDED_EVENTS, SettingsError,
        add_hooks, coverage, hook_command, hooks_block, plugin_coverage, read, remove_hooks, write,
    };
    use crate::ordered_json::Node;
    use crate::testing::TestDir;

    const COMMAND: &str = "'/usr/local/bin/recorder' hook --agent claude-code";
    const EXISTING: &str = r#"{"model":"opus","permissions":{"allow":["Bash(npm test)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/opt/audit.sh"}]}],"Notification":[{"hooks":[{"type":"command","command":"say done"}]}]},"theme":"dark"}"#;
    const OUR_GROUP: &str = r#"{"hooks":[{"type":"command","command":"'/usr/local/bin/recorder' hook --agent claude-code","timeout":5}]}"#;

    const PLUGIN_HOOKS_FILE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../plugins/scrutari-recorder/hooks/hooks.json"
    );
    const PLUGIN_PROGRAM: &str = r#""${CLAUDE_PLUGIN_ROOT}/libexec/recorder-$os-$(uname -m)""#;

    #[derive(serde::Deserialize)]
    struct PluginHooksFile {
        hooks: std::collections::BTreeMap<String, Vec<PluginGroup>>,
    }

    #[derive(serde::Deserialize)]
    struct PluginGroup {
        hooks: Vec<PluginHandler>,
    }

    #[derive(serde::Deserialize)]
    struct PluginHandler {
        #[serde(rename = "type")]
        kind: String,
        command: String,
        timeout: u64,
    }

    #[test]
    fn the_plugin_hooks_file_covers_the_events_install_covers() {
        let text = fs::read_to_string(PLUGIN_HOOKS_FILE).unwrap();
        let file: PluginHooksFile = serde_json::from_str(&text).unwrap();
        let listed: Vec<&str> = file.hooks.keys().map(String::as_str).collect();
        let mut recorded = RECORDED_EVENTS.to_vec();
        recorded.sort_unstable();
        assert_eq!(listed, recorded);
        for groups in file.hooks.values() {
            let [group] = groups.as_slice() else {
                panic!("one group per event")
            };
            let [handler] = group.hooks.as_slice() else {
                panic!("one handler per group")
            };
            assert_eq!(handler.kind, COMMAND_TYPE);
            assert_eq!(handler.timeout, HOOK_TIMEOUT_SECONDS);
            assert!(handler.command.contains(PLUGIN_PROGRAM));
            assert!(handler.command.ends_with(&format!(" {HOOK_ARGUMENTS}")));
        }
        let hooks_file = node(&text);
        assert!(
            plugin_coverage(&hooks_file)
                .iter()
                .all(|(_, present)| *present)
        );
        assert!(coverage(&hooks_file).iter().all(|(_, present)| !*present));
    }

    fn node(json: &str) -> Node {
        serde_json::from_str(json).unwrap()
    }

    fn json(node: &Node) -> String {
        serde_json::to_string(node).unwrap()
    }

    #[test]
    fn the_command_is_quoted_for_the_shell() {
        assert_eq!(
            hook_command(Path::new("/usr/local/bin/recorder")).unwrap(),
            COMMAND
        );
        assert_eq!(
            hook_command(Path::new("/Users/o'neil/my tools/recorder")).unwrap(),
            r"'/Users/o'\''neil/my tools/recorder' hook --agent claude-code"
        );
        assert!(matches!(
            hook_command(Path::new("recorder")),
            Err(SettingsError::ProgramPath(_))
        ));
        assert!(matches!(
            hook_command(Path::new("/a\nb/recorder")),
            Err(SettingsError::ProgramPath(_))
        ));
    }

    #[test]
    fn the_block_has_one_hook_per_recorded_event() {
        let block = hooks_block(COMMAND);
        let expected_events = [
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionEnd",
        ];
        let expected: Vec<String> = expected_events
            .iter()
            .map(|event| format!(r#""{event}":[{OUR_GROUP}]"#))
            .collect();
        assert_eq!(
            json(&block),
            format!(r#"{{"hooks":{{{}}}}}"#, expected.join(","))
        );
        assert!(coverage(&block).iter().all(|(_, present)| *present));
    }

    #[test]
    fn hooks_are_added_next_to_what_is_already_there() {
        let mut settings = node(EXISTING);
        assert!(coverage(&settings).iter().all(|(_, present)| !*present));
        add_hooks(&mut settings, COMMAND).unwrap();
        let written = json(&settings);
        assert!(written.starts_with(r#"{"model":"opus","permissions":{"allow":["Bash(npm test)"]},"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/opt/audit.sh"}]},"#));
        assert!(written.contains(&format!(r#"{{"type":"command","command":"/opt/audit.sh"}}]}},{OUR_GROUP}],"Notification":[{{"hooks":[{{"type":"command","command":"say done"}}]}}],"SessionStart":"#)));
        assert!(written.ends_with(&format!(r#""SessionEnd":[{OUR_GROUP}]}},"theme":"dark"}}"#)));
        assert!(coverage(&settings).iter().all(|(_, present)| *present));

        add_hooks(&mut settings, COMMAND).unwrap();
        assert_eq!(json(&settings), written);
    }

    #[test]
    fn an_older_entry_of_ours_is_replaced() {
        let mut settings = node("{}");
        add_hooks(
            &mut settings,
            "'/old/place/recorder' hook --agent claude-code",
        )
        .unwrap();
        add_hooks(&mut settings, COMMAND).unwrap();
        assert_eq!(settings, hooks_block(COMMAND));
    }

    #[test]
    fn removing_our_hooks_restores_the_settings() {
        let mut settings = node(EXISTING);
        add_hooks(&mut settings, COMMAND).unwrap();
        assert!(remove_hooks(&mut settings).unwrap());
        assert_eq!(json(&settings), EXISTING);
        assert!(!remove_hooks(&mut settings).unwrap());
        let mut only_ours = hooks_block(COMMAND);
        assert!(remove_hooks(&mut only_ours).unwrap());
        assert_eq!(json(&only_ours), "{}");
    }

    #[test]
    fn hooks_of_other_tools_are_never_taken_for_ours() {
        let others = r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/bin/other hook --agent claude-code"},{"type":"command","command":"recorder-wrapper hook --agent claude-code"},{"type":"http","command":"recorder hook --agent claude-code"}]}]}}"#;
        let mut settings = node(others);
        assert!(!remove_hooks(&mut settings).unwrap());
        assert_eq!(json(&settings), others);
        assert!(coverage(&settings).iter().all(|(_, present)| !*present));
    }

    #[test]
    fn settings_with_an_unexpected_shape_are_refused() {
        for odd in ["[]", r#"{"hooks":[]}"#, r#"{"hooks":{"PreToolUse":{}}}"#] {
            assert!(matches!(
                add_hooks(&mut node(odd), COMMAND),
                Err(SettingsError::Shape(_))
            ));
        }
        assert!(matches!(
            remove_hooks(&mut node("[]")),
            Err(SettingsError::Shape(_))
        ));
    }

    #[test]
    fn writing_keeps_one_backup_and_the_file_mode() {
        let scratch = TestDir::new();
        let path = scratch.path().join("settings.json");
        assert!(read(&path).unwrap().is_none());
        assert!(write(&path, &node(r#"{"a":1}"#)).unwrap().is_none());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let backup = write(&path, &node(r#"{"a":2}"#)).unwrap().unwrap();
        assert_eq!(read(&backup).unwrap().unwrap(), node(r#"{"a":1}"#));
        assert!(write(&path, &node(r#"{"a":3}"#)).unwrap().is_none());
        assert_eq!(read(&backup).unwrap().unwrap(), node(r#"{"a":1}"#));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\n  \"a\": 3\n}\n");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(!scratch.path().join("settings.json.scrutari-tmp").exists());
    }

    #[test]
    fn a_settings_file_behind_a_symbolic_link_stays_a_link() {
        let scratch = TestDir::new();
        let real = scratch.path().join("dotfiles-settings.json");
        let link = scratch.path().join("settings.json");
        fs::write(&real, "{}").unwrap();
        symlink(&real, &link).unwrap();
        write(&link, &node(r#"{"a":1}"#)).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(read(&real).unwrap().unwrap(), node(r#"{"a":1}"#));
    }

    #[test]
    fn a_file_that_is_not_json_is_reported_and_an_empty_one_reads_as_empty() {
        let scratch = TestDir::new();
        let path = scratch.path().join("settings.json");
        fs::write(&path, "{ // comment\n}").unwrap();
        assert!(matches!(
            read(&path),
            Err(SettingsError::NotJson { line: 1, .. })
        ));
        fs::write(&path, "  \n").unwrap();
        assert_eq!(read(&path).unwrap().unwrap(), node("{}"));
    }
}
