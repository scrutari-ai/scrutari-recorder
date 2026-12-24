use recorder_core::receipt::{ToolClass, ToolInput};
use serde::Deserialize;

use crate::claude_code::text;
use crate::event::bounded;

pub const MODES_WITHOUT_PERMISSION_CHECKS: [&str; 1] = ["bypassPermissions"];

const MCP_PREFIX: &str = "mcp__";
const MCP_SEPARATOR: &str = "__";
const MAX_HOST_BYTES: usize = 253;

pub fn tool_class(tool: &str) -> ToolClass {
    match tool {
        "Bash" => ToolClass::Command,
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => ToolClass::FileChange,
        "Read" => ToolClass::FileRead,
        "WebFetch" => ToolClass::WebFetch,
        "WebSearch" => ToolClass::WebSearch,
        "Task" | "Agent" => ToolClass::Subagent,
        other => other
            .strip_prefix(MCP_PREFIX)
            .and_then(|rest| rest.split(MCP_SEPARATOR).next())
            .filter(|server| !server.is_empty())
            .map_or(ToolClass::Other, |server| ToolClass::Mcp(server.to_owned())),
    }
}

#[derive(Deserialize)]
struct InputFields {
    #[serde(default, deserialize_with = "text")]
    command: Option<String>,
    #[serde(default, deserialize_with = "text")]
    file_path: Option<String>,
    #[serde(default, deserialize_with = "text")]
    notebook_path: Option<String>,
    #[serde(default, deserialize_with = "text")]
    url: Option<String>,
}

pub fn tool_input(input_json: &str) -> Option<ToolInput> {
    if !input_json.trim_start().starts_with('{') {
        return None;
    }
    let fields: InputFields = serde_json::from_str(input_json).ok()?;
    Some(ToolInput {
        command: fields.command,
        path: fields.file_path.or(fields.notebook_path),
        host: fields.url.as_deref().and_then(host_of),
    })
}

fn host_of(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host_and_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next()?,
        None => host_and_port.split(':').next()?,
    };
    (!host.is_empty()).then(|| bounded(host.to_ascii_lowercase(), MAX_HOST_BYTES))
}

#[cfg(test)]
mod tests {
    use recorder_core::receipt::{ToolClass, ToolInput};

    use super::{tool_class, tool_input};

    #[test]
    fn tools_are_sorted_into_what_the_receipt_counts() {
        assert_eq!(tool_class("Bash"), ToolClass::Command);
        for tool in ["Edit", "Write", "MultiEdit", "NotebookEdit"] {
            assert_eq!(tool_class(tool), ToolClass::FileChange);
        }
        assert_eq!(tool_class("Read"), ToolClass::FileRead);
        assert_eq!(tool_class("WebFetch"), ToolClass::WebFetch);
        assert_eq!(tool_class("WebSearch"), ToolClass::WebSearch);
        assert_eq!(tool_class("Agent"), ToolClass::Subagent);
        assert_eq!(
            tool_class("mcp__github__create_issue"),
            ToolClass::Mcp("github".to_owned())
        );
        for tool in ["Grep", "TodoWrite", "mcp__", "mcp____x", ""] {
            assert_eq!(tool_class(tool), ToolClass::Other);
        }
    }

    #[test]
    fn the_fields_the_receipt_needs_are_read_from_a_tool_input() {
        assert_eq!(
            tool_input(r#"{"command":"npm test","timeout":120000}"#),
            Some(ToolInput {
                command: Some("npm test".to_owned()),
                ..ToolInput::default()
            })
        );
        let edit = tool_input(r#"{"file_path":"/repo/a.rs","old_string":"a","new_string":"b"}"#);
        assert_eq!(edit.unwrap().path.as_deref(), Some("/repo/a.rs"));
        let notebook = tool_input(r#"{"notebook_path":"/repo/n.ipynb"}"#);
        assert_eq!(notebook.unwrap().path.as_deref(), Some("/repo/n.ipynb"));
        assert_eq!(
            tool_input(r#"{"command":["not","text"]}"#),
            Some(ToolInput::default())
        );
        assert_eq!(tool_input("not json"), None);
        assert_eq!(tool_input("[1,2]"), None);
    }

    #[test]
    fn only_the_host_of_a_fetched_page_is_kept() {
        let host = |url: &str| {
            tool_input(&format!(r#"{{"url":"{url}","prompt":"summarize"}}"#))
                .unwrap()
                .host
        };
        assert_eq!(
            host("https://Docs.RS/regex/latest?x=1").as_deref(),
            Some("docs.rs")
        );
        assert_eq!(
            host("https://user:secret@example.com:8443/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(host("http://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(host("example.org/page").as_deref(), Some("example.org"));
        assert_eq!(host("https:///nothing"), None);
    }
}
