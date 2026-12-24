use recorder_core::hash::HmacSha256;
use recorder_core::row::{Agent, Prompt, RowData, SessionStart, SessionStop, ToolCall, ToolResult};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::event::{AdapterError, AgentEvent, Capture, bounded};

pub const RECORDED_EVENTS: [&str; 6] = [
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "SessionEnd",
];

const MAX_SESSION_BYTES: usize = 128;
const MAX_CWD_BYTES: usize = 4_096;
const MAX_TOOL_NAME_BYTES: usize = 256;
const MAX_CALL_ID_BYTES: usize = 128;
const MAX_LABEL_BYTES: usize = 128;
const MAX_PATH_BYTES: usize = 4_096;

#[derive(Deserialize)]
struct HookInput<'a> {
    #[serde(default, deserialize_with = "text")]
    hook_event_name: Option<String>,
    #[serde(default, deserialize_with = "text")]
    session_id: Option<String>,
    #[serde(default, deserialize_with = "text")]
    cwd: Option<String>,
    #[serde(default, deserialize_with = "text")]
    transcript_path: Option<String>,
    #[serde(default, deserialize_with = "text")]
    source: Option<String>,
    #[serde(default, deserialize_with = "text")]
    model: Option<String>,
    #[serde(default, deserialize_with = "text")]
    prompt: Option<String>,
    #[serde(default, deserialize_with = "text")]
    tool_name: Option<String>,
    #[serde(default, deserialize_with = "text")]
    tool_use_id: Option<String>,
    #[serde(default, deserialize_with = "text")]
    permission_mode: Option<String>,
    #[serde(default, borrow)]
    tool_input: Option<&'a RawValue>,
    #[serde(default, borrow)]
    tool_response: Option<&'a RawValue>,
    #[serde(default, deserialize_with = "text")]
    error: Option<String>,
    #[serde(default, deserialize_with = "text")]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TextOrOther {
    Text(String),
    Other(IgnoredAny),
}

pub(crate) fn text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Ok(match TextOrOther::deserialize(deserializer)? {
        TextOrOther::Text(text) => Some(text),
        TextOrOther::Other(_) => None,
    })
}

pub fn parse<M: HmacSha256>(
    input: &[u8],
    capture: &Capture<'_, M>,
) -> Result<Option<AgentEvent>, AdapterError> {
    let first_byte = input.iter().find(|byte| !byte.is_ascii_whitespace());
    if first_byte != Some(&b'{') {
        return Err(AdapterError::NotAnObject);
    }
    let event: HookInput<'_> =
        serde_json::from_slice(input).map_err(|error| AdapterError::malformed(&error))?;
    let name = event
        .hook_event_name
        .as_deref()
        .ok_or(AdapterError::NoEventName)?;
    let tool = || {
        bounded(
            event.tool_name.clone().unwrap_or_default(),
            MAX_TOOL_NAME_BYTES,
        )
    };
    let call_id = || {
        event
            .tool_use_id
            .clone()
            .map(|id| bounded(id, MAX_CALL_ID_BYTES))
    };
    let mut transcript_path = None;
    let mut detail = None;
    let mut content = |raw: &str| {
        let captured = capture.content(raw);
        detail = captured.detail;
        captured.content
    };
    let data = match name {
        "SessionStart" => RowData::SessionStart(SessionStart {
            agent_version: None,
            model: label(event.model),
            source: label(event.source),
        }),
        "UserPromptSubmit" => RowData::Prompt(Prompt {
            content: content(event.prompt.as_deref().unwrap_or_default()),
        }),
        "PreToolUse" => RowData::ToolCall(ToolCall {
            tool: tool(),
            call_id: call_id(),
            input: content(event.tool_input.map_or("", RawValue::get)),
            permission_mode: label(event.permission_mode),
        }),
        "PostToolUse" => RowData::ToolResult(ToolResult {
            tool: tool(),
            call_id: call_id(),
            output: content(&response_text(event.tool_response)),
            ok: Some(true),
        }),
        "PostToolUseFailure" => RowData::ToolResult(ToolResult {
            tool: tool(),
            call_id: call_id(),
            output: content(event.error.as_deref().unwrap_or_default()),
            ok: Some(false),
        }),
        "SessionEnd" => {
            transcript_path = event
                .transcript_path
                .filter(|path| path.len() <= MAX_PATH_BYTES);
            RowData::SessionStop(SessionStop {
                reason: label(event.reason),
                transcript: None,
            })
        }
        _ => return Ok(None),
    };
    Ok(Some(AgentEvent {
        agent: Agent::ClaudeCode,
        session: bounded(event.session_id.unwrap_or_default(), MAX_SESSION_BYTES),
        cwd: bounded(event.cwd.unwrap_or_default(), MAX_CWD_BYTES),
        data,
        detail,
        transcript_path,
    }))
}

fn label(value: Option<String>) -> Option<String> {
    value.map(|value| bounded(value, MAX_LABEL_BYTES))
}

fn response_text(response: Option<&RawValue>) -> String {
    let Some(raw) = response.map(RawValue::get) else {
        return String::new();
    };
    serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_owned())
}

#[cfg(test)]
mod tests {
    use recorder_core::content::{ContentMode, ContentPolicy};
    use recorder_core::hash::Digest;
    use recorder_core::redact::Redactor;
    use recorder_core::row::{Agent, RowData};

    use super::{RECORDED_EVENTS, parse};
    use crate::event::{AdapterError, AgentEvent, Capture};

    fn fixed_mac(_: &[u8], _: &[u8]) -> Digest {
        [7u8; 32]
    }

    fn kept_text(event: &AgentEvent) -> Option<&str> {
        event.detail.as_ref().map(|detail| detail.text.as_str())
    }

    fn parse_with(input: &str, policy: ContentPolicy) -> Result<Option<AgentEvent>, AdapterError> {
        let redactor = Redactor::with_default_rules().unwrap();
        let capture = Capture {
            policy,
            redactor: &redactor,
            mac: &fixed_mac,
            key: [3u8; 32],
        };
        parse(input.as_bytes(), &capture)
    }

    fn event(input: &str) -> AgentEvent {
        parse_with(input, ContentPolicy::default())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn a_session_start_keeps_the_source_and_model() {
        let event = event(
            r#"{"session_id":"abc123","transcript_path":"/Users/dev/.claude/projects/p/abc123.jsonl","cwd":"/Users/dev/repo","hook_event_name":"SessionStart","source":"startup","model":"claude-opus-5"}"#,
        );
        assert_eq!(event.agent, Agent::ClaudeCode);
        assert_eq!(event.session, "abc123");
        assert_eq!(event.cwd, "/Users/dev/repo");
        assert!(event.transcript_path.is_none());
        let RowData::SessionStart(start) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(start.source.as_deref(), Some("startup"));
        assert_eq!(start.model.as_deref(), Some("claude-opus-5"));
    }

    #[test]
    fn a_prompt_is_redacted_before_it_is_stored() {
        let secret = ["hunter2", "-long-value"].concat();
        let event = event(&format!(
            r#"{{"session_id":"abc123","cwd":"/repo","permission_mode":"default","hook_event_name":"UserPromptSubmit","prompt":"deploy with password = {secret}"}}"#
        ));
        let stored = kept_text(&event).unwrap();
        assert!(stored.starts_with("deploy with password = [REDACTED:"));
        assert!(!stored.contains(&secret));
        let RowData::Prompt(prompt) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(prompt.content.redactions, 1);
    }

    #[test]
    fn a_tool_call_keeps_the_input_exactly_as_sent() {
        let event = event(
            r#"{"session_id":"abc123","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{ "timeout":120000,  "command":"npm test" },"tool_use_id":"toolu_01ABC"}"#,
        );
        assert_eq!(
            kept_text(&event),
            Some(r#"{ "timeout":120000,  "command":"npm test" }"#)
        );
        let RowData::ToolCall(call) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(call.tool, "Bash");
        assert_eq!(call.call_id.as_deref(), Some("toolu_01ABC"));
        assert_eq!(call.input.bytes, 43);
        assert_eq!(call.permission_mode, None);
    }

    #[test]
    fn a_tool_call_keeps_the_permission_mode_it_ran_under() {
        let event = event(
            r#"{"session_id":"abc123","cwd":"/repo","permission_mode":"bypassPermissions","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"toolu_01ABC"}"#,
        );
        let RowData::ToolCall(call) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(call.permission_mode.as_deref(), Some("bypassPermissions"));
    }

    #[test]
    fn a_tool_result_is_marked_as_succeeded() {
        let object = event(
            r#"{"session_id":"abc123","hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{"file_path":"/repo/a.txt"},"tool_response":{"filePath":"/repo/a.txt","type":"create"},"tool_use_id":"toolu_01ABC","duration_ms":12}"#,
        );
        assert_eq!(
            kept_text(&object),
            Some(r#"{"filePath":"/repo/a.txt","type":"create"}"#)
        );
        let RowData::ToolResult(result) = object.data else {
            panic!("wrong kind")
        };
        assert_eq!(result.ok, Some(true));
        let string = event(
            r#"{"session_id":"abc123","hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":"line one\nline two"}"#,
        );
        assert_eq!(kept_text(&string), Some("line one\nline two"));
    }

    #[test]
    fn a_failed_tool_call_stores_the_error() {
        let event = event(
            r#"{"session_id":"abc123","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"npm test"},"tool_use_id":"toolu_01ABC","error":"Exit code 1\nError: Cannot find module 'express'","is_interrupt":false}"#,
        );
        assert!(kept_text(&event).unwrap().starts_with("Exit code 1"));
        let RowData::ToolResult(result) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(result.ok, Some(false));
    }

    #[test]
    fn a_session_end_carries_the_reason_and_the_transcript_path() {
        let event = event(
            r#"{"session_id":"abc123","transcript_path":"/Users/dev/.claude/projects/p/abc123.jsonl","cwd":"/repo","hook_event_name":"SessionEnd","reason":"other"}"#,
        );
        assert_eq!(
            event.transcript_path.as_deref(),
            Some("/Users/dev/.claude/projects/p/abc123.jsonl")
        );
        let RowData::SessionStop(stop) = event.data else {
            panic!("wrong kind")
        };
        assert_eq!(stop.reason.as_deref(), Some("other"));
        assert!(stop.transcript.is_none());
    }

    #[test]
    fn large_content_and_fingerprint_mode_keep_no_text() {
        let input = r#"{"hook_event_name":"UserPromptSubmit","prompt":"this prompt is longer than sixteen bytes"}"#;
        for policy in [
            ContentPolicy {
                mode: ContentMode::Redacted,
                max_bytes: 16,
            },
            ContentPolicy {
                mode: ContentMode::Fingerprint,
                max_bytes: 1_000,
            },
        ] {
            let event = parse_with(input, policy).unwrap().unwrap();
            assert!(event.detail.is_none());
            let RowData::Prompt(prompt) = event.data else {
                panic!("wrong kind")
            };
            assert_eq!(prompt.content.bytes, 40);
        }
    }

    #[test]
    fn events_the_recorder_does_not_record_are_skipped() {
        for name in ["Stop", "Notification", "SubagentStop", "PreCompact"] {
            let input = format!(r#"{{"session_id":"abc123","hook_event_name":"{name}"}}"#);
            assert_eq!(parse_with(&input, ContentPolicy::default()), Ok(None));
        }
        for name in RECORDED_EVENTS {
            let input = format!(r#"{{"session_id":"abc123","hook_event_name":"{name}"}}"#);
            assert!(
                parse_with(&input, ContentPolicy::default())
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn fields_of_the_wrong_type_are_ignored_and_long_ones_are_cut() {
        let long_session = "s".repeat(500);
        let event = event(&format!(
            r#"{{"session_id":"{long_session}","cwd":42,"model":["x"],"hook_event_name":"SessionStart","source":null,"extra":{{"nested":true}}}}"#
        ));
        assert_eq!(event.session.len(), 128);
        assert_eq!(event.cwd, "");
        let RowData::SessionStart(start) = event.data else {
            panic!("wrong kind")
        };
        assert!(start.model.is_none());
        assert!(start.source.is_none());
    }

    #[test]
    fn input_that_is_not_an_event_is_refused_without_echoing_it() {
        let secret = ["sk", "-live-", "0123456789abcdef"].concat();
        let broken = format!(r#"{{"hook_event_name":"UserPromptSubmit","prompt":"{secret}"#);
        let error = parse_with(&broken, ContentPolicy::default()).unwrap_err();
        assert!(matches!(error, AdapterError::Malformed { .. }));
        assert!(!error.to_string().contains(&secret));
        for not_an_object in [
            format!(r#"["{secret}"]"#),
            format!(r#""{secret}""#),
            String::new(),
        ] {
            assert_eq!(
                parse_with(&not_an_object, ContentPolicy::default()),
                Err(AdapterError::NotAnObject)
            );
        }
        assert_eq!(
            parse_with(r#"{"session_id":"abc123"}"#, ContentPolicy::default()),
            Err(AdapterError::NoEventName)
        );
    }
}
