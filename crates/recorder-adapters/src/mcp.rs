//! Reads the lines of an MCP session that pass through the recording proxy. A line is
//! one JSON-RPC message. Only tool calls and their replies become rows.

use recorder_core::content::Detail;
use recorder_core::hash::HmacSha256;
use recorder_core::label::Label;
use recorder_core::row::{
    RowData, SOURCE_MCP_PROXY, SessionStart, SessionStop, ToolCall, ToolResult,
};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::event::{AdapterError, Capture, bounded, lenient, text};

const CALL_METHOD: &str = "tools/call";
const TOOL_PREFIX: &str = "mcp__";
const TOOL_SEPARATOR: &str = "__";
const INPUT_REQUIRED: &str = "input_required";
const NO_ID: &str = "null";
const REFUSAL_HEAD: &str = r#"{"jsonrpc":"2.0","id":"#;
const REFUSAL_TAIL: &str = r#","error":{"code":-32000,"message":"scrutari-recorder could not record this tool call, so the call was not sent to the server"}}"#;

const MAX_ID_BYTES: usize = 256;
const MAX_CALL_ID_BYTES: usize = 128;
const MAX_TOOL_NAME_BYTES: usize = 128;
const MAX_LABEL_BYTES: usize = 128;

/// The id of a request, in the form a reply is matched by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MessageId {
    Text(String),
    Number(String),
}

impl MessageId {
    /// Nothing for an id that is absent, null, not a text or a number, or too long to keep.
    fn read(raw: &RawValue) -> Option<Self> {
        let raw = raw.get();
        if raw.len() > MAX_ID_BYTES {
            return None;
        }
        if raw.starts_with('"') {
            return serde_json::from_str(raw).ok().map(Self::Text);
        }
        serde_json::from_str::<serde_json::Number>(raw)
            .ok()
            .map(|_| Self::Number(raw.to_owned()))
    }

    fn as_text(&self) -> &str {
        match self {
            Self::Text(text) | Self::Number(text) => text,
        }
    }
}

/// What the agent says about itself, in either form of the protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientStated {
    pub name: Option<String>,
    pub version: Option<String>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRequest<'a> {
    pub id: Option<MessageId>,
    /// The id as sent, for an answer under it.
    pub raw_id: Option<&'a str>,
    pub tool: String,
    pub input: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLine<'a> {
    pub client: ClientStated,
    pub call: Option<CallRequest<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply<'a> {
    pub id: MessageId,
    pub output: &'a str,
    pub ok: Option<bool>,
}

#[derive(Deserialize)]
struct Message<'a> {
    #[serde(default, borrow)]
    id: Option<&'a RawValue>,
    #[serde(default, deserialize_with = "text")]
    method: Option<String>,
    #[serde(default, borrow)]
    params: Option<&'a RawValue>,
    #[serde(default, borrow)]
    result: Option<&'a RawValue>,
    #[serde(default, borrow)]
    error: Option<&'a RawValue>,
}

#[derive(Default, Deserialize)]
struct Params<'a> {
    #[serde(default, deserialize_with = "text")]
    name: Option<String>,
    #[serde(default, borrow)]
    arguments: Option<&'a RawValue>,
    #[serde(default, rename = "_meta", borrow)]
    meta: Option<&'a RawValue>,
    #[serde(default, rename = "clientInfo", borrow)]
    client_info: Option<&'a RawValue>,
    #[serde(default, rename = "protocolVersion", deserialize_with = "text")]
    protocol_version: Option<String>,
}

#[derive(Deserialize)]
struct Meta<'a> {
    #[serde(
        default,
        rename = "io.modelcontextprotocol/protocolVersion",
        deserialize_with = "text"
    )]
    protocol_version: Option<String>,
    #[serde(default, rename = "io.modelcontextprotocol/clientInfo", borrow)]
    client_info: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct ClientInfo {
    #[serde(default, deserialize_with = "text")]
    name: Option<String>,
    #[serde(default, deserialize_with = "text")]
    version: Option<String>,
}

#[derive(Deserialize)]
struct ResultFlags {
    #[serde(default, rename = "isError", deserialize_with = "lenient")]
    is_error: Option<bool>,
    #[serde(default, rename = "resultType", deserialize_with = "text")]
    result_type: Option<String>,
}

/// The fields of a JSON object. An array is never read as fields by position.
fn object<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Option<T> {
    let raw = raw.get();
    raw.starts_with('{')
        .then(|| serde_json::from_str(raw).ok())
        .flatten()
}

fn message(line: &[u8]) -> Result<Message<'_>, AdapterError> {
    let first_byte = line.iter().find(|byte| !byte.is_ascii_whitespace());
    if first_byte != Some(&b'{') {
        return Err(AdapterError::NotAnObject);
    }
    serde_json::from_slice(line).map_err(|error| AdapterError::malformed(&error))
}

pub fn read_agent_line(line: &[u8]) -> Result<AgentLine<'_>, AdapterError> {
    let message = message(line)?;
    let readable = message.params.and_then(object::<Params<'_>>);
    let input = match &readable {
        Some(params) => params.arguments.map_or("", RawValue::get),
        None => message.params.map_or("", RawValue::get),
    };
    let params = readable.unwrap_or_default();
    let call = (message.method.as_deref() == Some(CALL_METHOD)).then(|| {
        let id = message.id.and_then(MessageId::read);
        CallRequest {
            raw_id: id.as_ref().and(message.id).map(RawValue::get),
            id,
            tool: bounded(params.name.unwrap_or_default(), MAX_TOOL_NAME_BYTES),
            input,
        }
    });
    let (meta_protocol, meta_client) = params
        .meta
        .and_then(object::<Meta<'_>>)
        .map_or((None, None), |meta| {
            (meta.protocol_version, meta.client_info)
        });
    let client_info = meta_client
        .or(params.client_info)
        .and_then(object::<ClientInfo>);
    let (name, version) = client_info.map_or((None, None), |info| (info.name, info.version));
    Ok(AgentLine {
        client: ClientStated {
            name: label(name),
            version: label(version),
            protocol: label(meta_protocol.or(params.protocol_version)),
        },
        call,
    })
}

/// The reply a line from the server holds, when it is one a call can be matched to.
pub fn read_server_line(line: &[u8]) -> Result<Option<Reply<'_>>, AdapterError> {
    let message = message(line)?;
    if message.method.is_some() {
        return Ok(None);
    }
    let Some(id) = message.id.and_then(MessageId::read) else {
        return Ok(None);
    };
    let reply = match (message.result, message.error) {
        (_, Some(error)) => Reply {
            id,
            output: error.get(),
            ok: Some(false),
        },
        (Some(result), None) => Reply {
            id,
            output: result.get(),
            ok: outcome(result),
        },
        (None, None) => return Ok(None),
    };
    Ok(Some(reply))
}

fn outcome(result: &RawValue) -> Option<bool> {
    let flags = object::<ResultFlags>(result)?;
    if flags.result_type.as_deref() == Some(INPUT_REQUIRED) {
        return None;
    }
    Some(flags.is_error != Some(true))
}

fn label(value: Option<String>) -> Option<String> {
    value.map(|value| bounded(value, MAX_LABEL_BYTES))
}

/// The name a proxied tool is recorded under. It is the form Claude Code gives MCP
/// tools, so one reader groups both by server.
pub fn tool_name(server: &Label, tool: &str) -> String {
    [TOOL_PREFIX, server.as_str(), TOOL_SEPARATOR, tool].concat()
}

pub fn session_start(server: &Label, run: Option<&Label>, client: ClientStated) -> RowData {
    RowData::SessionStart(SessionStart {
        agent_version: client.version,
        source: Some(SOURCE_MCP_PROXY.to_owned()),
        server: Some(server.as_str().to_owned()),
        client: client.name,
        protocol: client.protocol,
        run: run.map(|run| run.as_str().to_owned()),
        ..SessionStart::default()
    })
}

pub fn session_stop(reason: &str) -> RowData {
    RowData::SessionStop(SessionStop {
        reason: Some(reason.to_owned()),
        transcript: None,
    })
}

pub fn tool_call<M: HmacSha256>(
    server: &Label,
    call: &CallRequest<'_>,
    capture: &Capture<'_, M>,
) -> (RowData, Option<Detail>) {
    let captured = capture.content(call.input);
    let row = RowData::ToolCall(ToolCall {
        tool: tool_name(server, &call.tool),
        call_id: call.id.as_ref().map(call_id),
        input: captured.content,
        permission_mode: None,
    });
    (row, captured.detail)
}

pub fn tool_result<M: HmacSha256>(
    tool: String,
    reply: &Reply<'_>,
    capture: &Capture<'_, M>,
) -> (RowData, Option<Detail>) {
    let captured = capture.content(reply.output);
    let row = RowData::ToolResult(ToolResult {
        tool,
        call_id: Some(call_id(&reply.id)),
        output: captured.content,
        ok: reply.ok,
    });
    (row, captured.detail)
}

fn call_id(id: &MessageId) -> String {
    bounded(id.as_text().to_owned(), MAX_CALL_ID_BYTES)
}

/// The one message the proxy writes itself: the answer to a call it did not pass on.
/// It is one line and holds nothing from the call but its id.
pub fn refusal(raw_id: Option<&str>) -> String {
    [REFUSAL_HEAD, raw_id.unwrap_or(NO_ID), REFUSAL_TAIL, "\n"].concat()
}

#[cfg(test)]
mod tests {
    use recorder_core::content::ContentPolicy;
    use recorder_core::hash::Digest;
    use recorder_core::label::Label;
    use recorder_core::redact::Redactor;
    use recorder_core::row::RowData;

    use super::{
        ClientStated, MessageId, read_agent_line, read_server_line, refusal, session_start,
        tool_call, tool_name, tool_result,
    };
    use crate::event::{AdapterError, Capture};

    fn files() -> Label {
        Label::parse("files").unwrap()
    }

    fn fake_mac(_key: &[u8], bytes: &[u8]) -> Digest {
        let mut digest = [0u8; 32];
        digest[0] = u8::try_from(bytes.len() % 251).unwrap();
        digest
    }

    #[test]
    fn a_call_in_the_current_form_is_read_with_what_the_agent_states() {
        let line = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path": "/etc/hosts"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"billing","version":"1.2.0"}}}}"#;
        let read = read_agent_line(line).unwrap();
        assert_eq!(
            read.client,
            ClientStated {
                name: Some("billing".to_owned()),
                version: Some("1.2.0".to_owned()),
                protocol: Some("2026-07-28".to_owned()),
            }
        );
        let call = read.call.unwrap();
        assert_eq!(call.id, Some(MessageId::Number("7".to_owned())));
        assert_eq!(call.raw_id, Some("7"));
        assert_eq!(call.tool, "read_file");
        assert_eq!(call.input, r#"{"path": "/etc/hosts"}"#);
    }

    #[test]
    fn the_older_opening_request_states_the_client_and_is_no_call() {
        let line = br#"{"jsonrpc":"2.0","id":"a-1","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"desk","version":"0.9"}}}"#;
        let read = read_agent_line(line).unwrap();
        assert_eq!(read.call, None);
        assert_eq!(read.client.name.as_deref(), Some("desk"));
        assert_eq!(read.client.version.as_deref(), Some("0.9"));
        assert_eq!(read.client.protocol.as_deref(), Some("2025-06-18"));
        let plain = read_agent_line(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert_eq!(plain.unwrap().client, ClientStated::default());
    }

    #[test]
    fn a_call_is_kept_whatever_shape_its_parts_have() {
        let odd = br#"{"id":"x","method":"tools/call","params":["not","an","object"]}"#;
        let call = read_agent_line(odd).unwrap().call.unwrap();
        assert_eq!(call.tool, "");
        assert_eq!(call.input, r#"["not","an","object"]"#);
        assert_eq!(call.id, Some(MessageId::Text("x".to_owned())));
        assert_eq!(call.raw_id, Some(r#""x""#));

        let mixed = br#"{"id":null,"method":"tools/call","params":{"name":5,"_meta":["2026-07-28"],"clientInfo":["desk","0.9"]}}"#;
        let read = read_agent_line(mixed).unwrap();
        assert_eq!(read.client, ClientStated::default());
        let call = read.call.unwrap();
        assert_eq!((call.id, call.raw_id), (None, None));
        assert_eq!((call.tool.as_str(), call.input), ("", ""));

        let bare = read_agent_line(br#"{"method":"tools/call"}"#).unwrap();
        assert_eq!(bare.call.unwrap().input, "");

        let long_id = format!(r#"{{"id":"{}","method":"tools/call"}}"#, "i".repeat(300));
        let call = read_agent_line(long_id.as_bytes()).unwrap().call.unwrap();
        assert_eq!((call.id, call.raw_id), (None, None));

        let long_name = format!(
            r#"{{"id":1,"method":"tools/call","params":{{"name":"{}"}}}}"#,
            "n".repeat(300)
        );
        let call = read_agent_line(long_name.as_bytes()).unwrap().call.unwrap();
        assert_eq!(call.tool.len(), 128);
    }

    #[test]
    fn a_line_that_is_not_one_object_is_refused() {
        for line in [&b"[]"[..], b"  [{\"method\":\"tools/call\"}]", b"7", b""] {
            assert_eq!(read_agent_line(line), Err(AdapterError::NotAnObject));
            assert_eq!(read_server_line(line), Err(AdapterError::NotAnObject));
        }
        assert!(matches!(
            read_agent_line(b"{\"method\":"),
            Err(AdapterError::Malformed { .. })
        ));
    }

    #[test]
    fn replies_are_read_with_their_outcome() {
        let reply = |line: &'static str| read_server_line(line.as_bytes()).unwrap();
        let done = reply(
            r#"{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete","content":[],"isError":false}}"#,
        )
        .unwrap();
        assert_eq!(done.id, MessageId::Number("7".to_owned()));
        assert_eq!(done.ok, Some(true));
        assert_eq!(
            done.output,
            r#"{"resultType":"complete","content":[],"isError":false}"#
        );
        let older = reply(r#"{"id":"a","result":{"content":[]}}"#).unwrap();
        assert_eq!(older.id, MessageId::Text("a".to_owned()));
        assert_eq!(older.ok, Some(true));
        let failed = reply(r#"{"id":7,"result":{"content":[],"isError":true}}"#).unwrap();
        assert_eq!(failed.ok, Some(false));
        let waits =
            reply(r#"{"id":7,"result":{"resultType":"input_required","inputRequests":{}}}"#);
        assert_eq!(waits.unwrap().ok, None);
        let refused =
            reply(r#"{"id":7,"error":{"code":-32602,"message":"Unknown tool"}}"#).unwrap();
        assert_eq!(refused.ok, Some(false));
        assert_eq!(
            refused.output,
            r#"{"code":-32602,"message":"Unknown tool"}"#
        );
        assert_eq!(reply(r#"{"id":7,"result":"text"}"#).unwrap().ok, None);
        assert_eq!(reply(r#"{"id":7,"result":[true]}"#).unwrap().ok, None);
    }

    #[test]
    fn lines_that_answer_no_call_are_not_replies() {
        for line in [
            r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":7}"#,
            r#"{"jsonrpc":"2.0","id":[7],"result":{}}"#,
        ] {
            assert_eq!(read_server_line(line.as_bytes()), Ok(None), "{line}");
        }
    }

    #[test]
    fn an_id_matches_its_reply_whatever_its_escapes() {
        let call = read_agent_line(br#"{"id":"a\u0062c","method":"tools/call"}"#)
            .unwrap()
            .call
            .unwrap();
        let reply = read_server_line(br#"{"id":"abc","result":{}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(call.id, Some(reply.id));
        let text = read_server_line(br#"{"id":"7","result":{}}"#).unwrap();
        let number = read_server_line(br#"{"id":7,"result":{}}"#).unwrap();
        assert_ne!(text.unwrap().id, number.unwrap().id);
    }

    #[test]
    fn rows_name_the_server_and_hold_no_text() {
        let redactor = Redactor::new(&[]).unwrap();
        let capture = Capture {
            policy: ContentPolicy::default(),
            redactor: &redactor,
            mac: &fake_mac,
            key: [7u8; 32],
        };
        assert_eq!(tool_name(&files(), "read_file"), "mcp__files__read_file");
        let line = br#"{"id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/a"}}}"#;
        let call = read_agent_line(line).unwrap().call.unwrap();
        let (row, detail) = tool_call(&files(), &call, &capture);
        let RowData::ToolCall(stored) = row else {
            panic!("not a tool call row");
        };
        assert_eq!(stored.tool, "mcp__files__read_file");
        assert_eq!(stored.call_id.as_deref(), Some("7"));
        assert_eq!(stored.input.bytes, 17);
        assert_eq!(detail.unwrap().text, r#"{"path":"/tmp/a"}"#);

        let reply = read_server_line(br#"{"id":7,"result":{"isError":true}}"#)
            .unwrap()
            .unwrap();
        let (row, _) = tool_result(stored.tool, &reply, &capture);
        let RowData::ToolResult(stored) = row else {
            panic!("not a tool result row");
        };
        assert_eq!(stored.tool, "mcp__files__read_file");
        assert_eq!(stored.call_id.as_deref(), Some("7"));
        assert_eq!(stored.ok, Some(false));

        let RowData::SessionStart(start) = session_start(&files(), None, ClientStated::default())
        else {
            panic!("not a session start row");
        };
        assert_eq!(start.source.as_deref(), Some("mcp"));
        assert_eq!(start.server.as_deref(), Some("files"));
        assert_eq!(start.run, None);
        let run = Label::parse("run-7").unwrap();
        let RowData::SessionStart(joined) =
            session_start(&files(), Some(&run), ClientStated::default())
        else {
            panic!("not a session start row");
        };
        assert_eq!(joined.run.as_deref(), Some("run-7"));
        let written = serde_json::to_string(&RowData::SessionStart(joined)).unwrap();
        assert!(written.contains(r#""run":"run-7""#), "{written}");
        assert!(
            !serde_json::to_string(&RowData::SessionStart(start))
                .unwrap()
                .contains("run")
        );
    }

    #[test]
    fn the_refusal_is_one_line_under_the_id_of_the_call() {
        let answer = refusal(Some(r#""a-1""#));
        assert!(answer.ends_with('\n'));
        assert_eq!(answer.matches('\n').count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(parsed["id"], "a-1");
        assert_eq!(parsed["error"]["code"], -32000);
        let unknown: serde_json::Value = serde_json::from_str(&refusal(None)).unwrap();
        assert!(unknown["id"].is_null());
    }
}
