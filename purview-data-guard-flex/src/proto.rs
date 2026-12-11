// Copyright 2026 The purview-data-guard authors. Licensed under Apache-2.0.
//! Protocol detection, text extraction (what is sent to Purview) and agent-readable block
//! replies. Pure functions, unit-tested without the PDK host.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Number, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Mcp,
    A2a,
    Llm,
    Http,
}

impl Proto {
    pub fn as_str(&self) -> &'static str {
        match self {
            Proto::Mcp => "mcp",
            Proto::A2a => "a2a",
            Proto::Llm => "llm",
            Proto::Http => "http",
        }
    }
}

pub struct ReqInfo<'a> {
    pub path: &'a str,
    pub mcp_header: bool,
    pub a2a_header: bool,
    pub body: Option<&'a Value>,
}

/// Detect the payload shape. An explicit `protocol` config always wins over 'auto'.
/// A2A JSON-RPC methods: v0.3 (`message/*`, `tasks/*`, `agent/getAuthenticatedExtendedCard`) and
/// v1.0 (PascalCase, e.g. `SendMessage`, `GetTask`). Rule T3: detected by method, not only by
/// the `a2a-version` header, so legacy v0.3 clients without the header are recognised too.
pub fn is_a2a_method(method: &str) -> bool {
    method.starts_with("message/")
        || method.starts_with("tasks/")
        || method == "agent/getAuthenticatedExtendedCard"
        || matches!(
            method,
            "SendMessage"
                | "SendStreamingMessage"
                | "GetTask"
                | "ListTasks"
                | "CancelTask"
                | "SubscribeToTask"
                | "CreateTaskPushNotificationConfig"
                | "GetTaskPushNotificationConfig"
                | "ListTaskPushNotificationConfig"
                | "DeleteTaskPushNotificationConfig"
                | "GetExtendedAgentCard"
        )
}

pub fn detect(configured: &str, r: &ReqInfo) -> Proto {
    match configured {
        "mcp" => return Proto::Mcp,
        "a2a" => return Proto::A2a,
        "llm" => return Proto::Llm,
        "http" => return Proto::Http,
        _ => {}
    }
    let method = r
        .body
        .and_then(|b| b.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_rpc = r.body.and_then(|b| b.get("jsonrpc")).is_some();
    if r.mcp_header
        || (is_rpc
            && (method.starts_with("tools/")
                || method.starts_with("resources/")
                || method.starts_with("prompts/")
                || method == "initialize"))
    {
        return Proto::Mcp;
    }
    if r.a2a_header || (is_rpc && is_a2a_method(method)) {
        return Proto::A2a;
    }
    if r.body
        .is_some_and(|b| b.get("messages").is_some_and(Value::is_array) && b.get("model").is_some())
        || r.path.ends_with("/chat/completions")
        || r.path.ends_with("/responses")
    {
        return Proto::Llm;
    }
    Proto::Http
}

/// What a request carries that Purview should evaluate.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Extract {
    /// The governed operation (MCP tool name, A2A method, model, HTTP path). Used for
    /// asset mapping and evidence; never sent to Purview as content.
    pub operation: String,
    /// Text that represents the prompt / arguments. Empty means nothing to inspect.
    pub text: String,
    /// True for calls that carry user or agent content (tools/call, message/send, chat).
    /// Discovery calls (initialize, tools/list, agent card) are not inspected.
    pub inspect: bool,
}

fn push(out: &mut String, s: &str) {
    if s.is_empty() {
        return;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(s);
}

/// Collect every string leaf of a JSON value (keys included as "key: value" for context).
pub fn flatten_strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => push(out, s),
        Value::Array(a) => a.iter().for_each(|x| flatten_strings(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                match x {
                    Value::String(s) => push(out, &format!("{k}: {s}")),
                    Value::Number(n) => push(out, &format!("{k}: {n}")),
                    _ => flatten_strings(x, out),
                }
            }
        }
        Value::Number(n) => push(out, &n.to_string()),
        _ => {}
    }
}

/// A2A message parts (v0.3 `kind:text` and v1 `text` parts), incl. data parts.
fn a2a_parts(msg: &Value, out: &mut String) {
    if let Some(parts) = msg.get("parts").and_then(Value::as_array) {
        for p in parts {
            if let Some(t) = p.get("text").and_then(Value::as_str) {
                push(out, t);
            } else if let Some(d) = p.get("data") {
                flatten_strings(d, out);
            }
        }
    }
}

pub fn extract_request(proto: Proto, path: &str, body: Option<&Value>) -> Extract {
    let b = match body {
        Some(b) => b,
        None => {
            return Extract {
                operation: path.to_string(),
                text: String::new(),
                inspect: false,
            }
        }
    };
    let mut text = String::new();
    match proto {
        Proto::Mcp => {
            let method = b.get("method").and_then(Value::as_str).unwrap_or("");
            match method {
                "tools/call" => {
                    let name = b
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if let Some(args) = b.pointer("/params/arguments") {
                        flatten_strings(args, &mut text);
                    }
                    Extract {
                        operation: name,
                        text,
                        inspect: true,
                    }
                }
                "prompts/get" => {
                    let name = b
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if let Some(args) = b.pointer("/params/arguments") {
                        flatten_strings(args, &mut text);
                    }
                    Extract {
                        operation: format!("prompt:{name}"),
                        text,
                        inspect: true,
                    }
                }
                "resources/read" => {
                    let uri = b
                        .pointer("/params/uri")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    Extract {
                        operation: format!("resource:{uri}"),
                        text,
                        inspect: true,
                    }
                }
                other => Extract {
                    operation: other.to_string(),
                    text,
                    inspect: false,
                },
            }
        }
        Proto::A2a => {
            let method = b
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(m) = b.pointer("/params/message") {
                a2a_parts(m, &mut text);
            } else if let Some(m) = b.get("message") {
                a2a_parts(m, &mut text); // HTTP+JSON binding
            }
            let inspect = !text.is_empty();
            Extract {
                operation: if method.is_empty() {
                    path.to_string()
                } else {
                    method
                },
                text,
                inspect,
            }
        }
        Proto::Llm => {
            let model = b
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(msgs) = b.get("messages").and_then(Value::as_array) {
                for m in msgs {
                    match m.get("content") {
                        Some(Value::String(s)) => push(&mut text, s),
                        Some(Value::Array(parts)) => parts
                            .iter()
                            .filter_map(|p| p.get("text").and_then(Value::as_str))
                            .for_each(|t| push(&mut text, t)),
                        _ => {}
                    }
                }
            } else if let Some(input) = b.get("input") {
                flatten_strings(input, &mut text); // Responses API
            }
            Extract {
                operation: format!("model:{model}"),
                text,
                inspect: true,
            }
        }
        Proto::Http => {
            flatten_strings(b, &mut text);
            let inspect = !text.is_empty();
            Extract {
                operation: path.to_string(),
                text,
                inspect,
            }
        }
    }
}

/// Text of a response that Purview should evaluate (activity downloadText).
pub fn extract_response(proto: Proto, body: &Value) -> String {
    let mut text = String::new();
    match proto {
        Proto::Mcp => {
            if let Some(content) = body.pointer("/result/content").and_then(Value::as_array) {
                for c in content {
                    if let Some(t) = c.get("text").and_then(Value::as_str) {
                        push(&mut text, t);
                    } else if let Some(r) = c.pointer("/resource/text").and_then(Value::as_str) {
                        push(&mut text, r);
                    }
                }
            }
            if let Some(sc) = body.pointer("/result/structuredContent") {
                flatten_strings(sc, &mut text);
            }
            if let Some(contents) = body.pointer("/result/contents").and_then(Value::as_array) {
                contents
                    .iter()
                    .filter_map(|c| c.get("text").and_then(Value::as_str))
                    .for_each(|t| push(&mut text, t));
            }
            if let Some(msgs) = body.pointer("/result/messages").and_then(Value::as_array) {
                msgs.iter()
                    .filter_map(|m| m.pointer("/content/text").and_then(Value::as_str))
                    .for_each(|t| push(&mut text, t));
            }
        }
        Proto::A2a => {
            let r = body.get("result").unwrap_or(body);
            a2a_parts(r, &mut text); // direct Message result
            if let Some(m) = r.get("message") {
                a2a_parts(m, &mut text);
            }
            if let Some(m) = r.pointer("/status/message") {
                a2a_parts(m, &mut text);
            }
            if let Some(arts) = r.get("artifacts").and_then(Value::as_array) {
                arts.iter().for_each(|a| a2a_parts(a, &mut text));
            }
            if let Some(task) = r.get("task") {
                if let Some(arts) = task.get("artifacts").and_then(Value::as_array) {
                    arts.iter().for_each(|a| a2a_parts(a, &mut text));
                }
            }
        }
        Proto::Llm => {
            if let Some(ch) = body.get("choices").and_then(Value::as_array) {
                ch.iter()
                    .filter_map(|c| c.pointer("/message/content").and_then(Value::as_str))
                    .for_each(|t| push(&mut text, t));
            }
            if let Some(out) = body.get("output").and_then(Value::as_array) {
                for o in out {
                    if let Some(cs) = o.get("content").and_then(Value::as_array) {
                        cs.iter()
                            .filter_map(|c| c.get("text").and_then(Value::as_str))
                            .for_each(|t| push(&mut text, t));
                    }
                }
            }
        }
        Proto::Http => flatten_strings(body, &mut text),
    }
    text
}

/// Truncate on a char boundary. Returns (text, truncated).
pub fn truncate(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

/// JSON parse that REJECTS duplicate object keys. A parser differential (policy sees the
/// last "name", upstream executes the first) would let a caller pick an unmasked tool
/// name while the server runs a masked one (red-team R10).
pub fn parse_strict(bytes: &[u8]) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let v = Strict::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(v.0)
}

struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!(
                    "duplicate key '{}'",
                    k.chars().take(32).collect::<String>()
                )));
            }
            let Strict(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// A JSON-RPC batch (array of request objects). MCP 2025-06-18 removed batching; a batch
/// would hide tools/call entries from per-call inspection (red-team R11).
/// True when a body that failed strict parsing still looks like JSON to a lenient parser:
/// a UTF-8/UTF-16 BOM, leading whitespace before '{' or '[', or a "jsonrpc" member anywhere.
pub fn looks_like_json(raw: &[u8]) -> bool {
    let mut b = raw;
    for bom in [&b"\xef\xbb\xbf"[..], &b"\xff\xfe"[..], &b"\xfe\xff"[..]] {
        if b.starts_with(bom) {
            return true;
        }
    }
    while let Some((c, rest)) = b.split_first() {
        if c.is_ascii_whitespace() || *c == 0 {
            b = rest;
        } else {
            break;
        }
    }
    matches!(b.first(), Some(b'{') | Some(b'['))
        || raw.windows(9).any(|w| w == b"\"jsonrpc\"")
        || raw.windows(7).any(|w| w == b"jsonrpc")
}

/// One server-sent event: the non-data lines (event:, id:, retry:, comments) kept verbatim,
/// and the joined data payload.
#[derive(Debug, Clone, PartialEq)]
pub struct SseEvent {
    pub other: Vec<String>,
    pub data: String,
}

/// Parses a complete, buffered text/event-stream body. Events without data are dropped.
/// Returns None for a body that is not valid UTF-8 or has no data events.
pub fn parse_sse(raw: &[u8]) -> Option<Vec<SseEvent>> {
    let text = std::str::from_utf8(raw).ok()?;
    let norm = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = vec![];
    for block in norm.split("\n\n") {
        let mut other = vec![];
        let mut data: Vec<&str> = vec![];
        for line in block.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                data.push(d.strip_prefix(' ').unwrap_or(d));
            } else if !line.is_empty() {
                other.push(line.to_string());
            }
        }
        if !data.is_empty() {
            out.push(SseEvent {
                other,
                data: data.join("\n"),
            });
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Re-serialises SSE events with (masked) JSON payloads.
pub fn render_sse(events: &[SseEvent], docs: &[Value]) -> String {
    let mut s = String::new();
    for (e, d) in events.iter().zip(docs) {
        for l in &e.other {
            s.push_str(l);
            s.push('\n');
        }
        s.push_str("data: ");
        s.push_str(&d.to_string());
        s.push_str("\n\n");
    }
    s
}

pub fn is_jsonrpc_batch(v: &Value) -> bool {
    v.as_array().is_some_and(|a| {
        a.iter()
            .any(|x| x.get("jsonrpc").is_some() || x.get("method").is_some())
    })
}

pub struct Reply {
    pub status: u32,
    pub body: Vec<u8>,
    pub content_type: &'static str,
}

/// JSON-RPC error code used for policy blocks (implementation-defined server error range).
pub const RPC_BLOCK_CODE: i64 = -32010;

/// Agent-readable block reply. Never echoes the blocked content; `reason` is a short,
/// non-sensitive code such as "purview-dlp" or "classification:MICROSOFT.FINANCIAL.EU.IBAN"
/// is NOT used — only coarse reasons leave the gateway (red-team: no oracle).
/// Same reply with a different HTTP status; problem+json bodies carry the status too, so the
/// body is kept consistent with the status line.
pub fn with_status(r: Reply, status: u32) -> Reply {
    let body = if r.content_type == "application/problem+json" {
        match serde_json::from_slice::<Value>(&r.body) {
            Ok(mut v) => {
                v["status"] = json!(status);
                v.to_string().into_bytes()
            }
            Err(_) => r.body,
        }
    } else {
        r.body
    };
    Reply { status, body, ..r }
}

pub fn block_reply(
    proto: Proto,
    rpc_id: Option<&Value>,
    message: &str,
    reason: &str,
    tool_result_style: bool,
    direction: &str,
) -> Reply {
    let id = rpc_id.cloned().unwrap_or(Value::Null);
    let data = json!({"policy": "purview-data-guard", "reason": reason, "direction": direction});
    match proto {
        Proto::Mcp if tool_result_style && rpc_id.is_some() => Reply {
            status: 200,
            content_type: "application/json",
            body: json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":message}],"isError":true,"_meta":{"purview-data-guard":data}}}).to_string().into_bytes(),
        },
        Proto::Mcp | Proto::A2a => Reply {
            status: 200,
            content_type: "application/json",
            body: json!({"jsonrpc":"2.0","id":id,"error":{"code":RPC_BLOCK_CODE,"message":message,"data":data}}).to_string().into_bytes(),
        },
        Proto::Llm => Reply {
            status: 403,
            content_type: "application/json",
            body: json!({"error":{"message":message,"type":"policy_violation","code":"content_blocked","param":Value::Null}}).to_string().into_bytes(),
        },
        Proto::Http => Reply {
            status: 403,
            content_type: "application/problem+json",
            body: json!({"type":"about:blank","title":"Blocked by data protection policy","status":403,"detail":message,"reason":reason}).to_string().into_bytes(),
        },
    }
}

#[cfg(test)]
mod t {
    use super::*;

    #[test]
    fn with_status_keeps_problem_json_consistent() {
        let r = with_status(
            block_reply(
                Proto::Http,
                None,
                "m",
                "malformed-request",
                false,
                "request",
            ),
            400,
        );
        assert_eq!(r.status, 400);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["status"], 400);
    }

    #[test]
    fn detects_protocols() {
        let mcp = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}});
        let a2a = json!({"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[]}}});
        let llm = json!({"model":"gpt","messages":[]});
        let r = |b| ReqInfo {
            path: "/",
            mcp_header: false,
            a2a_header: false,
            body: Some(b),
        };
        assert_eq!(detect("auto", &r(&mcp)), Proto::Mcp);
        assert_eq!(detect("auto", &r(&a2a)), Proto::A2a);
        assert_eq!(detect("auto", &r(&llm)), Proto::Llm);
        let plain = json!({"a":1});
        assert_eq!(detect("auto", &r(&plain)), Proto::Http);
        assert_eq!(detect("mcp", &r(&llm)), Proto::Mcp, "explicit config wins");
    }

    #[test]
    fn extracts_mcp_tool_args_and_skips_discovery() {
        let b = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_customer","arguments":{"q":"IBAN DE89370400440532013000","n":3}}});
        let e = extract_request(Proto::Mcp, "/mcp", Some(&b));
        assert_eq!(e.operation, "get_customer");
        assert!(e.inspect);
        assert!(e.text.contains("q: IBAN DE89370400440532013000"));
        assert!(e.text.contains("n: 3"));
        let l = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
        assert!(!extract_request(Proto::Mcp, "/mcp", Some(&l)).inspect);
    }

    #[test]
    fn extracts_a2a_llm_and_responses() {
        let a = json!({"jsonrpc":"2.0","id":"1","method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"data","data":{"iban":"X"}}]}}});
        let e = extract_request(Proto::A2a, "/", Some(&a));
        assert_eq!(e.text, "hello\niban: X");
        let l = json!({"model":"m","messages":[{"role":"user","content":"secret"},{"role":"user","content":[{"type":"text","text":"two"}]}]});
        assert_eq!(
            extract_request(Proto::Llm, "/v1/chat/completions", Some(&l)).text,
            "secret\ntwo"
        );
        let mr = json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"row1"}],"structuredContent":{"iban":"DE1"}}});
        assert_eq!(extract_response(Proto::Mcp, &mr), "row1\niban: DE1");
        let lr = json!({"choices":[{"message":{"content":"answer"}}]});
        assert_eq!(extract_response(Proto::Llm, &lr), "answer");
        let ar = json!({"jsonrpc":"2.0","id":1,"result":{"kind":"task","status":{"state":"completed","message":{"parts":[{"kind":"text","text":"done"}]}},"artifacts":[{"parts":[{"kind":"text","text":"art"}]}]}});
        assert_eq!(extract_response(Proto::A2a, &ar), "done\nart");
    }

    #[test]
    fn strict_parser_rejects_duplicates_and_batches_detected() {
        assert!(parse_strict(br#"{"params":{"name":"a","name":"b"}}"#).is_err());
        assert!(parse_strict(br#"{"a":1} trailing"#).is_err());
        let v = parse_strict(br#"{"a":[1,2.5,"x",null,true,{"b":{}}]}"#).unwrap();
        assert_eq!(v, json!({"a":[1,2.5,"x",null,true,{"b":{}}]}));
        assert!(is_jsonrpc_batch(
            &json!([{"jsonrpc":"2.0","method":"tools/call"}])
        ));
        assert!(!is_jsonrpc_batch(&json!([1, 2])));
        assert!(!is_jsonrpc_batch(&json!({"jsonrpc":"2.0"})));
    }

    #[test]
    fn truncates_on_char_boundary() {
        let (t, tr) = truncate("äöü", 3);
        assert!(tr);
        assert_eq!(t, "ä");
        assert_eq!(truncate("abc", 10), ("abc".to_string(), false));
    }

    #[test]
    fn block_reply_never_echoes_content_and_keeps_id() {
        let r = block_reply(
            Proto::Mcp,
            Some(&json!(7)),
            "blocked",
            "purview-dlp",
            true,
            "request",
        );
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["result"]["isError"], true);
        let r = block_reply(
            Proto::Mcp,
            Some(&json!(7)),
            "blocked",
            "purview-dlp",
            false,
            "request",
        );
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["error"]["code"], RPC_BLOCK_CODE);
        assert_eq!(
            block_reply(Proto::Llm, None, "b", "r", true, "response").status,
            403
        );
    }
}
