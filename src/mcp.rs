//! One OPC UA server for an AI agent: a [Model Context Protocol](https://modelcontextprotocol.io) server whose tools
//! are the operations of this crate.
//!
//! An agent that gets an error tends to try again. For a write or a method call that is the accident, so every tool
//! answers with an outcome the agent can act on: `done`, `not_done` (nothing was changed, the call may be repeated) or
//! `unknown` (the request left and nothing says whether it took effect: look first). See [`crate::Outcome`].
//!
//! What the agent may change is decided by the person who starts the server, not by the agent: without
//! [`Server::allow_write`] and [`Server::allow_call`] it reads, browses and waits, and nothing else. One server speaks
//! to one OPC UA server, with the security of [`Options`].
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use opcua_once::{mcp::Server, Options};
//!
//! let server = Server::new("opc.tcp://192.168.0.10:4840", Options::default())?.allow_write("ns=2;s=Line1.Setpoint")?;
//! server.serve(tokio::io::BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await?;
//! # Ok(()) }
//! ```
use crate::{node_id, run, Address, Error, Op, Options, Outcome, Wait, OBJECTS};
use opcua::types::NodeId;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// The revisions of the protocol this server speaks, the newest first.
const VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// A wait an agent starts ends by itself: after this many seconds when it does not say, and never later than [`LONGEST`].
const WITHIN: f64 = 30.0;
const LONGEST: f64 = 3600.0;

const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const PARSE_ERROR: i64 = -32700;

/// A Model Context Protocol server for the OPC UA server at one address.
pub struct Server {
    url: String,
    options: Options,
    writable: Vec<NodeId>,
    callable: Vec<NodeId>,
}

fn error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message.into() } })
}

/// Does this message ask for something that changes the plant? Those are done one after the other, in the order they
/// came in.
fn changes(message: &Value) -> bool {
    message["method"] == "tools/call" && matches!(message["params"]["name"].as_str(), Some("write" | "call"))
}

/// The arguments of one tool call. A name the tool does not know is a mistake, not something to pass over: `nodeId`
/// for `node` would otherwise read the default.
struct Arguments<'a>(&'a Map<String, Value>);

impl<'a> Arguments<'a> {
    fn of(tool: &str, given: &'a Map<String, Value>, known: &[&str]) -> Result<Arguments<'a>, Error> {
        match given.keys().find(|k| !known.contains(&k.as_str())) {
            Some(k) => Err(Error::not_done(format!("{tool} takes no '{k}' (it takes {})", known.join(", ")))),
            None => Ok(Arguments(given)),
        }
    }

    fn any(&self, key: &str) -> Option<&'a Value> {
        self.0.get(key).filter(|v| !v.is_null())
    }

    fn text(&self, key: &str) -> Result<&'a str, Error> {
        match self.0.get(key) {
            Some(Value::String(s)) => Ok(s),
            Some(other) => Err(Error::not_done(format!("'{key}' is text, {other} is none"))),
            None => Err(Error::not_done(format!("'{key}' is missing"))),
        }
    }

    fn seconds(&self, key: &str, default: f64, most: f64) -> Result<Duration, Error> {
        let n = match self.any(key) {
            None => default,
            Some(v) => v.as_f64().filter(|n| *n > 0.0 && *n <= most).ok_or_else(|| Error::not_done(format!("'{key}' is a number above 0 and at most {most}, {v} is none")))?,
        };
        Ok(Duration::from_secs_f64(n))
    }
}

impl Server {
    /// A server that reads, browses and waits on the OPC UA server at `url` (`opc.tcp://host[:4840][/path]`).
    pub fn new(url: &str, options: Options) -> Result<Server, Error> {
        Address::parse(url)?;
        Ok(Server { url: url.to_string(), options, writable: Vec::new(), callable: Vec::new() })
    }

    /// The agent may write this node.
    pub fn allow_write(mut self, node: &str) -> Result<Server, Error> {
        self.writable.push(node_id(node, "a node that may be written")?);
        Ok(self)
    }

    /// The agent may call this method, on any object.
    pub fn allow_call(mut self, method: &str) -> Result<Server, Error> {
        self.callable.push(node_id(method, "a method that may be called")?);
        Ok(self)
    }

    fn listed(nodes: &[NodeId]) -> String {
        nodes.iter().map(NodeId::to_string).collect::<Vec<_>>().join(", ")
    }

    /// Is `node` on `list`? Decided here, before any connection: an agent cannot talk its way past it.
    fn allowed(list: &[NodeId], node: &str, what: &str, done: &str, option: &str) -> Result<(), Error> {
        let id = node_id(node, what)?;
        if list.contains(&id) {
            return Ok(());
        }
        let may = if list.is_empty() { format!("this server lets nothing be {done}") } else { format!("this server only lets these be {done}: {}", Self::listed(list)) };
        Err(Error::not_done(format!("{id} may not be {done}: {may}. That is decided by the person who started the server ({option}), not by a tool call; nothing was sent")))
    }

    fn tools(&self) -> Value {
        let node = json!({ "type": "string", "description": "The NodeId, e.g. ns=2;s=Line1.Speed or ns=3;i=1042" });
        let outcome = "The answer has an outcome: done, not_done (nothing was changed, the call may be repeated once the cause is fixed) or unknown (the request left and nothing says whether it took effect: do not repeat it, read what it would have changed or ask a person).";
        let mut tools = vec![
            json!({
                "name": "read",
                "title": "Read a node",
                "description": "Read the value of one node of the OPC UA server. Numbers, booleans, text and lists arrive as JSON, a DateTime as RFC 3339 text, a node without a value as null.",
                "inputSchema": { "type": "object", "properties": { "node": node }, "required": ["node"], "additionalProperties": false },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            }),
            json!({
                "name": "browse",
                "title": "List what is below a node",
                "description": "List the nodes below a node: for each its NodeId, its name and its class (object, variable, method). Without a node it starts at the Objects folder, where every server keeps what it offers. Variables can be read, objects browsed further.",
                "inputSchema": { "type": "object", "properties": { "node": { "type": "string", "description": "The NodeId to look below; the Objects folder (i=85) when left out" } }, "additionalProperties": false },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            }),
            json!({
                "name": "wait",
                "title": "Wait until a node holds a value",
                "description": "Read a node again and again until its value fulfils a condition, and answer with the value that did. Ends with not_done when the condition did not hold in time. Use it instead of reading in a loop.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "node": node,
                        "until": { "description": "The condition: a value the node must hold (true, 5, \"auto\"), or an object of operators that must all hold: {\"equals\": v}, {\"above\": n}, {\"below\": n}, {\"min\": n} (at least), {\"max\": n} (at most), e.g. {\"min\": 30, \"below\": 60}" },
                        "within_seconds": { "type": "number", "description": format!("Give up after this many seconds ({WITHIN} when left out, at most {LONGEST})"), "exclusiveMinimum": 0, "maximum": LONGEST },
                        "every_ms": { "type": "integer", "description": "Milliseconds between two reads (500 when left out, at least 10)", "minimum": 10 },
                        "edge": { "type": "boolean", "description": "Wait for the change: the condition must first not hold, then hold" },
                    },
                    "required": ["node", "until"],
                    "additionalProperties": false,
                },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            }),
        ];
        if !self.writable.is_empty() {
            tools.push(json!({
                "name": "write",
                "title": "Write a value to a node",
                "description": format!("Write a value to a node of the plant. It is sent as the type the node has and refused when it does not fit (40000 for an Int16, \"5\" for a number); nothing is rounded. Only these nodes may be written: {}. {outcome}", Self::listed(&self.writable)),
                "inputSchema": { "type": "object", "properties": { "node": node, "value": { "description": "The value as JSON: a number, a boolean, text or a list" } }, "required": ["node", "value"], "additionalProperties": false },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false },
            }));
        }
        if !self.callable.is_empty() {
            tools.push(json!({
                "name": "call",
                "title": "Call a method",
                "description": format!("Call a method of the plant and answer with its output (null when there is none, a list when there are several). The inputs are sent as the types the method declares. Only these methods may be called: {}. {outcome}", Self::listed(&self.callable)),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "object": { "type": "string", "description": "The NodeId of the object the method is called on" },
                        "method": { "type": "string", "description": "The NodeId of the method" },
                        "inputs": { "type": "array", "description": "The inputs in the order the method declares them; none when left out" },
                    },
                    "required": ["object", "method"],
                    "additionalProperties": false,
                },
                "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false },
            }));
        }
        Value::Array(tools)
    }

    async fn operate(&self, tool: &str, given: &Map<String, Value>) -> Result<Value, Error> {
        let (url, o) = (self.url.as_str(), &self.options);
        match tool {
            "read" => run(url, Arguments::of(tool, given, &["node"])?.text("node")?, Op::Read, o).await,
            "browse" => {
                let a = Arguments::of(tool, given, &["node"])?;
                run(url, if a.any("node").is_some() { a.text("node")? } else { OBJECTS }, Op::Browse, o).await
            }
            "wait" => {
                let a = Arguments::of(tool, given, &["node", "until", "within_seconds", "every_ms", "edge"])?;
                let until = given.get("until").ok_or_else(|| Error::not_done("'until' is missing"))?.clone();
                let every = match a.any("every_ms") {
                    None => Duration::from_millis(500),
                    Some(v) => Duration::from_millis(v.as_u64().ok_or_else(|| Error::not_done(format!("'every_ms' is a whole number of milliseconds, {v} is none")))?),
                };
                let edge = match a.any("edge") {
                    None => false,
                    Some(v) => v.as_bool().ok_or_else(|| Error::not_done(format!("'edge' is true or false, {v} is neither")))?,
                };
                run(url, a.text("node")?, Op::Wait(Wait { until, every, edge, within: Some(a.seconds("within_seconds", WITHIN, LONGEST)?) }), o).await
            }
            "write" => {
                let a = Arguments::of(tool, given, &["node", "value"])?;
                let (node, value) = (a.text("node")?, given.get("value").ok_or_else(|| Error::not_done("'value' is missing"))?);
                Self::allowed(&self.writable, node, "the node", "written", "--allow-write")?;
                run(url, node, Op::Write(value.clone()), o).await
            }
            "call" => {
                let a = Arguments::of(tool, given, &["object", "method", "inputs"])?;
                let (object, method) = (a.text("object")?, a.text("method")?);
                let inputs = match a.any("inputs") {
                    None => Vec::new(),
                    Some(Value::Array(list)) => list.clone(),
                    Some(other) => return Err(Error::not_done(format!("'inputs' is a list, {other} is none"))),
                };
                Self::allowed(&self.callable, method, "the method", "called", "--allow-call")?;
                run(url, method, Op::Call { object: object.to_string(), inputs }, o).await
            }
            _ => unreachable!("the tool was looked up before"),
        }
    }

    /// The result of a tool call: the same as text and as structured content, so that an agent reads the outcome
    /// whichever of the two its client shows it.
    fn result(tool: &str, done: Result<Value, Error>) -> Value {
        let changing = matches!(tool, "write" | "call");
        let (said, failed) = match done {
            Ok(value) => (json!({ "outcome": "done", "value": value }), false),
            Err(e) => {
                let (outcome, advice) = match (e.outcome(), changing) {
                    (Outcome::Unknown, _) => {
                        ("unknown", "The request left, and nothing says whether it took effect. Do not send it again: that may do it twice. Read what it would have changed to find out, or ask a person.")
                    }
                    (Outcome::NotDone, true) => ("not_done", "Nothing was changed. The same call may be sent again once the cause is fixed."),
                    (Outcome::NotDone, false) => ("not_done", "This tool changes nothing; it may be called again."),
                };
                (json!({ "outcome": outcome, "may_retry": e.may_retry(), "status": e.status().map(|s| s.to_string()), "message": e.message(), "advice": advice }), true)
            }
        };
        json!({ "content": [{ "type": "text", "text": said.to_string() }], "structuredContent": said, "isError": failed })
    }

    /// Answer one message of the protocol. `None` when the message wants no answer: a notification, or an answer to
    /// something this server never asked.
    pub async fn handle(&self, message: &Value) -> Option<Value> {
        let Some(request) = message.as_object() else { return Some(error(Value::Null, INVALID_REQUEST, "a message is one JSON object")) };
        let id = request.get("id").filter(|id| !id.is_null()).cloned();
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            let answered = request.contains_key("result") || request.contains_key("error");
            return (!answered).then(|| error(id.unwrap_or(Value::Null), INVALID_REQUEST, "a request names a method"));
        };
        let id = id?; // a notification
        let params = request.get("params").unwrap_or(&Value::Null);
        let result = match method {
            "initialize" => {
                let asked = params["protocolVersion"].as_str().unwrap_or_default();
                let changing = match (self.writable.is_empty(), self.callable.is_empty()) {
                    (true, true) => "It changes nothing: it reads, browses and waits.".to_string(),
                    _ => "It may write the nodes and call the methods its tools name, and no others. Such a tool answers with an outcome: done; not_done (nothing was changed, the call may be repeated once the cause is fixed); or unknown (the request left and nothing says whether it took effect). Never repeat a call whose outcome is unknown: read what it would have changed, or ask a person.".to_string(),
                };
                json!({
                    "protocolVersion": if VERSIONS.contains(&asked) { asked } else { VERSIONS[0] },
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "opcua-once", "title": "OPC UA (opcua-once)", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": format!("Values of the OPC UA server at {}. Start with browse to find nodes. {changing}", self.url),
                })
            }
            "ping" => json!({}),
            "tools/list" => json!({ "tools": self.tools() }),
            "tools/call" => {
                let empty = Map::new();
                let given = match &params["arguments"] {
                    Value::Null => &empty,
                    Value::Object(m) => m,
                    _ => return Some(error(id, INVALID_PARAMS, "the arguments of a tool are an object")),
                };
                match params["name"].as_str() {
                    Some(tool @ ("read" | "browse" | "wait" | "write" | "call")) => Self::result(tool, self.operate(tool, given).await),
                    Some(other) => return Some(error(id, INVALID_PARAMS, format!("unknown tool '{other}'"))),
                    None => return Some(error(id, INVALID_PARAMS, "tools/call names a tool")),
                }
            }
            other => return Some(error(id, METHOD_NOT_FOUND, format!("unknown method '{other}'"))),
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    /// Serve until `reader` ends: one message per line in, one per line out, as the protocol's stdio transport has it.
    ///
    /// Reads, browses and waits run beside each other, and the client may cancel them. Writes and calls are done one
    /// after the other in the order they came in, and are never cancelled: once one left, its answer is the only thing
    /// that says what became of it. Everything that was asked is answered before this returns.
    pub async fn serve<R, W>(self, reader: R, writer: W) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        async fn send<W: AsyncWrite + Unpin>(out: &tokio::sync::Mutex<W>, message: &Value) {
            let mut out = out.lock().await;
            // a client that is gone is noticed when the reader ends
            let _ = out.write_all(format!("{message}\n").as_bytes()).await;
            let _ = out.flush().await;
        }

        let (server, out) = (Arc::new(self), Arc::new(tokio::sync::Mutex::new(writer)));
        let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<Value>();
        let changing = tokio::spawn({
            let (server, out) = (server.clone(), out.clone());
            async move {
                while let Some(message) = queued.recv().await {
                    if let Some(answer) = server.handle(&message).await {
                        send(&out, &answer).await;
                    }
                }
            }
        });
        // what may be cancelled, by the id of its request
        let running: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>> = Arc::default();
        let mut reading = tokio::task::JoinSet::new();
        let mut lines = reader.lines();
        while let Some(line) = lines.next_line().await? {
            while reading.try_join_next().is_some() {}
            if line.trim().is_empty() {
                continue;
            }
            let message: Value = match serde_json::from_str(&line) {
                Ok(message) => message,
                Err(e) => {
                    send(&out, &error(Value::Null, PARSE_ERROR, format!("no JSON: {e}"))).await;
                    continue;
                }
            };
            if message["method"] == "notifications/cancelled" {
                if let Some(task) = running.lock().unwrap().remove(&message["params"]["requestId"].to_string()) {
                    task.abort();
                }
                continue;
            }
            if changes(&message) {
                let _ = queue.send(message);
                continue;
            }
            let key = message.get("id").filter(|id| !id.is_null()).map(Value::to_string);
            let mut known = running.lock().unwrap(); // held until the task is known, so that it cannot end unknown
            let task = reading.spawn({
                let (server, out, running, key) = (server.clone(), out.clone(), running.clone(), key.clone());
                async move {
                    let answer = server.handle(&message).await;
                    if let Some(key) = &key {
                        running.lock().unwrap().remove(key);
                    }
                    if let Some(answer) = answer {
                        send(&out, &answer).await;
                    }
                }
            });
            if let Some(key) = key {
                known.insert(key, task);
            }
        }
        drop(queue);
        let _ = changing.await;
        while reading.join_next().await.is_some() {}
        Ok(())
    }
}
