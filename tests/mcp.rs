//! The Model Context Protocol server against the plant in this process: what an agent is told about an operation,
//! what it may change, and the protocol on a pipe.
mod support;

use opcua::types::Variant;
use opcua_once::mcp::Server;
use serde_json::{json, Value};
use std::time::Duration;
use support::Hold;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

/// Call a tool; the structured content of its result and whether it is an error. The text an agent without structured
/// content reads says the same.
async fn tool(server: &Server, name: &str, arguments: Value) -> (Value, bool) {
    let answer = server.handle(&request(1, "tools/call", json!({ "name": name, "arguments": arguments }))).await.unwrap();
    let result = &answer["result"];
    assert!(answer["error"].is_null() && answer["id"] == 1, "{answer}");
    assert_eq!(serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(), result["structuredContent"], "{answer}");
    (result["structuredContent"].clone(), result["isError"].as_bool().unwrap())
}

fn done(value: Value) -> (Value, bool) {
    (json!({ "outcome": "done", "value": value }), false)
}

/// A failed call: `(outcome, may_retry, status, message)`.
async fn failed(server: &Server, name: &str, arguments: Value) -> (String, bool, Option<String>, String) {
    let (said, is_error) = tool(server, name, arguments).await;
    assert!(is_error && said["advice"].is_string(), "{said}");
    (said["outcome"].as_str().unwrap().to_string(), said["may_retry"].as_bool().unwrap(), said["status"].as_str().map(str::to_string), said["message"].as_str().unwrap().to_string())
}

fn names(list: &Value) -> Vec<&str> {
    list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn an_agent_is_offered_only_what_it_may_do() {
    let plant = support::start().await;
    let reading = Server::new(&plant.url, support::open()).unwrap();
    let hello = reading.handle(&request(0, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } }))).await.unwrap();
    assert_eq!(hello["result"]["protocolVersion"], "2025-06-18", "the revision the client asked for");
    assert_eq!(hello["result"]["serverInfo"]["name"], "opcua-once");
    assert!(hello["result"]["capabilities"]["tools"].is_object() && hello["result"]["instructions"].as_str().unwrap().contains("changes nothing"), "{hello}");
    let newer = reading.handle(&request(0, "initialize", json!({ "protocolVersion": "2099-01-01" }))).await.unwrap();
    assert_eq!(newer["result"]["protocolVersion"], "2025-11-25", "a revision unknown here: the newest this server speaks");
    assert_eq!(names(&reading.handle(&request(2, "tools/list", Value::Null)).await.unwrap()), ["read", "browse", "wait"]);

    let changing = Server::new(&plant.url, support::open()).unwrap().allow_write(&plant.node("Speed")).unwrap().allow_call(&plant.node("Add")).unwrap();
    let list = changing.handle(&request(2, "tools/list", json!({}))).await.unwrap();
    assert_eq!(names(&list), ["read", "browse", "wait", "write", "call"]);
    for t in list["result"]["tools"].as_array().unwrap() {
        let (name, changes) = (t["name"].as_str().unwrap(), matches!(t["name"].as_str(), Some("write" | "call")));
        assert_eq!(t["annotations"]["readOnlyHint"], json!(!changes), "{name}");
        assert!(t["inputSchema"]["type"] == "object" && t["description"].as_str().unwrap().contains("unknown") == changes, "{name}");
    }
    assert!(list["result"]["tools"][3]["description"].as_str().unwrap().contains(&plant.node("Speed")), "the agent is told which nodes");
    let hello = changing.handle(&request(0, "initialize", json!({}))).await.unwrap();
    assert!(hello["result"]["instructions"].as_str().unwrap().contains("Never repeat a call whose outcome is unknown"), "{hello}");

    assert!(Server::new("plc:4840", support::open()).is_err() && Server::new(&plant.url, support::open()).unwrap().allow_write("Speed").is_err(), "refused when the server is started");
}

#[tokio::test]
async fn it_reads_browses_and_waits() {
    let plant = std::sync::Arc::new(support::start().await);
    let server = Server::new(&plant.url, support::open()).unwrap();
    assert_eq!(tool(&server, "read", json!({ "node": plant.node("Speed") })).await, done(json!(12.5)));
    assert_eq!(tool(&server, "read", json!({ "node": plant.node("Temps") })).await, done(json!([20.5, 21.0, 19.75])));

    let (top, _) = tool(&server, "browse", json!({})).await;
    assert!(top["value"].as_array().unwrap().contains(&json!({ "node": plant.line(), "name": "Line1", "class": "object" })), "the Objects folder: {top}");
    let (line, _) = tool(&server, "browse", json!({ "node": plant.line() })).await;
    let below = line["value"].as_array().unwrap();
    assert!(below.contains(&json!({ "node": plant.node("Speed"), "name": "Line1.Speed", "class": "variable" })) && below.contains(&json!({ "node": plant.node("Move"), "name": "Move", "class": "method" })), "{line}");
    assert_eq!(below.len(), 11, "seven variables and four methods: {line}");
    assert_eq!(tool(&server, "browse", json!({ "node": plant.node("Speed") })).await, done(json!([])), "nothing below a variable");

    let later = plant.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        later.set("Speed", 31.5f64);
    });
    assert_eq!(tool(&server, "wait", json!({ "node": plant.node("Speed"), "until": { "min": 30 }, "every_ms": 20, "within_seconds": 20 })).await, done(json!(31.5)));

    // a failure of a tool that changes nothing is never unknown
    for (name, arguments, why) in [
        ("read", json!({ "node": "ns=9;s=Nowhere" }), "BadNodeIdUnknown"),
        ("browse", json!({ "node": "ns=9;s=Nowhere" }), "BadNodeIdUnknown"),
        ("read", json!({ "node": "Line1.Speed" }), "not a NodeId"),
        ("read", json!({}), "'node' is missing"),
        ("read", json!({ "nodeId": plant.node("Speed") }), "takes no 'nodeId'"),
        ("read", json!({ "node": 5 }), "'node' is text"),
        ("wait", json!({ "node": plant.node("Ready"), "until": true, "every_ms": 20, "within_seconds": 0.2 }), "did not hold within 0.2 s"),
        ("wait", json!({ "node": plant.node("Ready") }), "'until' is missing"),
        ("wait", json!({ "node": plant.node("Ready"), "until": { "over": 1 } }), "unknown operator"),
        ("wait", json!({ "node": plant.node("Ready"), "until": true, "within_seconds": 86400 }), "at most 3600"),
        ("wait", json!({ "node": plant.node("Ready"), "until": true, "edge": "yes" }), "'edge' is true or false"),
    ] {
        let (outcome, may_retry, _, message) = failed(&server, name, arguments.clone()).await;
        assert!(outcome == "not_done" && may_retry && message.contains(why), "{name} {arguments}: {message}");
    }
    let (_, _, status, _) = failed(&server, "read", json!({ "node": "ns=9;s=Nowhere" })).await;
    assert_eq!(status.as_deref(), Some("BadNodeIdUnknown"));
}

/// What may be changed is decided where the server is started. A call for anything else is refused here, before any
/// connection: the address is one where nobody listens, and the refusal does not get that far.
#[tokio::test]
async fn it_writes_and_calls_only_what_was_allowed() {
    let plant = support::start().await;
    let server = Server::new(&plant.url, support::open())
        .unwrap()
        .allow_write(&plant.node("Speed"))
        .unwrap()
        .allow_write(&plant.node("Count"))
        .unwrap()
        .allow_call(&plant.node("Move"))
        .unwrap()
        .allow_call(&plant.node("Jam"))
        .unwrap();

    assert_eq!(tool(&server, "write", json!({ "node": plant.node("Speed"), "value": 20 })).await, done(json!(20)));
    assert_eq!(plant.value("Speed"), Variant::Double(20.0));
    assert_eq!(tool(&server, "write", json!({ "node": format!("ns={};s=Line1.Count", plant.ns), "value": -3 })).await, done(json!(-3)));
    assert_eq!(tool(&server, "call", json!({ "object": plant.line(), "method": plant.node("Move"), "inputs": [40, "left"] })).await, done(json!([true, "left 40"])));

    for (name, arguments, why) in [
        ("write", json!({ "node": plant.node("Mode"), "value": "manual" }), "may not be written"),
        ("write", json!({ "node": plant.node("Ready"), "value": true }), "only lets these be written"),
        ("call", json!({ "object": plant.line(), "method": plant.node("Reset") }), "may not be called"),
        ("call", json!({ "object": plant.line(), "method": plant.node("Add"), "inputs": [1, 2] }), "--allow-call"),
        ("write", json!({ "node": plant.node("Count"), "value": 70000 }), "cannot be written as Int16"),
        ("write", json!({ "node": plant.node("Count"), "value": "9" }), "cannot be written as Int16"),
        ("write", json!({ "node": plant.node("Count") }), "'value' is missing"),
        ("call", json!({ "object": plant.line(), "method": plant.node("Move"), "inputs": [40] }), "takes 2 inputs, 1 given"),
        ("call", json!({ "object": plant.line(), "method": plant.node("Move"), "inputs": "40" }), "'inputs' is a list"),
    ] {
        let (outcome, may_retry, _, message) = failed(&server, name, arguments.clone()).await;
        assert!(outcome == "not_done" && may_retry && message.contains(why), "{name} {arguments}: {message}");
    }
    assert_eq!((plant.value("Mode"), plant.value("Ready"), plant.value("Count")), (Variant::String("auto".into()), Variant::Boolean(false), Variant::Int16(-3)));
    assert_eq!(*plant.moves.lock().unwrap(), [(40, "left".to_string())]);

    let nowhere = Server::new(&support::closed(), support::open()).unwrap();
    let (outcome, _, _, message) = failed(&nowhere, "write", json!({ "node": "ns=2;s=x", "value": 1 })).await;
    assert!(outcome == "not_done" && message.contains("lets nothing be written") && message.contains("nothing was sent"), "{message}");
    let unknown = nowhere.handle(&request(1, "tools/call", json!({ "name": "delete", "arguments": {} }))).await.unwrap();
    assert_eq!(unknown["error"]["code"], -32602, "{unknown}");
}

/// The answer an agent must not answer with a second try: the method acted and then failed, and a write whose request
/// or whose answer was lost. From here both silences look the same; in one of them the plant has the new value.
#[tokio::test]
async fn an_agent_is_told_when_nobody_knows_whether_it_happened() {
    let plant = support::start().await;
    let server = Server::new(&plant.url, support::open()).unwrap().allow_call(&plant.node("Jam")).unwrap();
    let (said, is_error) = tool(&server, "call", json!({ "object": plant.line(), "method": plant.node("Jam"), "inputs": [7] })).await;
    assert!(is_error && said["outcome"] == "unknown" && said["may_retry"] == false && said["status"] == "BadDeviceFailure", "{said}");
    assert!(said["advice"].as_str().unwrap().contains("Do not send it again"), "{said}");
    assert_eq!(plant.moves.lock().unwrap().last(), Some(&(7, "jammed".to_string())), "it did act");

    for (hold, arrived) in [(Hold::Request, false), (Hold::Answer, true)] {
        let (through, _) = support::relay(&plant.at, "lost-recipe", hold).await;
        let o = opcua_once::Options { timeout: Duration::from_secs(2), ..support::open() };
        let server = Server::new(&through, o).unwrap().allow_write(&plant.node("Mode")).unwrap();
        plant.set("Mode", "auto");
        let (outcome, may_retry, _, message) = failed(&server, "write", json!({ "node": plant.node("Mode"), "value": "lost-recipe" })).await;
        assert!(outcome == "unknown" && !may_retry, "{message}");
        assert_eq!(plant.value("Mode") == Variant::String("lost-recipe".into()), arrived);
    }
}

/// One line in, one line out. What a client sends that is no request gets no answer or an error, never silence where
/// an answer is owed.
#[tokio::test]
async fn the_protocol_on_a_pipe() {
    let plant = support::start().await;
    let server = Server::new(&plant.url, support::open()).unwrap().allow_write(&plant.node("Count")).unwrap();
    let (mut to, from_client) = tokio::io::duplex(1 << 16);
    let (to_client, from) = tokio::io::duplex(1 << 16);
    let serving = tokio::spawn(server.serve(BufReader::new(from_client), to_client));
    let mut answers = BufReader::new(from).lines();
    let mut send = async |message: String| to.write_all(format!("{message}\n").as_bytes()).await.unwrap();
    let mut next = async || serde_json::from_str::<Value>(&tokio::time::timeout(Duration::from_secs(30), answers.next_line()).await.expect("an answer").unwrap().expect("a line")).unwrap();

    send(request(1, "initialize", json!({ "protocolVersion": "2025-11-25" })).to_string()).await;
    assert_eq!(next().await["result"]["protocolVersion"], "2025-11-25");
    send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()).await; // no answer
    send(request(2, "ping", Value::Null).to_string()).await;
    assert_eq!(next().await, json!({ "jsonrpc": "2.0", "id": 2, "result": {} }));
    send("this is no JSON".into()).await;
    assert_eq!(next().await["error"]["code"], -32700);
    send("[]".into()).await;
    assert_eq!(next().await["error"]["code"], -32600);
    send(json!({ "jsonrpc": "2.0", "id": 3 }).to_string()).await;
    assert_eq!(next().await["error"]["code"], -32600);
    send(json!({ "jsonrpc": "2.0", "id": 9, "result": {} }).to_string()).await; // an answer to nothing: passed over
    send(request(4, "resources/list", Value::Null).to_string()).await;
    let unknown = next().await;
    assert_eq!((&unknown["id"], &unknown["error"]["code"]), (&json!(4), &json!(-32601)));
    send(json!({ "jsonrpc": "2.0", "id": "text-id", "method": "tools/call", "params": { "name": "read", "arguments": { "node": plant.node("Speed") } } }).to_string()).await;
    let read = next().await;
    assert_eq!((&read["id"], &read["result"]["structuredContent"]["value"]), (&json!("text-id"), &json!(12.5)));

    // writes are done in the order they came in, however they are sent
    for n in 10..18 {
        send(request(n, "tools/call", json!({ "name": "write", "arguments": { "node": plant.node("Count"), "value": n } })).to_string()).await;
    }
    for n in 10..18 {
        let answer = next().await;
        assert_eq!((&answer["id"], &answer["result"]["structuredContent"]["value"]), (&json!(n), &json!(n)));
    }
    assert_eq!(plant.value("Count"), Variant::Int16(17));

    // a wait that is cancelled gets no answer, and what comes after it is answered
    send(request(20, "tools/call", json!({ "name": "wait", "arguments": { "node": plant.node("Ready"), "until": true, "every_ms": 20, "within_seconds": 600 } })).to_string()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    send(json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 20 } }).to_string()).await;
    send(request(21, "ping", Value::Null).to_string()).await;
    assert_eq!(next().await["id"], 21);

    // what was asked is answered before the server ends
    send(request(22, "tools/call", json!({ "name": "write", "arguments": { "node": plant.node("Count"), "value": 5 } })).to_string()).await;
    send(request(23, "tools/call", json!({ "name": "read", "arguments": { "node": plant.node("Speed") } })).to_string()).await;
    drop(to);
    let mut last = [next().await["id"].as_u64().unwrap(), next().await["id"].as_u64().unwrap()];
    last.sort();
    assert_eq!(last, [22, 23]);
    tokio::time::timeout(Duration::from_secs(10), serving).await.expect("the server ends with its input").unwrap().unwrap();
    assert_eq!(plant.value("Count"), Variant::Int16(5));
}
