//! The command line: JSON on standard output, and an exit code that says what became of the operation.
mod support;

use opcua::crypto::CertificateStore;
use opcua::types::Variant;
use serde_json::{json, Value};
use std::process::{Command, Output};

/// Run the tool on the PKI directory of this process, off the async runtime that serves the plant.
async fn tool(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_opcua-once"));
    cmd.args(args).env_remove("OPCUA_ONCE_PASSWORD").env("OPCUA_ONCE_PKI", support::client_pki());
    for (k, v) in env {
        cmd.env(k, v);
    }
    tokio::task::spawn_blocking(move || cmd.output().unwrap()).await.unwrap()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

/// (exit code, the JSON on standard output)
fn result(out: &Output) -> (i32, Value) {
    (code(out), serde_json::from_str(&stdout(out)).unwrap_or_else(|_| panic!("no JSON on stdout: {:?}; stderr: {}", stdout(out), stderr(out))))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exit_code_says_what_became_of_the_operation() {
    let plant = support::start().await;
    let (url, none) = (plant.url.as_str(), ["--security", "none"]);
    let run = |args: &[&str]| {
        let all: Vec<String> = args.iter().chain(&none).map(|s| s.to_string()).collect();
        async move { tool(&all.iter().map(String::as_str).collect::<Vec<_>>(), &[]).await }
    };

    // 0: done, and the result is JSON
    assert_eq!(result(&run(&["read", url, &plant.node("Speed")]).await), (0, json!(12.5)));
    assert_eq!(result(&run(&["read", url, &plant.node("Temps")]).await), (0, json!([20.5, 21.0, 19.75])));
    assert_eq!(result(&run(&["write", url, &plant.node("Count"), "-3"]).await), (0, json!(-3)), "a negative number is a value, not an option");
    assert_eq!(plant.value("Count"), Variant::Int16(-3));
    assert_eq!(result(&run(&["write", url, &plant.node("Mode"), "manual"]).await), (0, json!("manual")), "what is no JSON is text");
    assert_eq!(result(&run(&["write", url, &plant.node("Mode"), "\"42\""]).await), (0, json!("42")), "text that looks like a number is quoted");
    assert_eq!(result(&run(&["write", url, &plant.node("Temps"), "[1.5, 2]"]).await), (0, json!([1.5, 2])));
    assert_eq!(result(&run(&["call", url, &plant.line(), &plant.node("Add"), "3", "-2"]).await), (0, json!(1)));
    assert_eq!(result(&run(&["call", url, &plant.line(), &plant.node("Move"), "40", "left"]).await), (0, json!([true, "left 40"])));
    assert_eq!(result(&run(&["call", url, &plant.line(), &plant.node("Reset")]).await), (0, Value::Null));
    let out = run(&["read", url, &plant.node("Speed")]).await;
    assert!(stderr(&out).contains("without security"), "said at every connection: {}", stderr(&out));

    // 1: not done
    for (args, why) in [
        (vec!["read", url, "ns=9;s=Nowhere"], "BadNodeIdUnknown"),
        (vec!["write", url, &plant.node("Locked"), "2"], "Line1.Locked"),
        (vec!["write", url, &plant.node("Count"), "70000"], "cannot be written as Int16"),
        (vec!["write", url, &plant.node("Mode"), "42"], "cannot be written as String"),
        (vec!["call", url, &plant.line(), &plant.node("Add"), "3"], "takes 2 inputs, 1 given"),
        (vec!["read", "plc:4840", "ns=2;s=x"], "is no address"),
        (vec!["read", url, "Line1.Speed"], "not a NodeId"),
        (vec!["wait", url, &plant.node("Ready"), "--until", "true", "--every", "20", "--within", "0.3"], "did not hold within 0.3 s"),
        (vec!["wait", url, &plant.node("Ready"), "--until", "{\"over\": 1}"], "unknown operator"),
    ] {
        let out = run(&args).await;
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
        assert!(stdout(&out).is_empty() && stderr(&out).contains(why) && !stderr(&out).contains("unknown whether"), "{args:?}: {}", stderr(&out));
    }
    let nowhere = support::closed();
    assert_eq!(code(&run(&["write", &nowhere, "ns=2;s=x", "1"]).await), 1, "nobody listens: nothing was sent");

    // 2: unknown
    let out = run(&["call", url, &plant.line(), &plant.node("Jam"), "7"]).await;
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stdout(&out).is_empty() && stderr(&out).contains("BadDeviceFailure") && stderr(&out).contains("unknown whether it happened"), "{}", stderr(&out));
    assert_eq!(plant.moves.lock().unwrap().last(), Some(&(7, "jammed".to_string())), "it did act");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wait_prints_the_value_that_fulfilled_the_condition() {
    let plant = std::sync::Arc::new(support::start().await);
    let later = plant.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        later.set("Speed", 31.5f64);
    });
    let out = tool(&["wait", &plant.url, &plant.node("Speed"), "--until", "{\"min\": 30}", "--every", "20", "--within", "20", "--security", "none"], &[]).await;
    assert_eq!(result(&out), (0, json!(31.5)));
}

/// A mistake on the command line is "not done" (1): clap's own 2 would say "unknown".
#[tokio::test]
async fn a_mistake_on_the_command_line_is_not_done() {
    for args in [vec!["read"], vec!["frobnicate", "x"], vec!["read", "opc.tcp://h", "ns=2;s=x", "--no-such-option"], vec!["cert", "destroy"], vec![]] {
        let out = tool(&args, &[]).await;
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
    }
    for (args, why) in [
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--security", "tls"], "unknown security"),
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--security", "none_"], "none is written none"),
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--mode", "encrypt"], "unknown mode"),
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--timeout=-1"], "no time"),
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--user", "operator"], "--user needs a password"),
        (vec!["read", "opc.tcp://127.0.0.1:1", "ns=2;s=x", "--password-file", "/nonexistent"], "belongs to --user"),
        (vec!["read", "opc.tcp://operator:s3cret@127.0.0.1:1", "ns=2;s=x"], "--user"),
        (vec!["trust", "abc"], "is no thumbprint"),
    ] {
        let out = tool(&args, &[]).await;
        assert_eq!(code(&out), 1, "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains(why) && !stderr(&out).contains("s3cret"), "{args:?}: {}", stderr(&out));
    }
    for args in [vec!["--help"], vec!["--version"], vec!["write", "--help"]] {
        let out = tool(&args, &[]).await;
        assert_eq!(code(&out), 0, "{args:?}");
    }
    assert!(stdout(&tool(&["--help"], &[]).await).contains("Exit codes:"));
}

/// The way a person gets to a secured connection: the first attempt is refused with a thumbprint, `trust` takes it,
/// and the same command goes. A login comes from the environment or a file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_is_trusted_by_its_thumbprint_and_a_login_comes_from_the_environment_or_a_file() {
    let plant = support::serve(Some(("operator", "s3cret-pw")), support::EVERY, true).await;
    let thumbprint = plant.cert.as_ref().unwrap().thumbprint().as_hex_string();
    let read = ["read", plant.url.as_str(), &plant.node("Speed")];

    let out = tool(&read, &[]).await;
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("not trusted") && stderr(&out).contains(&format!("opcua-once trust {thumbprint}")), "{}", stderr(&out));
    let out = tool(&["trust", &thumbprint], &[]).await;
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(stdout(&out).starts_with("trusted: ") && stdout(&out).contains(&CertificateStore::cert_file_name(plant.cert.as_ref().unwrap())), "{}", stdout(&out));
    assert_eq!(result(&tool(&read, &[]).await), (0, json!(12.5)));

    let as_operator = [&read[..], &["--user", "operator"]].concat();
    assert_eq!(result(&tool(&as_operator, &[("OPCUA_ONCE_PASSWORD", "s3cret-pw")]).await), (0, json!(12.5)));
    let out = tool(&as_operator, &[("OPCUA_ONCE_PASSWORD", "wrong-pw")]).await;
    assert_eq!(code(&out), 1);
    assert!(!stderr(&out).contains("wrong-pw"), "{}", stderr(&out));
    let file = std::env::temp_dir().join(format!("opcua-once-it-password-{}", std::process::id()));
    std::fs::write(&file, "s3cret-pw\n").unwrap();
    assert_eq!(result(&tool(&[&as_operator[..], &["--password-file", file.to_str().unwrap()]].concat(), &[]).await), (0, json!(12.5)));
    let out = tool(&[&as_operator[..], &["--security", "none"]].concat(), &[("OPCUA_ONCE_PASSWORD", "s3cret-pw")]).await;
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("only over a secured connection"), "{}", stderr(&out));
    let _ = std::fs::remove_file(file);

    let (_, list) = result(&tool(&["endpoints", &plant.url], &[]).await);
    let list = list.as_array().unwrap().clone();
    assert_eq!(list.len(), 7);
    assert_eq!(list.iter().filter(|e| e["taken_by_default"] == json!(true)).count(), 3);
    assert!(list.iter().any(|e| e["security"] == json!("none") && e["mode"] == Value::Null));
}

#[tokio::test]
async fn the_certificate_is_shown_and_renewed() {
    let pki = std::env::temp_dir().join(format!("opcua-once-it-cli-cert-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pki);
    let cert = |args: &'static [&'static str]| {
        let pki = pki.to_str().unwrap().to_string();
        async move { tool(&[args, &["--pki", &pki]].concat(), &[]).await }
    };
    let thumbprint = |out: &Output| stdout(out).lines().rev().find_map(|l| l.trim().strip_prefix("thumbprint ").map(str::to_string)).unwrap_or_default();
    let first = cert(&["cert"]).await;
    assert_eq!(code(&first), 0, "{}", stderr(&first));
    assert!(stdout(&first).starts_with("made the client's certificate in") && stdout(&first).contains("application URI urn:") && stdout(&first).contains("valid until"), "{}", stdout(&first));
    let again = cert(&["cert"]).await;
    assert!(stdout(&again).starts_with("the client's certificate in") && thumbprint(&again) == thumbprint(&first) && !thumbprint(&first).is_empty(), "made once, then shown");
    let renewed = cert(&["cert", "renew"]).await;
    assert!(code(&renewed) == 0 && thumbprint(&renewed) != thumbprint(&first) && pki.join("own/cert.der.old").exists(), "{}", stdout(&renewed));
    let _ = std::fs::remove_dir_all(&pki);
}

/// `opcua-once mcp` on real pipes: standard output carries the protocol and nothing else, and the server ends with its
/// input after it answered what it was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_is_served_on_standard_input_and_output() {
    use std::io::Write;
    let plant = support::start().await;
    let (url, count, speed) = (plant.url.clone(), plant.node("Count"), plant.node("Speed"));
    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_opcua-once"))
            .args(["mcp", &url, "--allow-write", &count, "--security", "none"])
            .env("OPCUA_ONCE_PKI", support::client_pki())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for message in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "write", "arguments": { "node": count, "value": 11 } } }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "write", "arguments": { "node": speed, "value": 99 } } }),
        ] {
            writeln!(stdin, "{message}").unwrap();
        }
        drop(stdin);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let mut answers: Vec<Value> = stdout(&out).lines().map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("standard output carries only the protocol: {l:?}"))).collect();
    answers.sort_by_key(|a| a["id"].as_u64());
    assert_eq!(answers.len(), 4, "the notification gets no answer: {answers:?}");
    assert_eq!(answers[0]["result"]["serverInfo"]["name"], "opcua-once");
    assert_eq!(answers[1]["result"]["tools"].as_array().unwrap().len(), 4, "read, browse, wait, write");
    assert_eq!(answers[2]["result"]["structuredContent"], json!({ "outcome": "done", "value": 11 }));
    assert_eq!((&answers[3]["result"]["isError"], &answers[3]["result"]["structuredContent"]["outcome"]), (&json!(true), &json!("not_done")));
    assert_eq!((plant.value("Count"), plant.value("Speed")), (Variant::Int16(11), Variant::Double(12.5)));
    assert!(stderr(&out).contains("it may read, write") && stderr(&out).contains("call nothing") && stderr(&out).contains("without security"), "{}", stderr(&out));

    // browse on the command line, and what `mcp` refuses when it is started
    let (_, top) = result(&tool(&["browse", &plant.url, "--security", "none"], &[]).await);
    assert!(top.as_array().unwrap().contains(&json!({ "node": plant.line(), "name": "Line1", "class": "object" })), "{top}");
    let (_, line) = result(&tool(&["browse", &plant.url, &plant.line(), "--security", "none"], &[]).await);
    assert_eq!(line.as_array().unwrap().len(), 11);
    let out = tool(&["mcp", &plant.url, "--allow-write", "Line1.Count"], &[]).await;
    assert!(code(&out) == 1 && stdout(&out).is_empty() && stderr(&out).contains("not a NodeId"), "{}", stderr(&out));
}
