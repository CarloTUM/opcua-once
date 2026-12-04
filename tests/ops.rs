//! The four operations against the server in this process: what comes back as JSON, what is written as which type,
//! what is refused, and what a failure says about whether the operation happened.
mod support;

use opcua::types::Variant;
use opcua_once::{call, read, wait, write, Error, Options, Outcome, StatusCode, Wait};
use serde_json::{json, Value};
use std::time::Duration;
use support::{Hold, Peer};

fn message(r: Result<Value, Error>) -> String {
    r.unwrap_err().message().to_string()
}

#[tokio::test]
async fn reads_values_as_json() {
    let (plant, o) = (support::start().await, support::open());
    assert_eq!(read(&plant.url, &plant.node("Speed"), &o).await, Ok(json!(12.5)));
    assert_eq!(read(&plant.url, &plant.node("Count"), &o).await, Ok(json!(7)));
    assert_eq!(read(&plant.url, &plant.node("Mode"), &o).await, Ok(json!("auto")));
    assert_eq!(read(&plant.url, &plant.node("Ready"), &o).await, Ok(json!(false)));
    assert_eq!(read(&plant.url, &plant.node("Temps"), &o).await, Ok(json!([20.5, 21.0, 19.75])));
    assert_eq!(read(&plant.url, &plant.node("Setpoint"), &o).await, Ok(Value::Null), "a node without a value reads as null");
    let e = read(&plant.url, &plant.node("Missing"), &o).await.unwrap_err();
    assert!(e.message().contains("Line1.Missing") && e.message().contains("BadNodeIdUnknown"), "{e}");
    assert_eq!((e.status(), e.outcome()), (Some(StatusCode::BadNodeIdUnknown), Outcome::NotDone));
    assert!(support::warned().iter().any(|w| w.contains("without security") && w.contains(&plant.at)), "a connection without security is said");
}

#[tokio::test]
async fn writes_in_the_type_the_node_has() {
    let (plant, o) = (support::start().await, support::open());
    assert_eq!(write(&plant.url, &plant.node("Speed"), &json!(20), &o).await, Ok(json!(20)));
    assert_eq!(write(&plant.url, &plant.node("Count"), &json!(9), &o).await, Ok(json!(9)));
    assert_eq!(write(&plant.url, &plant.node("Mode"), &json!("manual"), &o).await, Ok(json!("manual")));
    assert_eq!(write(&plant.url, &plant.node("Ready"), &json!(true), &o).await, Ok(json!(true)));
    assert_eq!(write(&plant.url, &plant.node("Temps"), &json!([1.5, 2]), &o).await, Ok(json!([1.5, 2])));
    assert_eq!(write(&plant.url, &plant.node("Setpoint"), &json!(21.5), &o).await, Ok(json!(21.5)), "without a value the DataType attribute tells the type");
    assert_eq!(plant.value("Speed"), Variant::Double(20.0), "an integer in JSON, a Double in the plant");
    assert_eq!(plant.value("Count"), Variant::Int16(9));
    assert_eq!(plant.value("Mode"), Variant::String("manual".into()));
    assert_eq!(plant.value("Ready"), Variant::Boolean(true));
    assert!(matches!(plant.value("Temps"), Variant::Array(a) if a.values == [Variant::Float(1.5), Variant::Float(2.0)]));
    assert_eq!(plant.value("Setpoint"), Variant::Float(21.5));
    // refused here, before anything is sent
    assert!(message(write(&plant.url, &plant.node("Count"), &json!(40000), &o).await).contains("cannot be written as Int16"));
    assert!(message(write(&plant.url, &plant.node("Count"), &json!("9"), &o).await).contains("cannot be written as Int16"));
    assert!(message(write(&plant.url, &plant.node("Ready"), &json!(1), &o).await).contains("cannot be written as Boolean"));
    assert_eq!(plant.value("Count"), Variant::Int16(9));
    // refused by the server
    let e = write(&plant.url, &plant.node("Locked"), &json!(2), &o).await.unwrap_err();
    assert!(e.message().contains("Line1.Locked") && e.status().is_some_and(|s| s.is_bad()), "{e}");
    assert_eq!(plant.value("Locked"), Variant::Double(1.0));
}

#[tokio::test]
async fn a_wait_ends_when_the_condition_holds() {
    let (plant, o) = (support::start().await, support::open());
    let fast = |until: Value| Wait { every: Duration::from_millis(20), ..Wait::until(until) };
    let ready = tokio::spawn({
        let (url, node, o, w) = (plant.url.clone(), plant.node("Ready"), o.clone(), fast(json!(true)));
        async move { wait(&url, &node, w, &o).await }
    });
    let speed = tokio::spawn({
        let (url, node, o, w) = (plant.url.clone(), plant.node("Speed"), o.clone(), fast(json!({"min": 30})));
        async move { wait(&url, &node, w, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!ready.is_finished() && !speed.is_finished());
    plant.set("Ready", true);
    plant.set("Speed", 30.0f64);
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), ready).await.unwrap().unwrap(), Ok(json!(true)));
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), speed).await.unwrap().unwrap(), Ok(json!(30.0)));
}

#[tokio::test]
async fn a_wait_gives_up_after_its_limit_and_with_edge_waits_for_the_change() {
    let (plant, o) = (support::start().await, support::open());
    let limited = Wait { every: Duration::from_millis(20), within: Some(Duration::from_millis(300)), ..Wait::until(json!(true)) };
    let e = wait(&plant.url, &plant.node("Ready"), limited.clone(), &o).await.unwrap_err();
    assert!(e.message().contains("did not hold within 0.3 s") && e.may_retry(), "{e}");

    plant.set("Ready", true);
    assert_eq!(wait(&plant.url, &plant.node("Ready"), limited.clone(), &o).await, Ok(json!(true)), "it holds: the state is enough");
    let change = Wait { edge: true, within: Some(Duration::from_secs(5)), ..limited };
    let waiting = tokio::spawn({
        let (url, node, o) = (plant.url.clone(), plant.node("Ready"), o.clone());
        async move { wait(&url, &node, change, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiting.is_finished(), "it held from the start: no change yet");
    plant.set("Ready", false);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished());
    plant.set("Ready", true);
    assert_eq!(waiting.await.unwrap(), Ok(json!(true)));
}

#[tokio::test]
async fn calls_methods_with_the_declared_input_types() {
    let (plant, o) = (support::start().await, support::open());
    let run = |method: &str, inputs: Value| {
        let (url, line, method, o) = (plant.url.clone(), plant.line(), plant.node(method), o.clone());
        async move { call(&url, &line, &method, inputs.as_array().unwrap(), &o).await }
    };
    assert_eq!(run("Add", json!([3, 2])).await, Ok(json!(5)), "JSON integers go out as the Int64 the method declares; one output is the result");
    assert_eq!(run("Move", json!([40, "left"])).await, Ok(json!([true, "left 40"])), "several outputs are a list");
    assert_eq!(*plant.moves.lock().unwrap(), [(40, "left".to_string())]);
    assert_eq!(run("Reset", json!([])).await, Ok(Value::Null), "no inputs, no outputs");
    assert!(message(run("Add", json!([3])).await).contains("takes 2 inputs, 1 given"));
    assert!(message(run("Move", json!([40000, "left"])).await).contains("cannot be written as Int16"));
    assert_eq!(plant.moves.lock().unwrap().len(), 1, "a refused call never reached the plant");
    let e = run("Nothing", json!([])).await.unwrap_err();
    assert!(e.status().is_some_and(|s| s.is_bad()) && e.may_retry(), "{e}");
}

/// The question every failed write or call poses: may it be sent again?
#[tokio::test]
async fn a_failure_says_whether_the_operation_may_have_happened() {
    let (plant, o) = (support::start().await, support::open());
    let nowhere = support::closed();
    let not_done = |r: Result<Value, Error>, why: &str| {
        let e = r.unwrap_err();
        assert_eq!(e.outcome(), Outcome::NotDone, "{why}: {e}");
    };
    not_done(write(&nowhere, "ns=2;s=x", &json!(1), &o).await, "nobody listens");
    not_done(write(&plant.url, &plant.node("Locked"), &json!(2), &o).await, "the server answers that the node is read only");
    not_done(write(&plant.url, &plant.node("Count"), &json!(70000), &o).await, "the value does not fit the node's type");
    not_done(write(&plant.url, &plant.node("Nowhere"), &json!(1), &o).await, "no such node");
    not_done(call(&plant.url, &plant.line(), &plant.node("Add"), &[json!(3)], &o).await, "the wrong number of inputs");
    not_done(call(&plant.url, &plant.line(), &plant.node("Nowhere"), &[json!(3)], &o).await, "the server answers that there is no such method");
    assert!(plant.moves.lock().unwrap().is_empty());

    // a method that acted and then answered with a status that does not say "not executed"
    let e = call(&plant.url, &plant.line(), &plant.node("Jam"), &[json!(7)], &o).await.unwrap_err();
    assert_eq!((e.outcome(), e.status()), (Outcome::Unknown, Some(StatusCode::BadDeviceFailure)), "{e}");
    assert!(!e.may_retry());
    assert_eq!(*plant.moves.lock().unwrap(), [(7, "jammed".to_string())], "it did act");

    let quick = Options { timeout: Duration::from_secs(2), ..o.clone() };
    for peer in [Peer::Closing, Peer::Garbage, Peer::Silent] {
        let at = support::hostile(peer).await;
        not_done(write(&at, "ns=2;s=x", &json!(1), &quick).await, &format!("{peer:?}: no session, nothing written"));
    }
}

/// The write left and nothing came back. Whether it arrived, the client cannot know: in one of these two cases the
/// plant has the new value, in the other it has not, and from the client's side they look the same.
#[tokio::test]
async fn silence_after_a_write_left_is_an_unknown_outcome() {
    let plant = support::start().await;
    let o = Options { timeout: Duration::from_secs(2), ..support::open() };
    for (hold, text, arrived) in [(Hold::Request, "recipe-lost-on-the-way", false), (Hold::Answer, "recipe-whose-answer-is-lost", true)] {
        let (through, _) = support::relay(&plant.at, text, hold).await;
        let e = write(&through, &plant.node("Mode"), &json!(text), &o).await.unwrap_err();
        assert_eq!(e.outcome(), Outcome::Unknown, "{text}: {e}");
        assert!(e.message().contains("no answer"), "{e}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(plant.value("Mode") == Variant::String(text.into()), arrived, "{text}");
    }
    // a read that meets the same silence changed nothing
    let (through, _) = support::relay(&plant.at, "Line1.Speed", Hold::Request).await;
    assert_eq!(read(&through, &plant.node("Speed"), &o).await.unwrap_err().outcome(), Outcome::NotDone);
}

/// The server goes down in the middle of a wait (a PLC restarts): the wait ends with an error instead of waiting on a
/// dead session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wait_ends_when_the_server_goes_down() {
    let plant = support::start().await;
    let o = Options { timeout: Duration::from_secs(3), ..support::open() };
    let waiting = tokio::spawn({
        let (url, node) = (plant.url.clone(), plant.node("Ready"));
        async move { wait(&url, &node, Wait { every: Duration::from_millis(20), ..Wait::until(json!(true)) }, &o).await }
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!waiting.is_finished());
    plant.handle.cancel();
    let e = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("a wait on a server that went down must end").unwrap().unwrap_err();
    assert!(e.may_retry(), "{e}");
}
