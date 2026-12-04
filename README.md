# opcua-once

One OPC UA operation per call: read a node, write it, wait until it holds a value, call a method. The result is JSON,
the connection is secured without configuration, and when a write or a call fails you are told whether it may have
happened.

A command line tool, a Rust library and a [Model Context Protocol server](#for-ai-agents-mcp) for AI agents, built on
[async-opcua](https://github.com/FreeOpcUa/async-opcua).

```console
$ opcua-once read opc.tcp://plc:4840 'ns=2;s=Line1.Speed'
12.5
$ opcua-once write opc.tcp://plc:4840 'ns=2;s=Line1.Setpoint' 42
42
$ opcua-once wait opc.tcp://plc:4840 'ns=2;s=Line1.Ready' --until true --within 60
true
$ opcua-once call opc.tcp://plc:4840 'ns=2;s=Line1' 'ns=2;s=Line1.Move' 40 left
[true,"left 40"]
```

## Why

Three things that scripts and small services around a PLC get wrong, and that this tool does for them.

**Did it happen?** A write times out. A method call answers `BadDeviceFailure`. May the script send it again? For a
setpoint, perhaps; for "dose 5 litres" or "advance one step", sending it twice is the accident. opcua-once answers with
its exit code:

| exit code | meaning | run it again? |
|---|---|---|
| 0 | done; the result is on standard output | |
| 1 | **not done**: nothing was sent, or the server turned the request down before acting on it | yes, it cannot happen twice |
| 2 | **unknown**: the write or call left, and no answer says what became of it | look first |

A read or a wait changes nothing, so they never end with 2. Mistakes on the command line end with 1.

**Secure without configuration.** Without `--security` the strongest policy the server offers is taken, signed and
encrypted. If the server offers none of the three current policies, that is an error, never a quiet fallback to a
deprecated policy or to no security. `--security none` exists, has to be written out, and is said on standard error at
every connection. A password is only ever sent over a signed or encrypted connection.

**The type comes from the server.** `write … 42` sends an Int16 to an Int16 node and a Double to a Double node; method
inputs are sent as the types the method declares. Nothing is rounded or cut: 40000 is refused for an Int16, 1.5 for an
Int32, `"5"` for a number, before anything is sent.

## Install

```console
$ cargo install --git https://github.com/CarloTUM/opcua-once
```

## Use

```text
opcua-once read      <URL> <NODE>
opcua-once write     <URL> <NODE> <VALUE>
opcua-once wait      <URL> <NODE> --until <CONDITION> [--every <MS>] [--edge] [--within <SECONDS>]
opcua-once call      <URL> <OBJECT> <METHOD> [INPUTS]...
opcua-once browse    <URL> [NODE]
opcua-once endpoints <URL>
opcua-once mcp       <URL> [--allow-write <NODE>]... [--allow-call <METHOD>]...
opcua-once cert      [renew]
opcua-once trust     <THUMBPRINT>

  --security <POLICY>      strongest (default), aes256sha256rsapss, basic256sha256, aes128sha256rsaoaep, none
  --mode <MODE>            signandencrypt (default), sign
  --user <NAME>            log in; the password comes from $OPCUA_ONCE_PASSWORD or --password-file
  --password-file <FILE>   a file whose first line is the password
  --pki <DIR>              the PKI directory (also $OPCUA_ONCE_PKI)
  --timeout <SECONDS>      what one exchange with the server may take (default 10)
```

`URL` is `opc.tcp://host[:4840][/path]`. A node is a NodeId as every OPC UA tool prints it: `ns=2;s=Line1.Speed`,
`ns=3;i=1042`.

**Values** are JSON: `42`, `21.5`, `true`, `'[1, 2, 3]'`. What is no JSON is taken as text, so `auto` and `'"auto"'`
are the same; text that looks like a number is quoted (`'"42"'`). What is read comes back as JSON too: numbers,
booleans, text, lists; a DateTime as RFC 3339 text, a ByteString as a list of bytes, a missing value and NaN as `null`.

**Conditions** of a wait are a value (`--until true`, `--until 5`, `--until auto`) or operators, all of which must
hold: `'{"min": 30}'`, `'{"above": 5, "below": 9}'`, `'{"equals": "auto"}'`. With `--edge` the wait is for the change:
the condition must first not hold, then hold. Without `--within` a wait has no end of its own.

**Browse** lists what is below a node, as `{"node": …, "name": …, "class": "object" | "variable" | "method"}`; without
a node it starts at the Objects folder.

### The first secured connection

The client makes its own certificate on first use and says so. A server it has not met is refused, with the
thumbprint of the certificate the server showed:

```console
$ opcua-once read opc.tcp://plc:4840 'ns=2;s=Line1.Speed'
opcua-once: the server's certificate is not trusted: compare its thumbprint 5d2c…a91f with the one the device
shows, then run `opcua-once trust 5d2c…a91f` …; nothing was sent
$ opcua-once trust 5d2c…a91f
$ opcua-once read opc.tcp://plc:4840 'ns=2;s=Line1.Speed'
12.5
```

Compare the thumbprint with the one the device or its engineering tool shows before trusting it: whoever holds the key
of a trusted certificate is the server. A server that checks client certificates has to trust this client's in turn;
`opcua-once cert` shows it. `opcua-once endpoints <URL>` lists what a server offers, and which of it is taken by
default.

The PKI directory is `$OPCUA_ONCE_PKI`, else `~/.local/share/opcua-once/pki` (`%APPDATA%\opcua-once\pki` on Windows):
`own/cert.der` and `private/private.pem` are the client's, `trusted/` holds the servers' certificates it trusts,
`rejected/` the ones it met and did not trust. A certificate from the plant's PKI is used as it is: put it and its key
in place of the two files.

## For AI agents (MCP)

`opcua-once mcp <URL>` is a [Model Context Protocol](https://modelcontextprotocol.io) server on standard input and
output: an agent gets one OPC UA server as tools.

```json
{
  "mcpServers": {
    "line1": {
      "command": "opcua-once",
      "args": ["mcp", "opc.tcp://plc:4840", "--allow-write", "ns=2;s=Line1.Setpoint", "--allow-call", "ns=2;s=Line1.Reset"]
    }
  }
}
```

| tool | does | offered |
|---|---|---|
| `read` | the value of a node | always |
| `browse` | what is below a node | always |
| `wait` | reads until a condition holds, at most an hour | always |
| `write` | writes a value, as the type the node has | with `--allow-write` |
| `call` | calls a method | with `--allow-call` |

Two things are different from handing an agent a general OPC UA client.

**The agent changes only what you named.** Without `--allow-write` and `--allow-call` the server reads and nothing
else. A write to any other node is refused in the server before a connection is opened; no wording of a tool call
gets past a list that is given where the server is started.

**The agent is told whether it happened.** An agent that gets an error tries again; for a method call that is the
accident. Every answer carries an outcome the agent can act on:

```json
{"outcome": "done", "value": 42}
{"outcome": "not_done", "may_retry": true, "status": "BadTypeMismatch", "message": "…", "advice": "Nothing was changed. …"}
{"outcome": "unknown", "may_retry": false, "status": "BadDeviceFailure", "message": "…", "advice": "… Do not send it again: that may do it twice. Read what it would have changed to find out, or ask a person."}
```

Writes and calls are done one after the other in the order the agent sent them, and are not cancelled once they left.
Reads, browses and waits run beside each other and can be cancelled.

The connection to the plant is the one described above: secured unless `--security none` is written out, the server's
certificate trusted with `opcua-once trust` beforehand, a login from `$OPCUA_ONCE_PASSWORD`. One process serves one
OPC UA server. The allow-list bounds what the agent can do; what it does within it is still the agent's, so allow a
node only if a wrong value on it is something the plant survives.

## "Not done" and "unknown", exactly

A failed write or call is **not done** when

- it was refused here: the value does not fit the node's type, the number of inputs is wrong, the address or the NodeId
  is malformed, the certificate is expired, the server is not trusted, the server offers no acceptable endpoint;
- no session came about: nobody listens, the login is refused, the peer does not speak OPC UA;
- the server answered with one of the statuses with which a server turns a request down *before* acting on it:

  `BadNodeIdUnknown`, `BadNodeIdInvalid`, `BadAttributeIdInvalid`, `BadNotWritable`, `BadWriteNotSupported`,
  `BadUserAccessDenied`, `BadTypeMismatch`, `BadOutOfRange`, `BadIndexRangeInvalid`, `BadIndexRangeNoData`,
  `BadMethodInvalid`, `BadNotExecutable`, `BadArgumentsMissing`, `BadTooManyArguments`, `BadNotSupported`,
  `BadNotImplemented`.

Everything else after the request left is **unknown**: no answer within the timeout, a connection that broke, and any
other status, among them `BadTimeout`, `BadInternalError`, `BadDeviceFailure`, `BadCommunicationError`, every
`Uncertain…` status and every vendor code. The tests show why with a relay that goes silent: once it swallows the
write request and once only its answer. From the client both look the same; in one of them the plant has the new value.

Two judgement calls in that list, for which corrections are welcome:

- `BadInvalidArgument` is **not** on it. The standard means the check before a method runs, but method
  implementations answer with it from their own code after they acted.
- The argument statuses that *are* on it (`BadArgumentsMissing`, `BadTooManyArguments`, `BadTypeMismatch`,
  `BadOutOfRange`) assume a server that keeps to the standard and answers them before the method runs.

A status that is good but not plainly `Good` (such as `GoodCompletesAsynchronously`) counts as done and is said on
standard error: the server took the request and does not confirm that it is through.

## As a library

```toml
[dependencies]
opcua-once = { git = "https://github.com/CarloTUM/opcua-once", default-features = false }
```

```rust
use opcua_once::{read, write, Options, Outcome};
use serde_json::json;

async fn set(plc: &str) -> Result<(), opcua_once::Error> {
    let o = Options::default();
    let speed = read(plc, "ns=2;s=Line1.Speed", &o).await?;
    println!("speed {speed}");
    match write(plc, "ns=2;s=Line1.Setpoint", &json!(42), &o).await {
        Ok(_) => Ok(()),
        Err(e) if e.outcome() == Outcome::NotDone => Err(e), // may be sent again
        Err(e) => Err(e),                                    // unknown: look first
    }
}
```

`Options` holds security, mode, login, PKI directory, timeout and where warnings go. `certainly_not_done(status)`,
`to_json`, `from_json` and `holds` (the condition of a wait) are public on their own. `mcp::Server` is the MCP server,
to put behind a transport of your own: `handle` answers one message, `serve` runs on any reader and writer.

## What it is not

- One session per operation: connect, do one thing, disconnect. That is the point for scripts and for operations that
  must not be repeated blindly; it is the wrong tool for reading a hundred nodes a second. There are no subscriptions:
  a wait polls.
- Structures (ExtensionObjects) are not decoded; they arrive as descriptive text and cannot be written.
- A method input whose declared type is not a simple one is sent as the plainest type that holds the JSON value.
- Login is anonymous or user name and password; no user certificates, no issued tokens.
- It is not a conformance-tested SDK, and the stack underneath is async-opcua's, not this project's.

## Tested against

- `cargo test`: the server of async-opcua in the same process. Every policy in both modes, with a relay that checks
  what an eavesdropper can read; the trust list; passwords; expiry of the client's certificate; every operation; the
  outcome of failures, including silence after a write left; the command line and its exit codes; the MCP server:
  what an agent is offered, the allow-list, the three outcomes, the order of writes, cancelling, and the protocol on
  pipes.
- `interop/run.sh`: [asyncua](https://github.com/FreeOpcUa/opcua-asyncio) (Python), a server from another code base:
  the operations, the refusals, every policy in both modes, and an agent's session over MCP.

The MCP server speaks the protocol's revisions 2024-11-05 to 2025-11-25 over stdio. It is tested with messages
written by this project, not yet with a client from another code base.

It has not been run against a hardware PLC by this project. Reports are welcome.

## A note on dependencies

async-opcua brings the `rsa` crate, for which [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071)
(a timing side channel in RSA decryption) is open without a fixed release. It concerns an attacker who can measure
many decryptions with the client's key over the network.

## License

MIT or Apache-2.0, at your option. async-opcua is licensed under MPL-2.0.

This project is not affiliated with the OPC Foundation, and it is not a certified OPC UA product.
