//! One OPC UA operation per call: read a node, write it, wait until it holds a value, call a method. JSON in and out,
//! one session per operation, on [async-opcua](https://crates.io/crates/async-opcua). [`mcp`] offers the same to an
//! AI agent, as a Model Context Protocol server.
//!
//! ```no_run
//! # async fn demo() -> Result<(), opcua_once::Error> {
//! use opcua_once::{read, write, Options};
//! use serde_json::json;
//!
//! let plc = "opc.tcp://192.168.0.10:4840";
//! let o = Options::default();
//! let speed = read(plc, "ns=2;s=Line1.Speed", &o).await?;
//! if let Err(e) = write(plc, "ns=2;s=Line1.Setpoint", &json!(42), &o).await {
//!     if e.may_retry() { /* nothing happened: send it again */ } else { /* unknown: look before sending it again */ }
//! }
//! # Ok(()) }
//! ```
//!
//! # Did it happen?
//!
//! A write or a call that fails leaves a question: may it be sent again? An [`Error`] answers it with its
//! [`Outcome`]. [`Outcome::NotDone`]: nothing was sent, or the server turned the request down before acting on it (see
//! [`certainly_not_done`]). [`Outcome::Unknown`]: the request left, and silence, a broken connection or a status
//! like `BadDeviceFailure` says nothing about what became of it. A read or a wait changes nothing and is never unknown.
//!
//! # Security
//!
//! Without a choice the strongest policy the server offers is taken (Aes256_Sha256_RsaPss, Basic256Sha256,
//! Aes128_Sha256_RsaOaep), signed and encrypted. A server that offers none of them is an error, never a fallback.
//! [`Security::None`] only when asked for by name, and every such connection is a warning. A user name and password go
//! only over a signed or encrypted connection. The server's certificate must be in the trust list of the PKI directory
//! (see [`default_pki`], [`trust`]); the client's own certificate is made on first use (see [`certificate`]).
//!
//! # Types
//!
//! A value is written as the type the node has (its current value, else its DataType attribute), a method's inputs as
//! the types its InputArguments declare: see [`from_json`]. What is read arrives as JSON: see [`to_json`].
pub mod mcp;
mod outcome;
mod pki;
mod security;
mod value;
mod watch;

pub use opcua::types::{StatusCode, Variant, VariantScalarTypeId};
pub use outcome::{certainly_not_done, Error, Outcome};
pub use pki::{about, certificate, default_pki, trust};
pub use security::{Mode, Security};
pub use value::{from_json, to_json};
pub use watch::holds;

use opcua::client::{Client, ClientBuilder, Session};
use opcua::crypto::CertificateStore;
use opcua::types::{
    Argument, AttributeId, BrowseDescription, BrowseDirection, BrowsePath, BrowseResultMaskFlags, DataValue, NodeId, NumericRange, QualifiedName, ReadValueId, ReferenceTypeId, RelativePath, RelativePathElement,
    TimestampsToReturn, WriteValue,
};
use outcome::Flight;
use serde_json::Value;
use std::{path::PathBuf, str::FromStr, time::Duration};

/// A user name and password. Never shown: not by `Debug`, not in an error.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub password: String,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Login {{ user: {:?}, password: *** }}", self.user)
    }
}

/// How a server is reached.
#[derive(Debug, Clone)]
pub struct Options {
    /// The security policy; without a choice the strongest the server offers.
    pub security: Security,
    /// Signed and encrypted when `None`. [`Security::None`] has no mode.
    pub mode: Option<Mode>,
    /// Anonymous when `None`.
    pub login: Option<Login>,
    /// The PKI directory, [`default_pki`] by default.
    pub pki: PathBuf,
    /// How long one exchange with the server may take (10 s by default).
    pub timeout: Duration,
    /// Where warnings go: a connection without security, a certificate near its end, a write the server did not
    /// confirm. Standard error by default.
    pub warn: fn(&str),
}

impl Default for Options {
    fn default() -> Options {
        Options { security: Security::Strongest, mode: None, login: None, pki: default_pki(), timeout: Duration::from_secs(10), warn: |m| eprintln!("opcua-once: {m}") }
    }
}

/// When a wait ends.
#[derive(Debug, Clone)]
pub struct Wait {
    /// The condition, see [`holds`]: a value (`true`, `5`, `"auto"`) or operators (`{"min": 30}`).
    pub until: Value,
    /// How often the node is read (500 ms by default, at least 10 ms).
    pub every: Duration,
    /// Wait for the change, not for the state: the condition must first not hold, then hold.
    pub edge: bool,
    /// Give up after this long; forever when `None`.
    pub within: Option<Duration>,
}

impl Wait {
    pub fn until(condition: Value) -> Wait {
        Wait { until: condition, every: Duration::from_millis(500), edge: false, within: None }
    }
}

/// What is done with the node.
#[derive(Debug, Clone)]
pub enum Op {
    /// The node's value.
    Read,
    /// Write this value, as the type the node has. The result is the value.
    Write(Value),
    /// Read the node again and again until the condition holds. The result is the value that fulfilled it.
    Wait(Wait),
    /// The node is a method: call it on `object` with these inputs, each sent as the type the method declares. The
    /// result is the output: null when there is none, a list when there are several.
    Call { object: String, inputs: Vec<Value> },
    /// What is below the node: a list of `{"node": NodeId, "name": browse name, "class": "object" | "variable" |
    /// "method" | …}`, one for every hierarchical reference that leads away from it.
    Browse,
}

/// An endpoint a server offers, as [`endpoints`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The policy as `--security` and [`Security`] name it, or the name the server gives a policy unknown here.
    pub security: String,
    /// `sign`, `signandencrypt`; `None` without security.
    pub mode: Option<String>,
    /// The address the server advertises for it.
    pub url: String,
    /// Who may open a session: `anonymous`, `username`, `certificate`, `issuedtoken`.
    pub users: Vec<String>,
    /// Is it one that is taken without a choice of security?
    pub taken_by_default: bool,
}

/// `opc.tcp://host[:port][/path]`
struct Address {
    host: String,
    /// with port and path, as it is sent
    url: String,
}

impl Address {
    fn parse(url: &str) -> Result<Address, Error> {
        let no = |why: &str| Error::new(format!("'{url}' is no address of a server: {why} (opc.tcp://host:4840)"));
        let rest = url.strip_prefix("opc.tcp://").ok_or_else(|| no("it does not start with opc.tcp://"))?;
        if rest.contains(['?', '#']) || rest.chars().any(char::is_whitespace) {
            return Err(no("an address has no query and no spaces"));
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        if authority.contains('@') {
            return Err(Error::new("a user name and password are not part of the address: give them as a login (--user), so that they are never shown"));
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (host, after) = v6.split_once(']').ok_or_else(|| no("the bracket is not closed"))?;
                (host, after.strip_prefix(':'))
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        if host.is_empty() || host.contains(':') && !authority.starts_with('[') {
            return Err(no("it names no host"));
        }
        let port: u16 = match port {
            None => 4840,
            Some(p) => p.parse().ok().filter(|p| *p != 0).ok_or_else(|| no("the port is no port"))?,
        };
        let bracketed = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        Ok(Address { host: host.to_string(), url: format!("opc.tcp://{bracketed}:{port}/{path}") })
    }
}

/// The NodeId of the folder every server keeps its objects in: where a [`browse`] starts.
pub const OBJECTS: &str = "i=85";

/// More references than this below one node are an error, not a list cut short.
const MOST: usize = 10_000;

fn node_id(text: &str, what: &str) -> Result<NodeId, Error> {
    NodeId::from_str(text).map_err(|_| Error::new(format!("'{text}' is not a NodeId for {what} (ns=<n>;s=<text> or ns=<n>;i=<number>, e.g. ns=2;s=Line1.Speed)")))
}

fn client(o: &Options, application_uri: Option<String>) -> Result<Client, Error> {
    ClientBuilder::new()
        .application_name("opcua-once")
        .application_uri(application_uri.unwrap_or_else(|| "urn:opcua-once".into()))
        .product_uri("urn:opcua-once")
        .pki_dir(&o.pki)
        .create_sample_keypair(false)
        .trust_server_certs(false)
        .verify_server_certs(true)
        .session_retry_limit(0)
        // a little more than the limit of one exchange here, so that one clock says "no answer", not two
        .request_timeout(o.timeout + Duration::from_secs(1))
        .client()
        .map_err(|e| Error::failed("client", e.join(", ")))
}

async fn offered(client: &Client, at: &Address, o: &Options) -> Result<Vec<opcua::types::EndpointDescription>, Error> {
    tokio::time::timeout(o.timeout, client.get_server_endpoints_from_url(at.url.as_str()))
        .await
        .map_err(|_| Error::failed(&at.url, format!("no connection within {} s", o.timeout.as_secs_f64())))?
        .map_err(|e| Error::failed(&at.url, e))
}

/// The endpoints the server at `url` offers, as it advertises them. Asking is done without security and without a
/// login: nothing is read or written.
pub async fn endpoints(url: &str, o: &Options) -> Result<Vec<Endpoint>, Error> {
    let at = Address::parse(url)?;
    let list = offered(&client(o, None)?, &at, o).await?;
    Ok(list
        .iter()
        .map(|e| {
            let (security, mode) = security::names(e.security_policy_uri.as_ref(), e.security_mode);
            let users = e.user_identity_tokens.iter().flatten().map(|t| format!("{:?}", t.token_type).to_ascii_lowercase()).collect();
            Endpoint { security, mode, url: e.endpoint_url.to_string(), users, taken_by_default: security::taken_by_default(e.security_policy_uri.as_ref(), e.security_mode) }
        })
        .collect())
}

/// One session and what its requests may take.
struct Link<'a> {
    session: &'a Session,
    io: Duration,
    flight: &'a Flight,
    warn: fn(&str),
}

impl Link<'_> {
    async fn attributes(&self, node: &NodeId, which: &[AttributeId]) -> Result<Vec<DataValue>, Error> {
        let ids: Vec<ReadValueId> = which.iter().map(|a| ReadValueId::new(node.clone(), *a)).collect();
        let got =
            tokio::time::timeout(self.io, self.session.read(&ids, TimestampsToReturn::Neither, 0.0)).await.map_err(|_| Error::failed("read", "no answer"))?.map_err(|e| Error::failed("read", &e).with(e.status()))?;
        if got.len() == which.len() {
            Ok(got)
        } else {
            Err(Error::failed("read", "the server answered with the wrong number of values"))
        }
    }

    async fn read(&self, node: &NodeId) -> Result<Variant, Error> {
        let dv = self.attributes(node, &[AttributeId::Value]).await?.remove(0);
        match dv.status {
            Some(status) if !status.is_good() => Err(Error::failed(&format!("read {node}"), status).with(status)),
            _ => Ok(dv.value.unwrap_or(Variant::Empty)),
        }
    }

    /// A status that is good, but not plainly: the server took the request and says it is not through yet.
    fn good(&self, what: &str, status: StatusCode) {
        if status != StatusCode::Good {
            (self.warn)(&format!("{what}: the server answered {status}: it took the request, and does not confirm that it is done"));
        }
    }

    async fn write(&self, node: &NodeId, value: &Value) -> Result<(), Error> {
        let mut got = self.attributes(node, &[AttributeId::Value, AttributeId::DataType]).await?;
        let (declared, current) = (got.remove(1), got.remove(0));
        // a node that is not there answers both attributes with its status
        if let (Some(status), None, None) = (current.status.filter(|s| s.is_bad()), &current.value, &declared.value) {
            return Err(Error::failed(&format!("write {node}"), status).with(status));
        }
        let ty = current
            .value
            .as_ref()
            .and_then(value::element_type)
            .or_else(|| match declared.value {
                Some(Variant::NodeId(id)) => VariantScalarTypeId::try_from(&*id).ok(),
                _ => None,
            })
            .ok_or_else(|| Error::failed(&format!("write {node}"), "the node tells neither a value nor a simple data type"))?;
        let w = WriteValue { node_id: node.clone(), attribute_id: AttributeId::Value as u32, index_range: NumericRange::None, value: DataValue::value_only(from_json(value, ty)?) };
        self.flight.sending();
        let status = tokio::time::timeout(self.io, self.session.write(&[w])).await.map_err(|_| Error::failed("write", "no answer"))?.map_err(|e| Error::failed("write", &e).with(e.status()))?;
        match status.first() {
            Some(st) if st.is_good() => {
                self.good(&format!("write {node}"), *st);
                Ok(())
            }
            Some(st) => {
                if certainly_not_done(*st) {
                    self.flight.refused();
                }
                Err(Error::failed(&format!("write {node}"), st).with(*st))
            }
            None => Err(Error::failed("write", "the server answered without a result")),
        }
    }

    /// The types a method declares for its inputs (its InputArguments property); none when it takes no input.
    async fn input_types(&self, method: &NodeId) -> Result<Vec<Option<VariantScalarTypeId>>, Error> {
        let path = BrowsePath {
            starting_node: method.clone(),
            relative_path: RelativePath {
                elements: Some(vec![RelativePathElement { reference_type_id: ReferenceTypeId::HasProperty.into(), is_inverse: false, include_subtypes: true, target_name: QualifiedName::new(0, "InputArguments") }]),
            },
        };
        let found =
            tokio::time::timeout(self.io, self.session.translate_browse_paths_to_node_ids(&[path])).await.map_err(|_| Error::failed("call", "no answer"))?.map_err(|e| Error::failed("call", &e).with(e.status()))?;
        let Some(property) = found.into_iter().next().and_then(|r| r.targets).and_then(|t| t.into_iter().next()) else { return Ok(vec![]) };
        match self.read(&property.target_id.node_id).await? {
            Variant::Array(a) => Ok(a
                .values
                .iter()
                .map(|v| match v {
                    Variant::ExtensionObject(x) => x.inner_as::<Argument>().and_then(|arg| VariantScalarTypeId::try_from(&arg.data_type).ok()),
                    _ => None,
                })
                .collect()),
            _ => Ok(vec![]),
        }
    }

    async fn call(&self, object: NodeId, method: &NodeId, inputs: &[Value]) -> Result<Value, Error> {
        let types = self.input_types(method).await?;
        if !types.is_empty() && types.len() != inputs.len() {
            return Err(Error::new(format!("{method} takes {} inputs, {} given", types.len(), inputs.len())));
        }
        let sent = inputs
            .iter()
            .enumerate()
            .map(|(i, v)| match types.get(i).copied().flatten() {
                Some(ty) => from_json(v, ty),
                None => value::guessed(v),
            })
            .collect::<Result<Vec<Variant>, Error>>()?;
        self.flight.sending();
        let r =
            tokio::time::timeout(self.io, self.session.call_one((object, method.clone(), Some(sent)))).await.map_err(|_| Error::failed("call", "no answer"))?.map_err(|e| Error::failed("call", &e).with(e.status()))?;
        if !r.status_code.is_good() {
            if certainly_not_done(r.status_code) {
                self.flight.refused();
            }
            return Err(Error::failed(&format!("call {method}"), r.status_code).with(r.status_code));
        }
        self.good(&format!("call {method}"), r.status_code);
        let mut out: Vec<Value> = r.output_arguments.unwrap_or_default().iter().map(to_json).collect();
        Ok(match out.len() {
            0 => Value::Null,
            1 => out.remove(0),
            _ => Value::Array(out),
        })
    }

    async fn browse(&self, node: &NodeId) -> Result<Value, Error> {
        let what = format!("browse {node}");
        let below = BrowseDescription {
            node_id: node.clone(),
            browse_direction: BrowseDirection::Forward,
            reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
            include_subtypes: true,
            node_class_mask: 0,
            result_mask: (BrowseResultMaskFlags::NodeClass | BrowseResultMaskFlags::BrowseName).bits(),
        };
        let mut got = tokio::time::timeout(self.io, self.session.browse(&[below], 0, None)).await.map_err(|_| Error::failed(&what, "no answer"))?.map_err(|e| Error::failed(&what, &e).with(e.status()))?;
        let mut list = Vec::new();
        loop {
            let Some(page) = got.pop() else { return Err(Error::failed(&what, "the server answered without a result")) };
            if !page.status_code.is_good() {
                return Err(Error::failed(&what, page.status_code).with(page.status_code));
            }
            for r in page.references.unwrap_or_default() {
                let class = format!("{:?}", r.node_class).to_ascii_lowercase();
                // a node of another server has no NodeId here: it is named as the server names it
                let id = if r.node_id.server_index == 0 && r.node_id.namespace_uri.is_empty() { r.node_id.node_id.to_string() } else { r.node_id.to_string() };
                list.push(serde_json::json!({ "node": id, "name": r.browse_name.name.as_ref(), "class": class }));
            }
            if page.continuation_point.is_null_or_empty() {
                // some servers answer a node that is not there with an empty list: nothing below it is only true of a node
                if list.is_empty() {
                    if let Some(status) = self.attributes(node, &[AttributeId::NodeClass]).await?.remove(0).status.filter(|s| s.is_bad()) {
                        return Err(Error::failed(&what, status).with(status));
                    }
                }
                return Ok(Value::Array(list));
            }
            let more = list.len() <= MOST;
            // without `more` this only gives the server its continuation point back
            let next = tokio::time::timeout(self.io, self.session.browse_next(!more, &[page.continuation_point])).await;
            if !more {
                return Err(Error::failed(&what, format!("more than {MOST} nodes below it")));
            }
            got = next.map_err(|_| Error::failed(&what, "no answer"))?.map_err(|e| Error::failed(&what, &e).with(e.status()))?;
        }
    }

    async fn wait(&self, node: &NodeId, w: &Wait, mut watch: watch::Watch<'_>) -> Result<Value, Error> {
        let poll = async {
            loop {
                let v = to_json(&self.read(node).await?);
                if watch.sees(&v) {
                    break Ok(v);
                }
                tokio::time::sleep(w.every).await;
            }
        };
        match w.within {
            None => poll.await,
            Some(limit) => tokio::time::timeout(limit, poll).await.unwrap_or_else(|_| Err(Error::new(format!("wait {node}: the condition did not hold within {} s", limit.as_secs_f64())))),
        }
    }
}

/// One operation on the node `node` (`ns=2;s=Line1.Speed`, `ns=3;i=1042`) of the server at `url`
/// (`opc.tcp://host[:4840][/path]`), in a session of its own.
///
/// An error says whether the operation may have happened: see [`Error::outcome`].
pub async fn run(url: &str, node: &str, op: Op, o: &Options) -> Result<Value, Error> {
    let flight = Flight::default();
    attempt(url, node, &op, o, &flight).await.map_err(|e| if flight.unknown() { e.unknown() } else { e })
}

async fn attempt(url: &str, node: &str, op: &Op, o: &Options, flight: &Flight) -> Result<Value, Error> {
    // everything that can be refused here is refused before the first connection
    let at = Address::parse(url)?;
    let node = node_id(node, if matches!(op, Op::Call { .. }) { "the method" } else { "the node" })?;
    let object = match op {
        Op::Call { object, .. } => Some(node_id(object, "the object the method is called on")?),
        _ => None,
    };
    let watch = match op {
        Op::Wait(w) if w.every < Duration::from_millis(10) => return Err(Error::new("a wait reads at most every 10 ms")),
        Op::Wait(w) => Some(watch::Watch::new(&w.until, w.edge)?),
        _ => None,
    };
    if o.timeout.is_zero() {
        return Err(Error::new("a timeout of 0 lets nothing through"));
    }
    let wanted = security::wanted(o.security, o.mode)?;
    let open = wanted == [security::OPEN];
    let mine = if open { None } else { Some(pki::certificate(&o.pki, false)?) };
    if let Some((cert, made)) = &mine {
        if *made {
            (o.warn)(&format!("made the client's certificate in {:?}; servers that check client certificates must trust it\n{}", o.pki, about(cert)));
        }
        pki::usable(&o.pki, cert, o.warn)?;
    }

    let mut client = client(o, mine.as_ref().and_then(|(cert, _)| pki::application_uri(cert)))?;
    let endpoint = security::choose(&offered(&client, &at, o).await?, &at.url, &wanted)?;
    let identity = security::identity(o.login.as_ref(), &endpoint)?;
    if open {
        (o.warn)(&format!("{} without security: what is read and written can be read and changed on the way", at.url));
    } else {
        security::trusted(&CertificateStore::new(&o.pki), &endpoint, &at.host)?;
    }
    let (session, event_loop) = client.connect_to_endpoint_directly(endpoint, identity).map_err(|e| Error::failed(&at.url, e))?;
    session.disable_reconnects(); // an error ends this operation; whoever asked decides whether it starts again

    // the event loop is the connection: it runs beside the operation and is dropped with it (also when a wait is cancelled)
    let work = async {
        if !tokio::time::timeout(o.timeout, session.wait_for_connection()).await.unwrap_or(false) {
            return Err(Error::failed(&at.url, "no session"));
        }
        let link = Link { session: &session, io: o.timeout, flight, warn: o.warn };
        let result = match (op, object, watch) {
            (Op::Read, ..) => link.read(&node).await.map(|v| to_json(&v)),
            (Op::Write(v), ..) => link.write(&node, v).await.map(|_| v.clone()),
            (Op::Wait(w), _, Some(watch)) => link.wait(&node, w, watch).await,
            (Op::Call { inputs, .. }, Some(object), _) => link.call(object, &node, inputs).await,
            (Op::Browse, ..) => link.browse(&node).await,
            _ => unreachable!("a wait has its watch and a call its object"),
        };
        let _ = tokio::time::timeout(Duration::from_secs(2), session.disconnect()).await;
        result
    };
    tokio::pin!(work);
    let ended = event_loop.run();
    tokio::pin!(ended);
    tokio::select! {
        result = &mut work => result,
        // the operation may just have finished
        status = &mut ended => match tokio::time::timeout(Duration::from_millis(200), &mut work).await {
            Ok(result) => result,
            Err(_) => Err(Error::failed(&at.url, format!("the connection ended ({status})")).with(status)),
        },
    }
}

/// The node's value. See [`run`].
pub async fn read(url: &str, node: &str, o: &Options) -> Result<Value, Error> {
    run(url, node, Op::Read, o).await
}

/// Write `value` as the type the node has. See [`run`].
pub async fn write(url: &str, node: &str, value: &Value, o: &Options) -> Result<Value, Error> {
    run(url, node, Op::Write(value.clone()), o).await
}

/// Read the node until the condition holds. See [`run`] and [`Wait`].
pub async fn wait(url: &str, node: &str, wait: Wait, o: &Options) -> Result<Value, Error> {
    run(url, node, Op::Wait(wait), o).await
}

/// Call `method` on `object`. See [`run`].
pub async fn call(url: &str, object: &str, method: &str, inputs: &[Value], o: &Options) -> Result<Value, Error> {
    run(url, method, Op::Call { object: object.to_string(), inputs: inputs.to_vec() }, o).await
}

/// What is below `node`; [`OBJECTS`] is where every server starts. See [`run`] and [`Op::Browse`].
pub async fn browse(url: &str, node: &str, o: &Options) -> Result<Value, Error> {
    run(url, node, Op::Browse, o).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_address_is_a_host_with_or_without_port_and_path() {
        let at = |url: &str| Address::parse(url).map(|a| (a.host, a.url)).map_err(|e| e.message().to_string());
        assert_eq!(at("opc.tcp://plc"), Ok(("plc".into(), "opc.tcp://plc:4840/".into())));
        assert_eq!(at("opc.tcp://plc.local:4841"), Ok(("plc.local".into(), "opc.tcp://plc.local:4841/".into())));
        assert_eq!(at("opc.tcp://10.0.0.5:4840/"), Ok(("10.0.0.5".into(), "opc.tcp://10.0.0.5:4840/".into())));
        assert_eq!(at("opc.tcp://plc:4840/OPCUA/SimulationServer"), Ok(("plc".into(), "opc.tcp://plc:4840/OPCUA/SimulationServer".into())));
        assert_eq!(at("opc.tcp://[fe80::1]:4841/x"), Ok(("fe80::1".into(), "opc.tcp://[fe80::1]:4841/x".into())));
        assert_eq!(at("opc.tcp://[::1]"), Ok(("::1".into(), "opc.tcp://[::1]:4840/".into())));
        for no in ["plc:4840", "http://plc", "opc.tcp://", "opc.tcp://:4840", "opc.tcp://plc:0", "opc.tcp://plc:port", "opc.tcp://plc:70000", "opc.tcp://[::1", "opc.tcp://::1", "opc.tcp://plc/?node=x", "opc.tcp://plc /"]
        {
            assert!(at(no).is_err(), "{no}");
        }
        let e = at("opc.tcp://operator:s3cret@plc").unwrap_err();
        assert!(e.contains("--user") && !e.contains("s3cret"), "{e}");
    }

    /// A port nobody listens on: whatever needs a connection fails there, whatever is refused before does not get
    /// that far.
    #[tokio::test]
    async fn misuse_is_refused_before_any_connection() {
        let o = Options { pki: std::env::temp_dir().join(format!("opcua-once-test-misuse-{}", std::process::id())), security: Security::None, ..Options::default() };
        let (plc, node) = ("opc.tcp://127.0.0.1:1", "ns=2;s=a");
        let refused = |r: Result<Value, Error>| {
            let e = r.unwrap_err();
            assert!(e.may_retry(), "{e}");
            e.message().to_string()
        };
        assert!(refused(read("127.0.0.1:1", node, &o).await).contains("is no address"));
        assert!(refused(read(plc, "Line1.Speed", &o).await).contains("not a NodeId for the node"));
        assert!(refused(call(plc, "Line1", node, &[], &o).await).contains("not a NodeId for the object"));
        assert!(refused(call(plc, node, "Start", &[], &o).await).contains("not a NodeId for the method"));
        assert!(refused(wait(plc, node, Wait { every: Duration::from_millis(1), ..Wait::until(json!(1)) }, &o).await).contains("every 10 ms"));
        assert!(refused(wait(plc, node, Wait::until(json!({"over": 1})), &o).await).contains("unknown operator"));
        assert!(refused(wait(plc, node, Wait { edge: true, ..Wait::until(Value::Null) }, &o).await).contains("edge needs a condition"));
        assert!(refused(read(plc, node, &Options { mode: Some(Mode::Sign), ..o.clone() }).await).contains("has no mode"));
        assert!(refused(read(plc, node, &Options { timeout: Duration::ZERO, ..o.clone() }).await).contains("timeout of 0"));
        // and this one got as far as the connection
        let e = refused(write(plc, node, &json!(1), &o).await);
        assert!(e.contains("opc.tcp://127.0.0.1:1/"), "{e}");
        assert!(!o.pki.join("own").exists(), "without security no certificate is made");
        let _ = std::fs::remove_dir_all(&o.pki);
    }
}
