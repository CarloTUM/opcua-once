//! What the tests run against: an OPC UA server in this process ("the plant"), a relay that keeps what crosses the
//! wire or stops passing it on, and peers that do not speak the protocol.
#![allow(dead_code)]
use opcua::crypto::{CertificateStore, X509Data, X509};
use opcua::nodes::{MethodBuilder, VariableBuilder};
use opcua::server::{
    diagnostics::NamespaceMetadata,
    node_manager::memory::{simple_node_manager, SimpleNodeManager},
    ServerBuilder, ServerEndpoint, ServerHandle, ServerUserToken, ANONYMOUS_USER_TOKEN_ID,
};
use opcua::types::{ApplicationDescription, DataTypeId, DataValue, NodeId, ObjectId, StatusCode, Variant};
use opcua_once::{Options, Security};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub use opcua::crypto::SecurityPolicy as Policy;
pub use opcua::types::MessageSecurityMode as Mode;

/// The endpoints of a plant without security.
pub const NONE: &[(Policy, Mode)] = &[(Policy::None, Mode::None)];
/// Every policy that is taken, in both modes, and None.
pub const EVERY: &[(Policy, Mode)] = &[
    (Policy::None, Mode::None),
    (Policy::Basic256Sha256, Mode::Sign),
    (Policy::Basic256Sha256, Mode::SignAndEncrypt),
    (Policy::Aes128Sha256RsaOaep, Mode::Sign),
    (Policy::Aes128Sha256RsaOaep, Mode::SignAndEncrypt),
    (Policy::Aes256Sha256RsaPss, Mode::Sign),
    (Policy::Aes256Sha256RsaPss, Mode::SignAndEncrypt),
];
const URI: &str = "urn:opcua-once:test:plant";

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("opcua-once-it-{name}-{}", std::process::id()))
}

/// The client's PKI directory in this test process, empty at the start of the process.
pub fn client_pki() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = scratch("client");
        let _ = std::fs::remove_dir_all(&dir);
        dir
    })
}

static WARNED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The warnings of this process so far.
pub fn warned() -> Vec<String> {
    WARNED.lock().unwrap().clone()
}

/// Options with the PKI directory of this process; warnings are kept for [`warned`].
pub fn options() -> Options {
    Options { pki: client_pki().to_path_buf(), warn: |m| WARNED.lock().unwrap().push(m.to_string()), ..Options::default() }
}

/// [`options`] for a plant without security.
pub fn open() -> Options {
    Options { security: Security::None, ..options() }
}

/// One key pair for the plants of this process, made once (an RSA key takes long in a debug build) and trusted by the
/// client: `(certificate, key)`.
fn known() -> &'static (PathBuf, PathBuf) {
    static KEY: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();
    KEY.get_or_init(|| {
        let dir = scratch("plant-key");
        let (cert, key) = (dir.join("own/cert.der"), dir.join("private/private.pem"));
        let me = ApplicationDescription { application_uri: URI.into(), application_name: "opcua-once test plant".into(), ..Default::default() };
        let (made, _) = CertificateStore::create_certificate_and_key(&X509Data::from(me), true, &cert, &key).unwrap();
        let trusted = client_pki().join("trusted");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::write(trusted.join(CertificateStore::cert_file_name(&made)), made.to_der().unwrap()).unwrap();
        (cert, key)
    })
}

pub struct Plant {
    /// `host:port`
    pub at: String,
    /// `opc.tcp://host:port`
    pub url: String,
    /// namespace index of the plant's nodes
    pub ns: u16,
    pub nodes: Arc<SimpleNodeManager>,
    pub handle: ServerHandle,
    /// inputs of every `Move` and `Jam` call
    pub moves: Arc<Mutex<Vec<(i16, String)>>>,
    /// the plant's certificate, if it has one
    pub cert: Option<X509>,
}

impl Plant {
    /// `Line1.<name>` as a NodeId.
    pub fn node(&self, name: &str) -> String {
        format!("ns={};s=Line1.{name}", self.ns)
    }

    /// The object `Line1` as a NodeId.
    pub fn line(&self) -> String {
        format!("ns={};s=Line1", self.ns)
    }

    /// The value `Line1.<name>` holds in the server, read without the client under test.
    pub fn value(&self, name: &str) -> Variant {
        let space = self.nodes.address_space().read();
        match space.find(&NodeId::new(self.ns, format!("Line1.{name}"))) {
            Some(opcua::nodes::NodeType::Variable(v)) => v.value(opcua::types::TimestampsToReturn::Neither, &opcua::types::NumericRange::None, &opcua::types::DataEncoding::Binary, 0.0).value.unwrap_or(Variant::Empty),
            _ => panic!("no variable {name}"),
        }
    }

    /// The plant changes a value by itself.
    pub fn set(&self, name: &str, value: impl Into<Variant>) {
        self.nodes.set_value(self.handle.subscriptions(), &NodeId::new(self.ns, format!("Line1.{name}")), None, DataValue::new_now(value.into())).unwrap();
    }
}

/// Start a server with a few nodes in its own namespace: Line1.Speed (Double, 12.5), Line1.Count (Int16, 7),
/// Line1.Mode (String, "auto"), Line1.Ready (Boolean, false), Line1.Temps (Float array), Line1.Setpoint (Float, no
/// value yet), Line1.Locked (Double, read only), and on the object Line1 the methods Line1.Add (Int64, Int64 ->
/// Int64), Line1.Move (Int16 steps, String direction -> Boolean, String), Line1.Reset (no arguments) and Line1.Jam
/// (Int16 steps; moves and answers BadDeviceFailure). No security, see [`serve`].
pub async fn start() -> Plant {
    serve(None, NONE, false).await
}

/// [`start`] with the endpoints `offers`, and with `login` a user name and password accepted beside anonymous. A plant
/// with security has the key pair the client trusts, or with `stranger` one of its own that the client has never seen.
/// It trusts every client certificate.
pub async fn serve(login: Option<(&str, &str)>, offers: &[(Policy, Mode)], stranger: bool) -> Plant {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let pki = scratch(&format!("plant-{port}"));
    let mut tokens = vec![ANONYMOUS_USER_TOKEN_ID.to_string()];
    let mut builder = ServerBuilder::new()
        .application_name("opcua-once test plant")
        .application_uri(URI)
        .product_uri(URI)
        .pki_dir(&pki)
        .trust_client_certs(true)
        .host("127.0.0.1")
        .port(port)
        .discovery_urls(vec![format!("opc.tcp://127.0.0.1:{port}/")]);
    let secure = offers.iter().any(|(p, _)| *p != Policy::None);
    builder = match (secure, stranger) {
        (false, _) => builder.create_sample_keypair(false),
        (true, true) => builder.create_sample_keypair(true),
        (true, false) => builder.create_sample_keypair(false).certificate_path(&known().0).private_key_path(&known().1),
    };
    if let Some((user, pass)) = login {
        builder = builder.add_user_token("operator", ServerUserToken { user: user.to_string(), pass: Some(pass.to_string()), ..Default::default() });
        tokens.push("operator".to_string());
    }
    for (i, (policy, mode)) in offers.iter().enumerate() {
        builder = builder.add_endpoint(format!("e{i}"), ServerEndpoint::new("/", *policy, *mode, &tokens));
    }
    let (server, handle) = builder.with_node_manager(simple_node_manager(NamespaceMetadata { namespace_uri: "urn:opcua-once:test".to_owned(), ..Default::default() }, "plant")).build().unwrap();
    let cert = secure.then(|| CertificateStore::read_cert(&if stranger { pki.join("own/cert.der") } else { known().0.clone() }).unwrap());
    let nodes = handle.node_managers().get_of_type::<SimpleNodeManager>().unwrap();
    let ns = handle.get_namespace_index("urn:opcua-once:test").unwrap();
    let id = |name: &str| NodeId::new(ns, name);
    let moves = Arc::new(Mutex::new(Vec::new()));
    {
        let mut space = nodes.address_space().write();
        opcua::nodes::ObjectBuilder::new(&id("Line1"), "Line1", "Line1").organized_by(ObjectId::ObjectsFolder).insert(&mut *space);
        let var = |name: &str, ty: DataTypeId| VariableBuilder::new(&id(name), name, name).data_type(ty).component_of(id("Line1"));
        var("Line1.Speed", DataTypeId::Double).value(12.5f64).writable().insert(&mut *space);
        var("Line1.Count", DataTypeId::Int16).value(7i16).writable().insert(&mut *space);
        var("Line1.Mode", DataTypeId::String).value("auto").writable().insert(&mut *space);
        var("Line1.Ready", DataTypeId::Boolean).value(false).writable().insert(&mut *space);
        var("Line1.Temps", DataTypeId::Float).value(vec![20.5f32, 21.0, 19.75]).value_rank(1).writable().insert(&mut *space);
        var("Line1.Setpoint", DataTypeId::Float).writable().insert(&mut *space);
        var("Line1.Locked", DataTypeId::Double).value(1.0f64).insert(&mut *space);
        MethodBuilder::new(&id("Line1.Add"), "Add", "Add")
            .component_of(id("Line1"))
            .input_args(&mut *space, &id("Line1.Add.In"), &[("Lhs", DataTypeId::Int64).into(), ("Rhs", DataTypeId::Int64).into()])
            .output_args(&mut *space, &id("Line1.Add.Out"), &[("Sum", DataTypeId::Int64).into()])
            .insert(&mut *space);
        MethodBuilder::new(&id("Line1.Move"), "Move", "Move")
            .component_of(id("Line1"))
            .input_args(&mut *space, &id("Line1.Move.In"), &[("Steps", DataTypeId::Int16).into(), ("Direction", DataTypeId::String).into()])
            .output_args(&mut *space, &id("Line1.Move.Out"), &[("Done", DataTypeId::Boolean).into(), ("Position", DataTypeId::String).into()])
            .insert(&mut *space);
        MethodBuilder::new(&id("Line1.Reset"), "Reset", "Reset").component_of(id("Line1")).insert(&mut *space);
        MethodBuilder::new(&id("Line1.Jam"), "Jam", "Jam").component_of(id("Line1")).input_args(&mut *space, &id("Line1.Jam.In"), &[("Steps", DataTypeId::Int16).into()]).insert(&mut *space);
    }
    nodes.inner().add_method_callback(id("Line1.Add"), |args| match args {
        [Variant::Int64(a), Variant::Int64(b)] => Ok(vec![Variant::Int64(a + b)]), // the declared types, or the call is refused
        _ => Err(StatusCode::BadInvalidArgument),
    });
    let seen = moves.clone();
    nodes.inner().add_method_callback(id("Line1.Move"), move |args| match args {
        [Variant::Int16(steps), Variant::String(direction)] => {
            seen.lock().unwrap().push((*steps, direction.to_string()));
            Ok(vec![Variant::Boolean(true), Variant::String(format!("{direction} {steps}").into())])
        }
        _ => Err(StatusCode::BadInvalidArgument),
    });
    nodes.inner().add_method_callback(id("Line1.Reset"), |_| Ok(vec![]));
    // moves, and then fails: the status it answers with does not say that nothing was done
    let jammed = moves.clone();
    nodes.inner().add_method_callback(id("Line1.Jam"), move |args| {
        if let [Variant::Int16(steps)] = args {
            jammed.lock().unwrap().push((*steps, "jammed".to_string()));
        }
        Err(StatusCode::BadDeviceFailure)
    });
    tokio::spawn(server.run_with(listener));
    Plant { at: format!("127.0.0.1:{port}"), url: format!("opc.tcp://127.0.0.1:{port}"), ns, nodes, handle, moves, cert }
}

/// What a relay does with a chunk from the client that holds its marker.
#[derive(Clone, Copy, PartialEq)]
pub enum Hold {
    /// passes everything on
    Never,
    /// swallows that chunk and everything after it, in both directions: the request never arrives
    Request,
    /// passes that chunk on and swallows everything after it: the request arrives, its answer does not
    Answer,
}

/// A relay in front of `to`: returns its `opc.tcp://host:port` and every byte that went towards `to`, which is what an
/// eavesdropper on the wire would read. From the chunk that holds `marker` on it goes silent as `hold` says, with the
/// connection left open.
pub async fn relay(to: &str, marker: &str, hold: Hold) -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("opc.tcp://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let (seen, to, marker) = (Arc::new(Mutex::new(Vec::new())), to.to_string(), marker.as_bytes().to_vec());
    let kept = seen.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (Ok(server), kept, marker) = (tokio::net::TcpStream::connect(&to).await, kept.clone(), marker.clone()) else { continue };
            tokio::spawn(async move {
                let ((mut cr, mut cw), (mut sr, mut sw)) = (client.into_split(), server.into_split());
                let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let quiet = silent.clone();
                let up = async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n @ 1..) = cr.read(&mut buf).await {
                        kept.lock().unwrap().extend_from_slice(&buf[..n]);
                        let marked = hold != Hold::Never && buf[..n].windows(marker.len()).any(|w| w == marker);
                        if marked {
                            quiet.store(true, std::sync::atomic::Ordering::SeqCst);
                        }
                        let swallowed = quiet.load(std::sync::atomic::Ordering::SeqCst) && !(marked && hold == Hold::Answer);
                        if !swallowed && sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    std::future::pending::<()>().await // keep the server's side open: silence, not a close
                };
                let down = async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n @ 1..) = sr.read(&mut buf).await {
                        if !silent.load(std::sync::atomic::Ordering::SeqCst) && cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    std::future::pending::<()>().await
                };
                tokio::join!(up, down);
            });
        }
    });
    (url, seen)
}

/// A relay that only listens.
pub async fn tap(to: &str) -> (String, Arc<Mutex<Vec<u8>>>) {
    relay(to, "", Hold::Never).await
}

/// Does `text` appear in what was sent?
pub fn heard(seen: &Mutex<Vec<u8>>, text: &str) -> bool {
    seen.lock().unwrap().windows(text.len()).any(|w| w == text.as_bytes())
}

/// Peers that do not speak the protocol: what a wrong port, a hung device or a half-dead gateway look like.
#[derive(Clone, Copy, Debug)]
pub enum Peer {
    /// accepts the connection, reads, never answers
    Silent,
    /// accepts the connection and closes it at once
    Closing,
    /// answers the first bytes it gets with noise, then closes
    Garbage,
}

/// Start such a peer; returns its `opc.tcp://host:port`.
pub async fn hostile(peer: Peer) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("opc.tcp://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let mut seed = 0x9E3779B97F4A7C15u64;
        while let Ok((mut socket, _)) = listener.accept().await {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let noise: Vec<u8> = (0..96).map(|i| (seed >> (i % 56)) as u8 ^ (i as u8).wrapping_mul(31)).collect();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                match peer {
                    Peer::Closing => {}
                    Peer::Silent => while matches!(socket.read(&mut buf).await, Ok(n) if n > 0) {},
                    Peer::Garbage => {
                        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), socket.read(&mut buf)).await;
                        let _ = socket.write_all(&noise).await;
                        let _ = socket.flush().await;
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            });
        }
    });
    url
}

/// A port nobody listens on, as `opc.tcp://host:port`.
pub fn closed() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    format!("opc.tcp://127.0.0.1:{port}")
}
