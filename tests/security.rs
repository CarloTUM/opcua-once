//! Security against the server in this process: every policy in both modes, the choice when none is made, the trust
//! list, no security only when asked for, a password that never crosses the wire readable, and the client's own
//! certificate. What an eavesdropper reads is what the relay keeps.
mod support;

use opcua::crypto::{CertificateStore, X509Data};
use opcua::types::{ApplicationDescription, Variant};
use opcua_once::{endpoints, read, write, Error, Login, Mode, Options, Security};
use serde_json::{json, Value};
use support::{heard, tap, Mode as M, Policy as P};

fn message(r: Result<Value, Error>) -> String {
    let e = r.unwrap_err();
    assert!(e.may_retry(), "refused before anything was sent: {e}");
    e.message().to_string()
}

fn with(security: Security, mode: Option<Mode>) -> Options {
    Options { security, mode, ..support::options() }
}

const POLICIES: [(Security, P); 3] = [(Security::Basic256Sha256, P::Basic256Sha256), (Security::Aes128Sha256RsaOaep, P::Aes128Sha256RsaOaep), (Security::Aes256Sha256RsaPss, P::Aes256Sha256RsaPss)];

/// Each plant offers one endpoint and nothing else: the operation went through that one. Signed, the written text is
/// on the wire; signed and encrypted, it is not.
#[tokio::test]
async fn every_policy_in_both_modes_reads_and_writes() {
    for (security, policy) in POLICIES {
        for (mode, m, readable) in [(Mode::Sign, M::Sign, true), (Mode::SignAndEncrypt, M::SignAndEncrypt, false)] {
            let plant = support::serve(None, &[(policy, m)], false).await;
            let (through, seen) = tap(&plant.at).await;
            let (secret, o) = (format!("recipe {security:?} {mode:?}"), with(security, Some(mode)));
            assert_eq!(write(&through, &plant.node("Mode"), &json!(secret), &o).await, Ok(json!(secret)), "{security:?} {mode:?}");
            assert_eq!(read(&through, &plant.node("Mode"), &o).await, Ok(json!(secret)), "{security:?} {mode:?}");
            assert_eq!(plant.value("Mode"), Variant::String(secret.clone().into()));
            assert_eq!(heard(&seen, &secret), readable, "{security:?} {mode:?}: the written text on the wire");
        }
    }
}

/// Without a choice the strongest policy the server offers is taken, signed and encrypted, and nothing less.
#[tokio::test]
async fn without_a_choice_the_server_must_offer_a_signed_and_encrypted_endpoint() {
    let plant = support::serve(None, support::EVERY, false).await;
    let (through, seen) = tap(&plant.at).await;
    assert_eq!(write(&through, &plant.node("Mode"), &json!("only for the plant"), &support::options()).await, Ok(json!("only for the plant")));
    assert!(!heard(&seen, "only for the plant"), "encrypted");
    assert_eq!(plant.value("Mode"), Variant::String("only for the plant".into()));

    // a server that offers less: a clear error, nothing sent
    let plant = support::serve(None, &[(P::None, M::None), (P::Basic256Sha256, M::Sign)], false).await;
    for o in [support::options(), with(Security::Aes256Sha256RsaPss, Some(Mode::Sign)), with(Security::Basic256Sha256, None)] {
        let e = message(write(&plant.url, &plant.node("Speed"), &json!(99), &o).await);
        assert!(e.contains("offers no endpoint with") && e.contains("--security basic256sha256 --mode sign") && e.contains("--security none") && e.contains("nothing was sent"), "{e}");
    }
    assert_eq!(plant.value("Speed"), Variant::Double(12.5));
    assert_eq!(write(&plant.url, &plant.node("Speed"), &json!(99), &with(Security::Strongest, Some(Mode::Sign))).await, Ok(json!(99)), "signed only, when asked for");
    assert_eq!(plant.value("Speed"), Variant::Double(99.0));
}

/// A plant with no security at all: only with `Security::None`, by name.
#[tokio::test]
async fn no_security_only_when_asked_for() {
    let plant = support::serve(None, support::NONE, false).await;
    let e = message(read(&plant.url, &plant.node("Speed"), &support::options()).await);
    assert!(e.contains("offers no endpoint with") && e.contains("it offers --security none"), "{e}");
    assert_eq!(read(&plant.url, &plant.node("Speed"), &support::open()).await, Ok(json!(12.5)));
    assert!(message(read(&plant.url, &plant.node("Speed"), &with(Security::None, Some(Mode::Sign))).await).contains("has no mode"));
}

/// An unknown server certificate is not trusted: it lands in `rejected/`, the error names its thumbprint, and nothing
/// was written. Once a person trusted it by that thumbprint, the same operation goes.
#[tokio::test]
async fn an_unknown_server_certificate_is_rejected_until_a_person_trusts_it() {
    let (plant, o) = (support::serve(None, support::EVERY, true).await, support::options());
    let cert = plant.cert.as_ref().unwrap();
    let (name, thumbprint) = (CertificateStore::cert_file_name(cert), cert.thumbprint().as_hex_string());
    let (rejected, trusted) = (o.pki.join("rejected").join(&name), o.pki.join("trusted").join(&name));
    for _ in 0..2 {
        let e = message(write(&plant.url, &plant.node("Speed"), &json!(42), &o).await);
        assert!(e.contains("not trusted") && e.contains(&format!("opcua-once trust {thumbprint}")) && e.contains("nothing was sent"), "{e}");
        assert!(rejected.exists() && !trusted.exists(), "{e}");
    }
    assert_eq!(plant.value("Speed"), Variant::Double(12.5));
    assert_eq!(opcua_once::trust(&o.pki, &thumbprint), Ok(trusted.clone()));
    assert_eq!(write(&plant.url, &plant.node("Speed"), &json!(42), &o).await, Ok(json!(42)));
    assert_eq!(plant.value("Speed"), Variant::Double(42.0));
    // trusting one server trusts no other
    let other = support::serve(None, support::EVERY, true).await;
    assert!(message(read(&other.url, &other.node("Speed"), &o).await).contains("not trusted"));
}

/// The password goes only over a secured connection. Without security it is not sent at all: neither readable nor
/// encrypted for a certificate nobody checked. Signed only, the user token is encrypted for the trusted server.
#[tokio::test]
async fn a_password_never_crosses_the_wire_readable() {
    let login = |password: &str| Some(Login { user: "operator".into(), password: password.into() });
    let open = support::serve(Some(("operator", "s3cret-pw")), support::NONE, false).await;
    let (through, seen) = tap(&open.at).await;
    for o in [support::options(), support::open()] {
        let e = message(write(&through, &open.node("Speed"), &json!(1), &Options { login: login("s3cret-pw"), ..o }).await);
        assert!(e.contains("nothing was sent") && !e.contains("s3cret"), "{e}");
    }
    assert!(!heard(&seen, "s3cret-pw") && !heard(&seen, "operator"), "neither the password nor the user name went out");
    assert_eq!(open.value("Speed"), Variant::Double(12.5));

    let plant = support::serve(Some(("operator", "s3cret-pw")), support::EVERY, false).await;
    let (through, seen) = tap(&plant.at).await;
    for o in [support::options(), with(Security::Strongest, Some(Mode::Sign)), with(Security::Basic256Sha256, Some(Mode::Sign))] {
        assert_eq!(read(&through, &plant.node("Speed"), &Options { login: login("s3cret-pw"), ..o }).await, Ok(json!(12.5)));
    }
    let e = read(&through, &plant.node("Speed"), &Options { login: login("wrong-pw"), ..support::options() }).await.unwrap_err();
    assert!(!e.message().contains("wrong-pw") && e.may_retry(), "{e}");
    assert!(!heard(&seen, "s3cret-pw") && !heard(&seen, "wrong-pw"), "the password went out, but encrypted");
}

#[tokio::test]
async fn the_endpoints_of_a_server_are_listed_with_what_is_taken_by_default() {
    let plant = support::serve(Some(("operator", "pw")), &[(P::None, M::None), (P::Basic256Sha256, M::Sign), (P::Aes256Sha256RsaPss, M::SignAndEncrypt)], false).await;
    let mut list = endpoints(&plant.url, &support::options()).await.unwrap();
    list.sort_by(|a, b| a.security.cmp(&b.security));
    let shown: Vec<_> = list.iter().map(|e| (e.security.as_str(), e.mode.as_deref(), e.taken_by_default)).collect();
    assert_eq!(shown, [("aes256sha256rsapss", Some("signandencrypt"), true), ("basic256sha256", Some("sign"), false), ("none", None, false)]);
    assert!(list.iter().all(|e| e.users == ["anonymous", "username"] && e.url.contains(&plant.at)), "{list:?}");
    assert!(endpoints(&support::closed(), &support::options()).await.is_err());
}

/// Replace the client's certificate in `pki` with one valid for `days` from now (0: it ends at once).
fn certificate_for(pki: &std::path::Path, days: u32) {
    let store = CertificateStore::new(pki);
    let me = ApplicationDescription { application_uri: "urn:test:opcua-once".into(), application_name: "opcua-once".into(), ..Default::default() };
    let data = X509Data { certificate_duration_days: days, ..X509Data::from(me) };
    CertificateStore::create_certificate_and_key(&data, true, &store.own_certificate_path(), &store.own_private_key_path()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(store.own_private_key_path(), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// A PKI directory of its own, which trusts what the shared one of this process trusts.
fn own_pki(name: &str) -> std::path::PathBuf {
    let pki = std::env::temp_dir().join(format!("opcua-once-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&pki);
    std::fs::create_dir_all(pki.join("trusted")).unwrap();
    for f in std::fs::read_dir(support::client_pki().join("trusted")).unwrap().flatten() {
        std::fs::copy(f.path(), pki.join("trusted").join(f.file_name())).unwrap();
    }
    pki
}

static SAID: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// An expired certificate stops every secured connection before anything is sent, one near its end is a warning at
/// every connection, and a renewed one goes again.
#[tokio::test]
async fn an_expired_certificate_stops_secured_connections_until_it_is_renewed() {
    let plant = support::serve(None, support::EVERY, false).await;
    let o = Options { pki: own_pki("expiry"), warn: |m| SAID.lock().unwrap().push(m.to_string()), ..Options::default() };
    let said = |what: &str| SAID.lock().unwrap().iter().filter(|m| m.contains(what)).count();

    assert_eq!(read(&plant.url, &plant.node("Speed"), &o).await, Ok(json!(12.5)));
    assert_eq!(said("made the client's certificate"), 1, "made at the first secured connection, and said with its thumbprint");
    assert!(SAID.lock().unwrap()[0].contains("thumbprint"));
    assert_eq!(read(&plant.url, &plant.node("Speed"), &o).await, Ok(json!(12.5)));
    assert_eq!((said("made the client's certificate"), said("expires on")), (1, 0));

    certificate_for(&o.pki, 10);
    for _ in 0..2 {
        assert_eq!(read(&plant.url, &plant.node("Speed"), &o).await, Ok(json!(12.5)));
    }
    assert_eq!(said("expires on"), 2, "near its end: said at every connection");

    certificate_for(&o.pki, 0);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let e = message(write(&plant.url, &plant.node("Speed"), &json!(30), &o).await);
    assert!(e.contains("expired") && e.contains("opcua-once cert renew") && e.contains("nothing was sent"), "{e}");
    assert_eq!(plant.value("Speed"), Variant::Double(12.5));
    assert_eq!(write(&plant.url, &plant.node("Speed"), &json!(31), &Options { security: Security::None, ..o.clone() }).await, Ok(json!(31)), "without security no certificate is shown");

    let (_, made) = opcua_once::certificate(&o.pki, true).unwrap();
    assert!(made && o.pki.join("own/cert.der.old").exists());
    assert_eq!(write(&plant.url, &plant.node("Speed"), &json!(32), &o).await, Ok(json!(32)));
    assert_eq!(plant.value("Speed"), Variant::Double(32.0));
}
