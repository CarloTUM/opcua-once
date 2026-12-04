//! Which endpoint of a server is taken, who opens the session, and whether the server's certificate is trusted.
use crate::{Error, Login};
use opcua::client::{Client, IdentityToken};
use opcua::crypto::{CertificateStore, SecurityPolicy, X509};
use opcua::types::{EndpointDescription, MessageSecurityMode};
use std::{path::Path, str::FromStr};

/// The security policy of the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Security {
    /// The strongest of the three policies below that the server offers. A server that offers none of them is an
    /// error: there is no fallback to a deprecated policy or to no security.
    #[default]
    Strongest,
    Aes256Sha256RsaPss,
    Basic256Sha256,
    Aes128Sha256RsaOaep,
    /// No security: what is read and written can be read and changed on the way. Only when asked for by name.
    None,
}

/// What the security policy does with each message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    SignAndEncrypt,
    /// Signed only: nobody can change a message, everybody on the way can read it.
    Sign,
}

/// The policies taken, strongest first. Basic128Rsa15 and Basic256 (SHA-1) are deprecated and not taken.
const POLICIES: [(&str, Security, SecurityPolicy); 3] = [
    ("aes256sha256rsapss", Security::Aes256Sha256RsaPss, SecurityPolicy::Aes256Sha256RsaPss),
    ("basic256sha256", Security::Basic256Sha256, SecurityPolicy::Basic256Sha256),
    ("aes128sha256rsaoaep", Security::Aes128Sha256RsaOaep, SecurityPolicy::Aes128Sha256RsaOaep),
];
pub(crate) const OPEN: (SecurityPolicy, MessageSecurityMode) = (SecurityPolicy::None, MessageSecurityMode::None);

/// A name as OPC UA tools write it (`Aes128_Sha256_RsaOaep`, `SignAndEncrypt`), without case and underscores.
fn plain(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "")
}

impl FromStr for Security {
    type Err = Error;

    /// `strongest`, `aes256sha256rsapss`, `basic256sha256`, `aes128sha256rsaoaep` (also as OPC UA tools write them:
    /// `Aes128_Sha256_RsaOaep`), `none`.
    fn from_str(s: &str) -> Result<Security, Error> {
        let unknown = || Error::new(format!("unknown security '{s}' (strongest, {}, none)", POLICIES.map(|(name, ..)| name).join(", ")));
        match plain(s).as_str() {
            "strongest" => Ok(Security::Strongest),
            // only as it is written (in any case): `none_` is a typo, and it would switch the protection off
            "none" if s.eq_ignore_ascii_case("none") => Ok(Security::None),
            "none" => Err(Error::new(format!("unknown security '{s}' (none is written none)"))),
            p => POLICIES.iter().find(|(name, ..)| *name == p).map(|(_, s, _)| *s).ok_or_else(unknown),
        }
    }
}

impl FromStr for Mode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Mode, Error> {
        match plain(s).as_str() {
            "signandencrypt" => Ok(Mode::SignAndEncrypt),
            "sign" => Ok(Mode::Sign),
            _ => Err(Error::new(format!("unknown mode '{s}' (sign, signandencrypt)"))),
        }
    }
}

/// The endpoints that are accepted, best first.
pub(crate) fn wanted(security: Security, mode: Option<Mode>) -> Result<Vec<(SecurityPolicy, MessageSecurityMode)>, Error> {
    let m = match mode.unwrap_or_default() {
        Mode::SignAndEncrypt => MessageSecurityMode::SignAndEncrypt,
        Mode::Sign => MessageSecurityMode::Sign,
    };
    match security {
        Security::None if mode.is_some() => Err(Error::new("security none has no mode")),
        Security::None => Ok(vec![OPEN]),
        Security::Strongest => Ok(POLICIES.iter().map(|(_, _, p)| (*p, m)).collect()),
        one => Ok(POLICIES.iter().filter(|(_, s, _)| *s == one).map(|(_, _, p)| (*p, m)).collect()),
    }
}

/// The names of a policy and a mode as `--security` and `--mode` take them.
pub(crate) fn names(policy_uri: &str, mode: MessageSecurityMode) -> (String, Option<String>) {
    let policy = plain(policy_uri.rsplit('#').next().unwrap_or_default());
    (policy, (mode != MessageSecurityMode::None).then(|| plain(&mode.to_string())))
}

/// An endpoint as the command line asks for it: `--security basic256sha256 --mode sign`, `--security none`.
fn named(policy_uri: &str, mode: MessageSecurityMode) -> String {
    match names(policy_uri, mode) {
        (policy, Some(mode)) => format!("--security {policy} --mode {mode}"),
        (policy, None) => format!("--security {policy}"),
    }
}

/// Would this endpoint be taken without `--security`?
pub(crate) fn taken_by_default(policy_uri: &str, mode: MessageSecurityMode) -> bool {
    mode == MessageSecurityMode::SignAndEncrypt && POLICIES.iter().any(|(_, _, p)| p.to_uri() == policy_uri)
}

/// The endpoint to connect to, at the address that was asked for: one the server advertises elsewhere (another host or
/// port) may be out of reach.
pub(crate) fn choose(offered: &[EndpointDescription], url: &str, wanted: &[(SecurityPolicy, MessageSecurityMode)]) -> Result<EndpointDescription, Error> {
    let mut endpoint = wanted.iter().find_map(|&(p, m)| Client::find_matching_endpoint(offered, url, p, m)).ok_or_else(|| {
        let mut offers: Vec<String> = offered.iter().map(|e| named(e.security_policy_uri.as_ref(), e.security_mode)).collect();
        offers.sort();
        offers.dedup();
        let asked: Vec<String> = wanted.iter().map(|(p, m)| named(p.to_uri(), *m)).collect();
        Error::new(format!("the server offers no endpoint with {} (it offers {}); nothing was sent", asked.join(" or "), offers.join(", ")))
    })?;
    endpoint.endpoint_url = url.into();
    Ok(endpoint)
}

/// Who opens the session. A user name and password go only over a signed or encrypted connection: without security
/// the password would cross the wire readable, or encrypted for a certificate nobody checked.
pub(crate) fn identity(login: Option<&Login>, endpoint: &EndpointDescription) -> Result<IdentityToken, Error> {
    match login {
        None => Ok(IdentityToken::Anonymous),
        Some(_) if endpoint.security_mode == MessageSecurityMode::None => Err(Error::new("a user name and password go only over a secured connection, not with security none; nothing was sent")),
        Some(l) => Ok(IdentityToken::UserName(l.user.clone(), l.password.clone().into())),
    }
}

/// The server's certificate must be in `trusted/` and fit the address and the server's application URI. An unknown one
/// is put in `rejected/`: whoever compared its thumbprint with the one the device shows trusts it by that thumbprint.
pub(crate) fn trusted(store: &CertificateStore, endpoint: &EndpointDescription, host: &str) -> Result<(), Error> {
    let cert = X509::from_byte_string(&endpoint.server_certificate).map_err(|e| Error::failed("the server's certificate", e))?;
    let rejected = store.rejected_certs_dir().join(CertificateStore::cert_file_name(&cert));
    let policy = SecurityPolicy::from_uri(endpoint.security_policy_uri.as_ref());
    let checked = store.validate_or_reject_application_instance_cert(&cert, policy, Some(host), Some(endpoint.server.application_uri.as_ref()));
    bounded(&store.rejected_certs_dir());
    checked.map_err(|e| {
        if rejected.exists() {
            let thumbprint = cert.thumbprint().as_hex_string();
            Error::new(format!(
                "the server's certificate is not trusted: compare its thumbprint {thumbprint} with the one the device shows, then run `opcua-once trust {thumbprint}` (it moves {rejected:?} to {:?}); nothing was sent",
                store.trusted_certs_dir()
            ))
        } else {
            Error::failed("the server's certificate", format!("{e}; nothing was sent"))
        }
    })
}

/// How many certificates `rejected/` keeps: a server that shows a new one at every attempt must not fill the disk.
const REJECTED: usize = 100;

/// Keep the newest [`REJECTED`] files of a directory.
fn bounded(dir: &Path) {
    let mut files: Vec<_> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path()))).collect();
    files.sort();
    for (_, old) in files.iter().rev().skip(REJECTED) {
        let _ = std::fs::remove_file(old);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use {MessageSecurityMode as M, SecurityPolicy as P};

    fn ask(security: &str, mode: Option<&str>) -> Result<Vec<(P, M)>, Error> {
        wanted(security.parse()?, mode.map(str::parse).transpose()?)
    }

    /// `plain` drops underscores, so `none_` would switch the protection off. A misspelt none is refused.
    #[test]
    fn a_misspelt_none_is_no_none() {
        assert_eq!(ask("None", None), Ok(vec![OPEN]));
        for s in ["none_", "_NONE", "n_o_n_e"] {
            assert!(ask(s, None).unwrap_err().message().contains("unknown security"), "{s}");
        }
        assert!(ask("Aes128_Sha256_RsaOaep", Some("Sign_And_Encrypt")).is_ok(), "the tools' spellings of the policies stay");
    }

    #[test]
    fn rejected_certificates_are_bounded() {
        let dir = std::env::temp_dir().join(format!("opcua-once-test-rejected-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..REJECTED + 5 {
            std::fs::write(dir.join(format!("{i:04}.der")), [0u8]).unwrap();
        }
        bounded(&dir);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), REJECTED);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_choice_the_strongest_policy_signed_and_encrypted_is_taken() {
        let offer = |p: P, m: M| EndpointDescription { endpoint_url: "opc.tcp://plc.local:4841/".into(), security_policy_uri: p.to_uri().into(), security_mode: m, ..Default::default() };
        let every: Vec<_> = [P::Basic128Rsa15, P::Basic256, P::Aes128Sha256RsaOaep, P::Basic256Sha256, P::Aes256Sha256RsaPss]
            .into_iter()
            .flat_map(|p| [offer(p, M::Sign), offer(p, M::SignAndEncrypt)])
            .chain([offer(P::None, M::None)])
            .collect();
        let pick = |security: &str, mode: Option<&str>, offered: &[EndpointDescription]| {
            choose(offered, "opc.tcp://10.0.0.5:4840/", &ask(security, mode)?).map(|e| (P::from_uri(e.security_policy_uri.as_ref()), e.security_mode, e.endpoint_url.to_string()))
        };
        assert_eq!(pick("strongest", None, &every), Ok((P::Aes256Sha256RsaPss, M::SignAndEncrypt, "opc.tcp://10.0.0.5:4840/".into())), "the strongest, at the address asked for, not the one advertised");
        let older: Vec<_> = every.iter().filter(|e| e.security_policy_uri.as_ref() != P::Aes256Sha256RsaPss.to_uri()).cloned().collect();
        assert_eq!(pick("strongest", None, &older).map(|e| e.0), Ok(P::Basic256Sha256));
        assert_eq!(pick("strongest", Some("sign"), &every).map(|e| (e.0, e.1)), Ok((P::Aes256Sha256RsaPss, M::Sign)));
        assert_eq!(pick("aes128sha256rsaoaep", None, &every).map(|e| (e.0, e.1)), Ok((P::Aes128Sha256RsaOaep, M::SignAndEncrypt)));
        assert_eq!(pick("Basic256Sha256", Some("Sign"), &every).map(|e| (e.0, e.1)), Ok((P::Basic256Sha256, M::Sign)));
        assert_eq!(pick("none", None, &every).map(|e| (e.0, e.1)), Ok((P::None, M::None)));
        // what is not offered, or deprecated, is never taken instead
        let weak: Vec<_> = every.iter().filter(|e| [P::Basic128Rsa15.to_uri(), P::Basic256.to_uri(), P::None.to_uri()].contains(&e.security_policy_uri.as_ref())).cloned().collect();
        let e = pick("strongest", None, &weak).unwrap_err();
        let m = e.message();
        assert!(m.contains("offers no endpoint") && m.contains("--security basic128rsa15 --mode sign") && m.contains("--security none") && m.contains("nothing was sent"), "{m}");
        assert!(e.may_retry());
        assert!(pick("basic256sha256", None, &[offer(P::Basic256Sha256, M::Sign)]).unwrap_err().message().contains("--security basic256sha256 --mode signandencrypt"), "no fallback to sign");
        for (s, m) in [("basic256", None), ("basic128rsa15", None), ("tls", None), ("strongest", Some("none")), ("strongest", Some("encrypt")), ("none", Some("sign"))] {
            assert!(pick(s, m, &every).is_err(), "{s} {m:?}");
        }
    }

    #[test]
    fn only_the_three_current_policies_signed_and_encrypted_are_taken_by_default() {
        assert!(taken_by_default(P::Basic256Sha256.to_uri(), M::SignAndEncrypt) && taken_by_default(P::Aes256Sha256RsaPss.to_uri(), M::SignAndEncrypt));
        assert!(!taken_by_default(P::Basic256Sha256.to_uri(), M::Sign) && !taken_by_default(P::Basic256.to_uri(), M::SignAndEncrypt) && !taken_by_default(P::None.to_uri(), M::None));
    }

    #[test]
    fn a_password_goes_only_over_a_secured_connection() {
        let login = Login { user: "operator".into(), password: "s3cret".into() };
        let over = |m| EndpointDescription { security_mode: m, ..Default::default() };
        assert!(matches!(identity(None, &over(M::None)), Ok(IdentityToken::Anonymous)));
        let e = identity(Some(&login), &over(M::None)).err().unwrap();
        assert!(e.message().contains("nothing was sent") && !e.message().contains("s3cret"), "{e}");
        for m in [M::Sign, M::SignAndEncrypt] {
            assert!(matches!(identity(Some(&login), &over(m)), Ok(IdentityToken::UserName(u, _)) if u == "operator"));
        }
        assert!(!format!("{login:?}").contains("s3cret"), "a login does not show its password");
    }
}
