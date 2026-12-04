//! The PKI directory: this client's own certificate and key, the server certificates it trusts, the ones it met and
//! did not trust.
//!
//! ```text
//! own/cert.der          this client's certificate, shown to servers
//! private/private.pem   its key (0600, in a directory only the owner may enter)
//! trusted/              the servers' certificates it trusts
//! rejected/             the ones it met and did not trust (the newest 100)
//! ```
use crate::Error;
use opcua::crypto::{CertificateStore, X509Data, X509};
use opcua::types::ApplicationDescription;
use std::path::{Path, PathBuf};

/// Where the PKI directory is when nothing else is said: `$OPCUA_ONCE_PKI`, else `opcua-once/pki` in the user's data
/// directory (`$XDG_DATA_HOME` or `~/.local/share`; `%APPDATA%` on Windows), else `opcua-once-pki` in the working
/// directory. Never the temp directory, where anyone could put a certificate.
pub fn default_pki() -> PathBuf {
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("OPCUA_ONCE_PKI") {
        return dir;
    }
    let data = if cfg!(windows) { var("APPDATA") } else { var("XDG_DATA_HOME").filter(|p| p.is_absolute()).or_else(|| var("HOME").map(|h| h.join(".local/share"))) };
    data.map_or_else(|| "opcua-once-pki".into(), |d| d.join("opcua-once").join("pki"))
}

/// A key that others may read is no key.
#[cfg(unix)]
fn private(key: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(key).map_err(|e| Error::failed(&format!("the key {key:?}"), e))?.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        Ok(())
    } else {
        Err(Error::new(format!("the key {key:?} can be read by others (mode {mode:o}): chmod 600 it; nothing was sent")))
    }
}

#[cfg(not(unix))]
fn private(_key: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn owner_only(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn owner_only(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// How long a certificate made here is valid, and from how many days before its end every connection warns.
const VALID_DAYS: u32 = 730;
const WARN_DAYS: i64 = 30;

/// This client's own certificate in the PKI directory `pki`, and whether it was made by this call. Made when there is
/// none, and with `renew` (the old pair stays as `*.old`); the servers that check client certificates must trust a new
/// one. A certificate from the plant's PKI is used as it is: put it and its key in place of the two files.
pub fn certificate(pki: &Path, renew: bool) -> Result<(X509, bool), Error> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let store = CertificateStore::new(pki);
    let (cert, key) = (store.own_certificate_path(), store.own_private_key_path());
    match (store.read_own_cert(), store.read_own_pkey()) {
        (Ok(mine), Ok(_)) if !renew => return private(&key).map(|_| (mine, false)),
        (Ok(_), Ok(_)) => {
            for f in [&cert, &key] {
                std::fs::rename(f, format!("{}.old", f.display())).map_err(|e| Error::failed(&format!("keep {f:?}"), e))?;
            }
        }
        _ => {}
    }
    let private_dir = key.parent().unwrap_or(&key);
    std::fs::create_dir_all(private_dir).and_then(|_| owner_only(private_dir, 0o700)).map_err(|e| Error::failed(&format!("make {private_dir:?}"), e))?;
    let host = X509Data::computer_hostnames().into_iter().next().unwrap_or_else(|| "localhost".into());
    let me = ApplicationDescription { application_uri: format!("urn:{host}:opcua-once").into(), application_name: "opcua-once".into(), ..Default::default() };
    let data = X509Data {
        common_name: format!("opcua-once {host}"),
        organization: "opcua-once".into(),
        organizational_unit: String::new(),
        country: String::new(),
        state: String::new(),
        certificate_duration_days: VALID_DAYS,
        ..X509Data::from(me)
    };
    let (mine, _) = CertificateStore::create_certificate_and_key(&data, true, &cert, &key).map_err(|e| Error::failed("make the client's certificate", e))?;
    owner_only(&key, 0o600).map_err(|e| Error::failed(&format!("protect {key:?}"), e))?;
    Ok((mine, true))
}

/// What a person needs to know about a certificate, to trust it or to renew it: three indented lines.
pub fn about(cert: &X509) -> String {
    let until = cert.not_after().map_or("?".into(), |t| t.to_rfc3339());
    format!("  application URI {}\n  valid until {until}\n  thumbprint {}", application_uri(cert).unwrap_or_default(), cert.thumbprint().as_hex_string())
}

/// The application URI a certificate is for (its first URI name): a session must say the same.
pub(crate) fn application_uri(cert: &X509) -> Option<String> {
    use x509_cert::{
        der::Decode,
        ext::pkix::{name::GeneralName, SubjectAltName},
    };
    let parsed = x509_cert::Certificate::from_der(&cert.to_der().ok()?).ok()?;
    let (_, names) = parsed.tbs_certificate.get::<SubjectAltName>().ok()??;
    names.0.into_iter().find_map(|n| match n {
        GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
        _ => None,
    })
}

/// Before a secured connection: an expired certificate is an error (nothing is sent), one that runs out soon a warning.
pub(crate) fn usable(pki: &Path, mine: &X509, warn: fn(&str)) -> Result<(), Error> {
    let (path, now) = (CertificateStore::new(pki).own_certificate_path(), opcua::types::DateTime::now().as_chrono());
    let until = mine.not_after().map_err(|_| Error::failed("the client's certificate", "it has no end"))?;
    let renew = "`opcua-once cert renew` makes a new one, which the servers that check client certificates must then trust";
    if until <= now {
        return Err(Error::new(format!("the client's certificate {path:?} expired on {}: {renew}; nothing was sent", until.to_rfc3339())));
    }
    if (until - now).num_days() < WARN_DAYS {
        warn(&format!("the client's certificate {path:?} expires on {}: {renew}", until.to_rfc3339()));
    }
    Ok(())
}

/// Trust a server certificate that was met and rejected: the one in `rejected/` with this thumbprint (as the refusal
/// printed it, 40 hex digits, in any case, with or without colons or spaces) is moved to `trusted/`. Returns where it
/// is now. Compare the thumbprint with the one the device shows first: whoever holds the key of a trusted certificate
/// is the server.
pub fn trust(pki: &Path, thumbprint: &str) -> Result<PathBuf, Error> {
    let wanted: String = thumbprint.chars().filter(|c| !matches!(c, ':' | ' ')).collect::<String>().to_ascii_lowercase();
    if wanted.len() != 40 || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new(format!("'{thumbprint}' is no thumbprint (40 hex digits, as the refusal printed it)")));
    }
    let store = CertificateStore::new(pki);
    let (rejected, trusted) = (store.rejected_certs_dir(), store.trusted_certs_dir());
    let is = |path: &Path| CertificateStore::read_cert(path).is_ok_and(|c| c.thumbprint().as_hex_string().eq_ignore_ascii_case(&wanted));
    let files = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
    if let Some(found) = files(&rejected).into_iter().find(|p| is(p)) {
        let to = trusted.join(found.file_name().unwrap_or_default());
        std::fs::create_dir_all(&trusted).and_then(|_| std::fs::rename(&found, &to)).map_err(|e| Error::failed(&format!("move {found:?} to {trusted:?}"), e))?;
        return Ok(to);
    }
    match files(&trusted).into_iter().find(|p| is(p)) {
        Some(already) => Ok(already),
        None => Err(Error::new(format!("no certificate with thumbprint {wanted} in {rejected:?}: a server's certificate gets there when a connection to it is refused"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("opcua-once-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn the_certificate_is_made_once_and_renewed_on_request() {
        let pki = scratch("pki-own");
        let (first, made) = certificate(&pki, false).unwrap();
        assert!(made);
        let shown = about(&first);
        assert!(shown.contains("application URI urn:") && shown.contains(":opcua-once") && shown.contains("valid until") && shown.contains("thumbprint"), "{shown}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &str| std::fs::metadata(pki.join(p)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode("private/private.pem"), 0o600, "the key is the owner's alone");
            assert_eq!(mode("private"), 0o700);
        }
        let (again, made) = certificate(&pki, false).unwrap();
        assert!(!made && again.thumbprint().as_hex_string() == first.thumbprint().as_hex_string(), "made once, then read");
        let (renewed, made) = certificate(&pki, true).unwrap();
        assert!(made && renewed.thumbprint().as_hex_string() != first.thumbprint().as_hex_string());
        assert!(pki.join("own/cert.der.old").exists() && pki.join("private/private.pem.old").exists(), "the old pair is kept");
        let _ = std::fs::remove_dir_all(&pki);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let pki = scratch("pki-open-key");
        certificate(&pki, false).unwrap();
        let key = pki.join("private/private.pem");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = certificate(&pki, false).unwrap_err();
        assert!(e.message().contains("can be read by others") && e.message().contains("chmod 600") && e.may_retry(), "{e}");
        let _ = std::fs::remove_dir_all(&pki);
    }

    #[test]
    fn a_rejected_certificate_is_trusted_by_its_thumbprint() {
        let (pki, other) = (scratch("pki-trust"), scratch("pki-trust-server"));
        let (server, _) = certificate(&other, false).unwrap();
        let thumbprint = server.thumbprint().as_hex_string();
        let store = CertificateStore::new(&pki);
        let name = CertificateStore::cert_file_name(&server);
        std::fs::create_dir_all(store.rejected_certs_dir()).unwrap();
        std::fs::write(store.rejected_certs_dir().join(&name), server.to_der().unwrap()).unwrap();
        std::fs::write(store.rejected_certs_dir().join("noise.der"), b"not a certificate").unwrap();

        for no in ["", "abc", &thumbprint[..39], &format!("{thumbprint}0"), &thumbprint.replace(|c: char| c.is_ascii_hexdigit(), "z")] {
            assert!(trust(&pki, no).unwrap_err().message().contains("is no thumbprint"), "{no}");
        }
        let stranger = "0".repeat(40);
        assert!(trust(&pki, &stranger).unwrap_err().message().contains("no certificate with thumbprint"));
        assert!(!store.trusted_certs_dir().join(&name).exists());

        let spaced: String = thumbprint.to_ascii_uppercase().as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join(":");
        let to = trust(&pki, &spaced).unwrap();
        assert_eq!(to, store.trusted_certs_dir().join(&name));
        assert!(to.exists() && !store.rejected_certs_dir().join(&name).exists());
        assert_eq!(trust(&pki, &thumbprint).unwrap(), to, "already trusted: said, not an error");
        for dir in [pki, other] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
