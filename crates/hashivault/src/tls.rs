//! Which certificate authorities a server's certificate must chain to, and the TLS settings.
//!
//! Two choices, as `vault` itself offers them (`VAULT_CACERT`):
//!
//! - [`Trust::system`]: the system's CA store. On Linux that is the bundle file the distribution's
//!   tools write (on Fedora `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, which
//!   `update-ca-trust` writes, so a company CA installed on the system is trusted), found in a
//!   fixed list of places ([`SYSTEM_BUNDLES`]). `SSL_CERT_FILE` and `SSL_CERT_DIR` are not read:
//!   whoever can set this process's environment must not be able to choose whom it trusts (the
//!   vault-client helper starts with an empty environment anyway, ARCHITECTURE section 2.2).
//!   Windows and macOS keep theirs behind services and libraries that the locked helper cannot
//!   have: there the main process reads it (`asya_connect_core`), writes it with [`encode_pem`]
//!   and hands it over as a CA file (docs/PORT.md 6.8);
//! - [`Trust::from_pem`]: only the authorities in a CA file, the one the user chose for a server
//!   with a private CA that the system does not trust, or the one the main process wrote.
//!
//! An authority counts only while its own certificate is valid, in all of these. `rustls` does not look
//! at those dates, so it is done here, where the certificates are decoded, on every system.
//!
//! **Only an authority vouches for others.** `rustls` does not look at that either: for it every trusted
//! certificate is an authority's, a server's own one (`cA: FALSE`) too, whose key could then make a
//! certificate for any other server. So such a one is left out of a system's store, on every system. In a
//! CA file, where the user puts the certificate of a server that signed its own, it counts only when
//! the server shows exactly this certificate, and only for the names in it. A certificate of version 1
//! cannot say what it is: a system's is left out, and in a CA file it is the authority that the user
//! chose it as.
//!
//! **An authority's certificate as a server's own.** `openssl req -x509` makes a certificate that says it
//! is an authority's, and many small servers show such a one. `rustls` refuses it from every server. When
//! it is in the CA file and the server shows exactly these bytes, it is taken all the same, for the names
//! and the dates in it: whoever has its key could as well make a certificate for the same server with it,
//! so nobody gets in who could not before. From a server whose certificate is not in the CA file it is an
//! error of its own ([`TlsError::AuthorityAsServer`]), as the user can do something about it. Such a
//! certificate proves nothing by itself, as anybody can make one with the server's name: the one for the CA
//! file comes from the server's administrator or from the server itself, never over the connection that
//! was refused.
//!
//! On Windows and macOS the authorities of the system arrive as a CA file ([`encode_pem`]), so this holds for
//! them too: a server that shows exactly the certificate of an authority that the system trusts is taken for
//! the names in it. That weakens nothing, as whoever has that key can sign a certificate for any server. The
//! main process leaves a server's own certificates out of that file, as is done here for a bundle.
//!
//! There is no way to accept any certificate: every handshake is verified by `rustls`'s WebPKI
//! verifier against one of these, for the host name of the address. TLS 1.3 and 1.2 (rustls's
//! safe defaults: forward-secret key exchange, AEAD ciphers only), with the aws-lc-rs provider,
//! which prefers the post-quantum hybrid key exchange `X25519MLKEM768` where the server offers
//! it. ALPN offers `http/1.1` only.
//!
//! In the vault-client helper, the system store is read before the helper confines itself, as it can
//! open no file afterwards; a chosen CA file is opened by the main process and its bytes are handed
//! over.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use base64ct::{Base64, Encoding};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::error::TlsError;

mod authority;
mod dates;
#[cfg_attr(target_os = "linux", path = "tls/linux.rs")]
#[cfg_attr(target_os = "macos", path = "tls/macos.rs")]
#[cfg_attr(windows, path = "tls/windows.rs")]
mod sys;
mod verify;

pub use authority::is_authority;
use authority::{Kind, kind};
pub(crate) use verify::AuthorityAsServer;
use verify::Verifier;

/// The largest CA file accepted, in bytes.
pub const MAX_CA_FILE: usize = 1 << 20;
/// The most certificates taken from a CA file.
pub const MAX_CA_CERTIFICATES: usize = 1024;
/// The largest system bundle read, in bytes (Fedora's holds about 150 authorities in 220 KiB).
pub const MAX_SYSTEM_BUNDLE: u64 = 8 << 20;
/// The most certificates taken from the system bundle.
pub const MAX_SYSTEM_CERTIFICATES: usize = 4096;
/// Where this system keeps a file with every authority it trusts, in the order tried. None on Windows
/// and macOS, where such a file does not exist or does not say what the user trusts.
pub const SYSTEM_BUNDLES: &[&str] = sys::BUNDLES;

/// The authorities a server certificate must chain to, and the servers that are known by their own
/// certificate.
#[derive(Clone)]
pub struct Trust {
    authorities: Arc<RootCertStore>,
    own: Arc<[CertificateDer<'static>]>,
    /// The authorities of a CA file again, whole: a server may show one of them as its own.
    shown: Arc<[CertificateDer<'static>]>,
}

/// Where trusted certificates come from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    System,
    CaFile,
}

impl Trust {
    /// The system's CA store: the first of [`SYSTEM_BUNDLES`] that exists, whatever the
    /// environment says. Certificates in it that cannot be used, are not valid today, or are not an
    /// authority's are skipped.
    ///
    /// # Errors
    /// [`TlsError::NoSystemRoots`] always on Windows and macOS (see the module); elsewhere if no
    /// bundle was found, the first one found cannot be read (never falling back to a later path),
    /// it is larger than [`MAX_SYSTEM_BUNDLE`], or it holds no usable certificate that is valid today.
    pub fn system() -> Result<Self, TlsError> {
        Self::from_bundles(SYSTEM_BUNDLES.iter().map(Path::new))
    }

    /// The first of `paths` that exists, read as a system bundle. Only a missing file moves on
    /// to the next path: one that exists but cannot be opened (permissions, an I/O error) fails,
    /// so the trust never silently falls back to another bundle than the system's own.
    pub(crate) fn from_bundles<'a>(
        paths: impl IntoIterator<Item = &'a Path>,
    ) -> Result<Self, TlsError> {
        let mut found = None;
        for path in paths {
            match std::fs::File::open(path) {
                Ok(file) => {
                    found = Some(file);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(TlsError::NoSystemRoots),
            }
        }
        let Some(file) = found else {
            return Err(TlsError::NoSystemRoots);
        };
        let mut pem = Vec::new();
        file.take(MAX_SYSTEM_BUNDLE + 1)
            .read_to_end(&mut pem)
            .map_err(|_| TlsError::NoSystemRoots)?;
        if pem.len() as u64 > MAX_SYSTEM_BUNDLE {
            return Err(TlsError::NoSystemRoots);
        }
        let certificates = CertificateDer::pem_slice_iter(&pem)
            .filter_map(Result::ok)
            .take(MAX_SYSTEM_CERTIFICATES)
            .filter(|certificate| is_authority(certificate));
        Self::collect(certificates, Origin::System).map_err(|_| TlsError::NoSystemRoots)
    }

    /// Only the authorities and servers in a PEM file (`-----BEGIN CERTIFICATE-----` blocks; other blocks are
    /// skipped). At most [`MAX_CA_FILE`] bytes and [`MAX_CA_CERTIFICATES`] certificates.
    ///
    /// # Errors
    /// [`TlsError::CaFile`] if the file is too large, damaged, or holds no usable certificate that is
    /// valid today.
    pub fn from_pem(pem: &[u8]) -> Result<Self, TlsError> {
        if pem.len() > MAX_CA_FILE {
            return Err(TlsError::CaFile);
        }
        let mut certificates = Vec::new();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|_| TlsError::CaFile)?;
            if certificates.len() == MAX_CA_CERTIFICATES {
                return Err(TlsError::CaFile);
            }
            certificates.push(certificate);
        }
        Self::from_certificates(certificates)
    }

    /// Only the given DER certificates, without those that are not valid today. One that is not an
    /// authority's counts for itself alone (see the module).
    ///
    /// # Errors
    /// [`TlsError::CaFile`] if none of them can be used.
    pub fn from_certificates(
        certificates: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, TlsError> {
        Self::collect(certificates, Origin::CaFile)
    }

    fn collect(
        certificates: impl IntoIterator<Item = CertificateDer<'static>>,
        origin: Origin,
    ) -> Result<Self, TlsError> {
        let now = SystemTime::now();
        let valid = certificates
            .into_iter()
            .filter(|certificate| dates::is_valid_at(certificate, now));
        let mut authorities = RootCertStore::empty();
        let mut own = Vec::new();
        let mut shown = Vec::new();
        for certificate in valid {
            // One that the verifier cannot use is left out.
            match kind(&certificate) {
                Some(Kind::Authority) if origin == Origin::CaFile => {
                    if authorities.add(certificate.clone()).is_ok() {
                        shown.push(certificate);
                    }
                }
                Some(Kind::Authority | Kind::Unsaid) => {
                    let _ = authorities.add(certificate);
                }
                Some(Kind::Own)
                    if RootCertStore::empty().add(certificate.clone()).is_ok()
                        && !own.contains(&certificate) =>
                {
                    own.push(certificate);
                }
                Some(Kind::Own) | None => {}
            }
        }
        if authorities.is_empty() && own.is_empty() {
            return Err(TlsError::CaFile);
        }
        Ok(Self {
            authorities: Arc::new(authorities),
            own: own.into(),
            shown: shown.into(),
        })
    }

    /// How many certificates are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.authorities.len() + self.own.len()
    }

    /// Whether none is trusted (never true for a value built by this type).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The client settings for one connection.
    pub(crate) fn client_config(&self) -> Result<Arc<ClientConfig>, TlsError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| TlsError::Handshake)?;
        let verifier = Verifier::new(&self.authorities, &self.own, &self.shown, &provider)?;
        // "Dangerous" is what a verifier could do. This one asks rustls's own in every case but the one it
        // says.
        let mut config = config
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

impl fmt::Debug for Trust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (authorities, own) = (self.authorities.len(), self.own.len());
        write!(f, "Trust({authorities} authorities, {own} servers)")
    }
}

/// The certificates as a PEM file, which [`Trust::from_pem`] reads: how the main process hands over
/// the CA store of a system that keeps it in no file. The caller keeps to [`MAX_CA_CERTIFICATES`]
/// and [`MAX_CA_FILE`].
#[must_use]
pub fn encode_pem<'a>(certificates: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut pem = Vec::new();
    for certificate in certificates {
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        // 64 characters a line (RFC 7468 section 2).
        for line in Base64::encode_string(certificate).as_bytes().chunks(64) {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pem_file_needs_a_certificate() {
        assert_eq!(Trust::from_pem(b"").unwrap_err(), TlsError::CaFile);
        assert_eq!(
            Trust::from_pem(
                b"-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n"
            )
            .unwrap_err(),
            TlsError::CaFile
        );
        let huge = vec![b'a'; MAX_CA_FILE + 1];
        assert_eq!(Trust::from_pem(&huge).unwrap_err(), TlsError::CaFile);
    }

    #[test]
    fn what_is_encoded_is_read_back() {
        let pem = generated_ca() + &generated_ca();
        let certificates: Vec<CertificateDer<'_>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let encoded = encode_pem(certificates.iter().map(AsRef::as_ref));
        assert!(encoded.split(|byte| *byte == b'\n').all(|l| l.len() <= 64));
        let again: Vec<CertificateDer<'_>> = CertificateDer::pem_slice_iter(&encoded)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(again, certificates);
        assert_eq!(Trust::from_pem(&encoded).unwrap().len(), 2);
        assert!(encode_pem([]).is_empty());
    }

    /// A CA that is valid between two days.
    pub(super) fn ca_valid(from: (i32, u8, u8), to: (i32, u8, u8)) -> rcgen::Certificate {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
        params.self_signed(&key).unwrap()
    }

    #[test]
    fn an_authority_that_ran_out_is_not_trusted() {
        let old = ca_valid((2000, 1, 1), (2001, 1, 1)).pem();
        let future = ca_valid((3000, 1, 1), (3001, 1, 1)).pem();
        // Alone: no authority at all, in a CA file as in a system's bundle.
        for alone in [&old, &future] {
            assert_eq!(
                Trust::from_pem(alone.as_bytes()).unwrap_err(),
                TlsError::CaFile
            );
        }
        let folder = tempfile::tempdir().unwrap();
        let bundle = folder.path().join("bundle.pem");
        std::fs::write(&bundle, &old).unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
        // Among others: left out.
        let all = old + &generated_ca() + &future;
        assert_eq!(Trust::from_pem(all.as_bytes()).unwrap().len(), 1);
        std::fs::write(&bundle, &all).unwrap();
        assert_eq!(Trust::from_bundles([bundle.as_path()]).unwrap().len(), 1);
    }

    pub(super) fn generated_ca() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn the_first_bundle_found_is_read() {
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("missing.pem");
        let bundle = folder.path().join("bundle.pem");
        let second = folder.path().join("second.pem");
        let mut text = generated_ca();
        text.push_str("-----BEGIN CERTIFICATE-----\nnot base64!\n-----END CERTIFICATE-----\n");
        text.push_str(&generated_ca());
        std::fs::write(&bundle, &text).unwrap();
        std::fs::write(&second, generated_ca()).unwrap();
        // The damaged block between the two is skipped, as the system's TLS libraries do.
        let trust =
            Trust::from_bundles([missing.as_path(), bundle.as_path(), second.as_path()]).unwrap();
        assert_eq!(trust.len(), 2);
        assert_eq!(
            Trust::from_bundles([missing.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
        std::fs::write(&bundle, b"no certificates here").unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
        let huge = std::fs::File::create(&bundle).unwrap();
        huge.set_len(MAX_SYSTEM_BUNDLE + 1).unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
    }

    #[test]
    fn a_generated_ca_is_accepted() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).unwrap();
        let trust = Trust::from_pem(ca.pem().as_bytes()).unwrap();
        assert_eq!(trust.len(), 1);
        assert!(trust.client_config().is_ok());
        assert_eq!(format!("{trust:?}"), "Trust(1 authorities, 0 servers)");
    }

    #[test]
    fn a_servers_own_certificate_is_no_authority() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["vault.test".to_owned()]).unwrap();
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        let own = params.self_signed(&key).unwrap().pem();
        // In a CA file it counts, once and for itself.
        let trust = Trust::from_pem(format!("{own}{own}{}", generated_ca()).as_bytes()).unwrap();
        assert_eq!(format!("{trust:?}"), "Trust(1 authorities, 1 servers)");
        assert_eq!(trust.len(), 2);
        assert!(trust.client_config().is_ok());
        let alone = Trust::from_pem(own.as_bytes()).unwrap();
        assert!(!alone.is_empty());
        assert!(alone.client_config().is_ok());
        // In a system's store it does not.
        let folder = tempfile::tempdir().unwrap();
        let bundle = folder.path().join("bundle.pem");
        std::fs::write(&bundle, own.clone() + &generated_ca()).unwrap();
        let system = Trust::from_bundles([bundle.as_path()]).unwrap();
        assert_eq!(format!("{system:?}"), "Trust(1 authorities, 0 servers)");
        std::fs::write(&bundle, &own).unwrap();
        assert_eq!(
            Trust::from_bundles([bundle.as_path()]).unwrap_err(),
            TlsError::NoSystemRoots
        );
    }
}
