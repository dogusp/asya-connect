//! Who a server has to be: known to an authority, or the very server whose certificate the user gave.
//!
//! What a certificate has to hold is checked by `rustls`'s WebPKI verifier, in every case but one. Here it is
//! decided which trusted certificates that verifier gets to see: an authority's always, a server's own one
//! only when the server shows exactly that certificate. So it vouches for the names in it and for
//! nobody else, whatever its key signed.
//!
//! The one case is an authority's certificate that a server shows as its own, which that verifier always
//! refuses. When it is byte for byte one of the CA file's, it needs no issuer, and only its names and its
//! dates are left to check; `rustls` checks that the server has its key, as for every other.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{WebPkiServerVerifier, verify_server_name};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, DigitallySignedStruct, Error, OtherError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use super::authority::is_authority;
use super::dates;
use crate::error::TlsError;

/// The server shows an authority's certificate as its own, and the CA file does not have it. Inside a
/// `rustls` error, which has no word for it.
#[derive(Debug)]
pub(crate) struct AuthorityAsServer;

impl fmt::Display for AuthorityAsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an authority's certificate shown as a server's own")
    }
}

impl std::error::Error for AuthorityAsServer {}

/// A server's own certificate, and the verifier that trusts nothing else.
type Own = (CertificateDer<'static>, Arc<WebPkiServerVerifier>);

#[derive(Debug)]
pub(super) struct Verifier {
    /// `None` when no authority is trusted.
    authorities: Option<Arc<WebPkiServerVerifier>>,
    own: Vec<Own>,
    /// The authorities of the CA file.
    shown: Arc<[CertificateDer<'static>]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Verifier {
    pub(super) fn new(
        authorities: &Arc<RootCertStore>,
        own: &[CertificateDer<'static>],
        shown: &Arc<[CertificateDer<'static>]>,
        provider: &Arc<CryptoProvider>,
    ) -> Result<Self, TlsError> {
        let verifier = |roots: Arc<RootCertStore>| {
            WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(provider))
                .build()
                .map_err(|_| TlsError::CaFile)
        };
        let authorities = if authorities.is_empty() {
            None
        } else {
            Some(verifier(Arc::clone(authorities))?)
        };
        let own = own
            .iter()
            .map(|certificate| {
                let mut roots = RootCertStore::empty();
                roots
                    .add(certificate.clone())
                    .map_err(|_| TlsError::CaFile)?;
                Ok((certificate.clone(), verifier(Arc::new(roots))?))
            })
            .collect::<Result<_, TlsError>>()?;
        Ok(Self {
            authorities,
            own,
            shown: Arc::clone(shown),
            algorithms: provider.signature_verification_algorithms,
        })
    }
}

/// The names and the dates of a certificate that is trusted itself.
fn verify_shown(
    certificate: &CertificateDer<'_>,
    server_name: &ServerName<'_>,
    now: UnixTime,
) -> Result<ServerCertVerified, Error> {
    let time = UNIX_EPOCH + Duration::from_secs(now.as_secs());
    // It was valid when the CA file was read.
    if !dates::is_valid_at(certificate, time) {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    verify_server_name(&ParsedCertificate::try_from(certificate)?, server_name)?;
    Ok(ServerCertVerified::assertion())
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let unknown = || Error::InvalidCertificate(CertificateError::UnknownIssuer);
        let own = self
            .own
            .iter()
            .find(|(certificate, _)| certificate.as_ref() == end_entity.as_ref());
        if let Some((_, verifier)) = own {
            let verified =
                verifier.verify_server_cert(end_entity, &[], server_name, ocsp_response, now);
            // It is its own issuer, or an authority's work after all.
            if verified.as_ref().err() != Some(&unknown()) {
                return verified;
            }
        }
        if self
            .shown
            .iter()
            .any(|certificate| certificate.as_ref() == end_entity.as_ref())
        {
            return verify_shown(end_entity, server_name, now);
        }
        let verified = match &self.authorities {
            Some(authorities) => authorities.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
            None => Err(unknown()),
        };
        verified.map_err(|error| match error {
            // What `rustls` says of it, or that nobody here knows it.
            Error::InvalidCertificate(
                CertificateError::Other(_) | CertificateError::UnknownIssuer,
            ) if is_authority(end_entity) => Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(AuthorityAsServer)),
            )),
            error => error,
        })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
