//! Who a server has to be: known to an authority, or the very server whose certificate the user gave.
//!
//! What a certificate has to hold is checked by `rustls`'s WebPKI verifier in every case. Here it is only
//! decided which trusted certificates that verifier gets to see: an authority's always, a server's own one
//! only when the server shows exactly that certificate. So it vouches for the names in it and for
//! nobody else, whatever its key signed.

use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::{CertificateError, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::error::TlsError;

/// A server's own certificate, and the verifier that trusts nothing else.
type Own = (CertificateDer<'static>, Arc<WebPkiServerVerifier>);

#[derive(Debug)]
pub(super) struct Verifier {
    /// `None` when no authority is trusted.
    authorities: Option<Arc<WebPkiServerVerifier>>,
    own: Vec<Own>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl Verifier {
    pub(super) fn new(
        authorities: &Arc<RootCertStore>,
        own: &[CertificateDer<'static>],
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
            algorithms: provider.signature_verification_algorithms,
        })
    }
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
        let authorities = self.authorities.as_ref().ok_or_else(unknown)?;
        authorities.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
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
