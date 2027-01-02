//! Whether a certificate may vouch for others. Certificate verification leaves that out for whom it is
//! told to trust: `rustls-webpki` makes a name and a key of a trusted certificate and "performs no
//! additional checks", not even whether it is an authority's (`anchor_from_trusted_cert`, 0.103.17). So
//! a server's own certificate among the trusted ones would vouch for every other server as well.

use der::asn1::OctetStringRef;
use der::{Decode, Reader, SliceReader, Tag, TagNumber};

/// `2.5.29.19`, basic constraints (RFC 5280 section 4.2.1.9), with its tag and length.
const BASIC_CONSTRAINTS: &[u8] = &[6, 3, 0x55, 0x1d, 0x13];

/// Whose certificate it is, by its own words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// An authority's: its basic constraints say so.
    Authority,
    /// A certificate of version 1, which cannot say it. Whoever trusts it has to know.
    Unsaid,
    /// Not an authority's: it says so, or leaves out what an authority has to say.
    Own,
}

/// Whether `certificate` says of itself that it is a certificate authority's. Only such a one may come
/// from a system's store; not when it cannot be read.
#[must_use]
pub fn is_authority(certificate: &[u8]) -> bool {
    kind(certificate) == Some(Kind::Authority)
}

/// `None` when it cannot be read.
pub(super) fn kind(certificate: &[u8]) -> Option<Kind> {
    read(certificate).ok()
}

fn read(certificate: &[u8]) -> Result<Kind, der::Error> {
    let mut reader = SliceReader::new(certificate)?;
    let kind = reader.sequence::<_, _, der::Error>(|certificate| {
        let kind = certificate.sequence::<_, _, der::Error>(in_body)?;
        // The algorithm and the signature.
        certificate.tlv_bytes()?;
        certificate.tlv_bytes()?;
        Ok(kind)
    })?;
    reader.finish()?;
    Ok(kind)
}

fn is_context(tag: Tag, wanted: u32) -> bool {
    matches!(tag, Tag::ContextSpecific { number, .. } if number == TagNumber(wanted))
}

fn in_body(body: &mut SliceReader<'_>) -> Result<Kind, der::Error> {
    let has_version = is_context(Tag::peek(body)?, 0);
    if has_version {
        body.tlv_bytes()?;
    }
    // The serial number, the algorithm, the issuer, the dates, the name and the key.
    for _ in 0..6 {
        body.tlv_bytes()?;
    }
    let mut kind = if has_version { Kind::Own } else { Kind::Unsaid };
    while !body.is_finished() {
        let extensions = is_context(Tag::peek(body)?, 3);
        let field = body.tlv_bytes()?;
        if extensions {
            kind = if in_extensions(field)? {
                Kind::Authority
            } else {
                Kind::Own
            };
        }
    }
    Ok(kind)
}

/// Whether the extensions, in their `[3]`, say that it is an authority.
fn in_extensions(field: &[u8]) -> Result<bool, der::Error> {
    let mut reader = SliceReader::new(field)?;
    let header = der::Header::decode(&mut reader)?;
    let mut said = None;
    reader.read_nested(header.length(), |explicit| {
        explicit.sequence::<_, _, der::Error>(|extensions| {
            while !extensions.is_finished() {
                let constraints = extensions.sequence::<_, _, der::Error>(in_extension)?;
                if let Some(authority) = constraints {
                    // Said twice, it is not said at all (RFC 5280 section 4.2).
                    said = Some(authority && said.is_none());
                }
            }
            Ok(())
        })
    })?;
    reader.finish()?;
    Ok(said.unwrap_or(false))
}

/// What one extension says about it: `None` when it is another extension.
fn in_extension(extension: &mut SliceReader<'_>) -> Result<Option<bool>, der::Error> {
    let name = extension.tlv_bytes()?;
    // Whether it is critical.
    if Tag::peek(extension)? == Tag::Boolean {
        extension.tlv_bytes()?;
    }
    let value: &OctetStringRef = extension.decode()?;
    if name != BASIC_CONSTRAINTS {
        return Ok(None);
    }
    let mut reader = SliceReader::new(value.as_bytes())?;
    let authority = reader.sequence::<_, _, der::Error>(|constraints| {
        // `cA` is left out when it is false.
        let authority = if !constraints.is_finished() && Tag::peek(constraints)? == Tag::Boolean {
            constraints.decode::<bool>()?
        } else {
            false
        };
        // How many authorities may stand below it.
        if !constraints.is_finished() {
            constraints.tlv_bytes()?;
        }
        Ok(authority)
    })?;
    reader.finish()?;
    Ok(Some(authority))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rcgen::{BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair};

    use super::*;

    fn certificate(is_ca: IsCa, more: Vec<CustomExtension>) -> Vec<u8> {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["vault.test".to_owned()]).unwrap();
        params.is_ca = is_ca;
        params.custom_extensions = more;
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn only_what_says_so_is_an_authority() {
        for constraints in [
            BasicConstraints::Unconstrained,
            BasicConstraints::Constrained(0),
            BasicConstraints::Constrained(3),
        ] {
            let authority = certificate(IsCa::Ca(constraints), Vec::new());
            assert_eq!(kind(&authority), Some(Kind::Authority));
            assert!(is_authority(&authority));
        }
        for own in [IsCa::ExplicitNoCa, IsCa::NoCa] {
            let own = certificate(own, Vec::new());
            assert_eq!(kind(&own), Some(Kind::Own));
            assert!(!is_authority(&own));
        }
    }

    #[test]
    fn what_is_said_twice_is_not_said() {
        // `cA: TRUE` both times.
        let again = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x30, 3, 1, 1, 0xff]);
        let twice = certificate(IsCa::Ca(BasicConstraints::Unconstrained), vec![again]);
        assert_eq!(kind(&twice), Some(Kind::Own));
    }

    /// A certificate with a version, if `version`, and these extensions, if any. What is not looked at is
    /// empty.
    fn made(version: bool, extensions: Option<&[u8]>) -> Vec<u8> {
        let wrap = |tag: u8, content: &[u8]| {
            let mut all = vec![tag, u8::try_from(content.len()).unwrap()];
            all.extend_from_slice(content);
            all
        };
        let mut body = Vec::new();
        if version {
            body.extend_from_slice(&[0xa0, 3, 2, 1, 2]);
        }
        body.extend_from_slice(&[2, 1, 1]);
        body.extend_from_slice(&[0x30, 0].repeat(5));
        if let Some(extensions) = extensions {
            body.extend(wrap(0xa3, &wrap(0x30, extensions)));
        }
        let mut all = wrap(0x30, &body);
        all.extend_from_slice(&[0x30, 0, 3, 1, 0]);
        wrap(0x30, &all)
    }

    #[test]
    fn a_certificate_of_version_1_says_nothing() {
        assert_eq!(kind(&made(false, None)), Some(Kind::Unsaid));
        assert!(!is_authority(&made(false, None)));
        // One that could have said it.
        assert_eq!(kind(&made(true, None)), Some(Kind::Own));
    }

    #[test]
    fn a_half_true_answer_counts_as_none() {
        let constraints = |value: &[u8]| {
            let mut content = BASIC_CONSTRAINTS.to_vec();
            content.extend_from_slice(&[4, u8::try_from(value.len()).unwrap()]);
            content.extend_from_slice(value);
            let mut extension = vec![0x30, u8::try_from(content.len()).unwrap()];
            extension.extend_from_slice(&content);
            extension
        };
        let of = |value: &[u8]| kind(&made(true, Some(&constraints(value))));
        assert_eq!(of(&[0x30, 3, 1, 1, 0xff]), Some(Kind::Authority));
        assert_eq!(of(&[0x30, 6, 1, 1, 0xff, 2, 1, 0]), Some(Kind::Authority));
        assert_eq!(of(&[0x30, 0]), Some(Kind::Own));
        assert_eq!(of(&[0x30, 3, 1, 1, 0]), Some(Kind::Own));
        // Not DER's true, something after it, nothing at all.
        assert_eq!(of(&[0x30, 3, 1, 1, 1]), None);
        assert_eq!(of(&[0x30, 3, 1, 1, 0xff, 0]), None);
        assert_eq!(of(&[]), None);
    }

    proptest! {
        #[test]
        fn bytes_of_any_kind_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = kind(&bytes);
        }

        #[test]
        fn a_changed_byte_never_panics(at_byte in any::<prop::sample::Index>(), byte in any::<u8>()) {
            let mut own = made(true, Some(&[0x30, 7, 6, 3, 0x55, 0x1d, 0x13, 4, 0]));
            let changed = at_byte.index(own.len());
            own[changed] = byte;
            let _ = kind(&own);
        }
    }
}
