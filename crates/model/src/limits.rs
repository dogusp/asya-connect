//! The limits a signed SSH certificate comes with, and a digest of them: what is asked about "once
//! per set of limits" (DESIGN, "The certificate comes with limits").
//!
//! HashiCorp Vault may sign a certificate that runs one command only (`force-command`) or is good
//! from some addresses only (`source-address`). The server enforces them; the user is told before the
//! first use, and local state remembers that by this digest. It is over the role, with who signs it,
//! and every limit with its value, so another command, or another role with the same one, is told
//! again. It allows nothing: whether the role may be used at all is a [`crate::SentCredential`].
//!
//! The digest is BLAKE2b-256 over `asya-connect-limits-v1`, the server, the namespace (empty when
//! there is none, which is no namespace's name), the mount and the role, then each limit's name and
//! value by the names' order; every text is its length (4 bytes, big-endian) and its UTF-8 bytes.

use std::collections::BTreeMap;
use std::fmt;

use blake2::{Blake2b256, Digest};

use crate::powers::{VaultCertificate, push_text};

/// The digest of a certificate's role and limits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LimitsDigest([u8; 32]);

impl LimitsDigest {
    /// The digest of `limits`, by name, of a certificate signed for `certificate`. `None` when there
    /// are none: nothing is told then.
    pub fn of(certificate: &VaultCertificate, limits: &BTreeMap<String, String>) -> Option<Self> {
        if limits.is_empty() {
            return None;
        }
        let mut out = b"asya-connect-limits-v1".to_vec();
        let signer = &certificate.signer;
        push_text(&mut out, signer.server.as_str());
        push_text(
            &mut out,
            signer.namespace.as_ref().map_or("", |name| name.as_str()),
        );
        push_text(&mut out, signer.mount.as_str());
        push_text(&mut out, certificate.role.as_str());
        for (name, value) in limits {
            push_text(&mut out, name);
            push_text(&mut out, value);
        }
        Some(Self(Blake2b256::digest(&out).into()))
    }

    /// The digest's bytes, to keep in local state.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for LimitsDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LimitsDigest(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::powers::VaultSigner;
    use crate::text::{VaultAddress, VaultMount, VaultNamespace, VaultRole};

    fn certificate(namespace: Option<&str>, role: &str) -> VaultCertificate {
        VaultCertificate {
            signer: VaultSigner {
                server: VaultAddress::new("https://vault.example.org:8200").unwrap(),
                namespace: namespace.map(|text| VaultNamespace::new(text).unwrap()),
                mount: VaultMount::new("ssh").unwrap(),
            },
            role: VaultRole::new(role).unwrap(),
        }
    }

    fn limits(of: &[(&str, &str)]) -> BTreeMap<String, String> {
        of.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn another_limit_value_role_or_signer_is_another_digest() {
        let ops = certificate(None, "ops");
        let command = limits(&[("force-command", "backup.sh")]);
        let both = [
            ("force-command", "backup.sh"),
            ("source-address", "192.0.2.0/24"),
        ];
        let digests = [
            LimitsDigest::of(&ops, &command),
            LimitsDigest::of(&ops, &limits(&[("force-command", "restore.sh")])),
            LimitsDigest::of(&ops, &limits(&[("source-address", "backup.sh")])),
            LimitsDigest::of(&ops, &limits(&both)),
            LimitsDigest::of(&ops, &limits(&[("force-commandbackup.sh", "")])),
            LimitsDigest::of(&certificate(None, "admin"), &command),
            LimitsDigest::of(&certificate(Some("team/"), "ops"), &command),
        ];
        for (at, one) in digests.iter().enumerate() {
            assert!(one.is_some());
            assert!(
                digests.iter().skip(at + 1).all(|other| other != one),
                "{at}"
            );
        }
        assert_eq!(digests[0], LimitsDigest::of(&ops, &command));
        assert_eq!(LimitsDigest::of(&ops, &BTreeMap::new()), None);
    }
}
