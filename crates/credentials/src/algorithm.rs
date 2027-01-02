//! The names of the signatures a key can make (RFC 4253, 8332, 5656, 8709; OpenSSH's `PROTOCOL.certkeys`
//! and `PROTOCOL.u2f`).
//!
//! `ssh-rsa` and its certificate are not among them: they are SHA-1, and nothing here signs with that.

use asya_connect_ssh_wire::RsaBest;
use ssh_key::HashAlg;

/// The agent's flags for an RSA signature (RFC 9987 section 3.6.1; `SSH_AGENT_RSA_SHA2_256` and `_512`).
pub(crate) const AGENT_SHA256: u32 = 2;
pub(crate) const AGENT_SHA512: u32 = 4;

/// One way a kind of key signs.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Algorithm {
    /// The kind of key, as its own bytes name it.
    pub(crate) key: &'static str,
    /// The name of the signature, and of the request for it with the plain key.
    pub(crate) plain: &'static str,
    /// The name of the request with a certificate.
    pub(crate) certificate: &'static str,
    /// For RSA.
    pub(crate) hash: Option<HashAlg>,
    pub(crate) agent_flags: u32,
}

impl Algorithm {
    const fn new(key: &'static str, certificate: &'static str) -> Self {
        Self {
            key,
            plain: key,
            certificate,
            hash: None,
            agent_flags: 0,
        }
    }

    /// The name that goes into the request.
    pub(crate) const fn name(&self, with_certificate: bool) -> &'static str {
        if with_certificate {
            self.certificate
        } else {
            self.plain
        }
    }
}

const RSA: &str = "ssh-rsa";

/// Of one kind of key the better one comes first.
const ALL: &[Algorithm] = &[
    Algorithm::new("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"),
    Algorithm::new(
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ),
    Algorithm::new(
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    ),
    Algorithm::new(
        "ecdsa-sha2-nistp521",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    ),
    Algorithm {
        key: RSA,
        plain: "rsa-sha2-512",
        certificate: "rsa-sha2-512-cert-v01@openssh.com",
        hash: Some(HashAlg::Sha512),
        agent_flags: AGENT_SHA512,
    },
    Algorithm {
        key: RSA,
        plain: "rsa-sha2-256",
        certificate: "rsa-sha2-256-cert-v01@openssh.com",
        hash: Some(HashAlg::Sha256),
        agent_flags: AGENT_SHA256,
    },
    Algorithm::new(
        "sk-ssh-ed25519@openssh.com",
        "sk-ssh-ed25519-cert-v01@openssh.com",
    ),
    Algorithm::new(
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    ),
    Algorithm::new("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"),
];

/// Every way a key of this kind signs, the best first.
pub(crate) fn of_key(kind: &str) -> impl Iterator<Item = &'static Algorithm> {
    ALL.iter().filter(move |algorithm| algorithm.key == kind)
}

/// The ways to try with a server, the best first. None: the key is not offered.
pub(crate) fn to_try(kind: &str, rsa: RsaBest) -> impl Iterator<Item = &'static Algorithm> {
    of_key(kind).filter(move |algorithm| match (algorithm.hash, rsa) {
        (None, _) | (Some(_), RsaBest::Unknown) => true,
        (Some(hash), RsaBest::Sha512) => hash == HashAlg::Sha512,
        (Some(hash), RsaBest::Sha256) => hash == HashAlg::Sha256,
        (Some(_), RsaBest::Sha1Only) => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_sha1() {
        for algorithm in ALL {
            assert!(!algorithm.plain.starts_with("ssh-rsa"));
            assert!(!algorithm.certificate.starts_with("ssh-rsa"));
            assert_eq!(algorithm.key == RSA, algorithm.hash.is_some());
            assert_eq!(algorithm.key == RSA, algorithm.agent_flags != 0);
        }
    }

    #[test]
    fn rsa_goes_by_what_the_server_takes() {
        let names = |kind, rsa| -> Vec<_> {
            to_try(kind, rsa)
                .map(|algorithm| algorithm.name(false))
                .collect()
        };
        for (rsa, expected) in [
            (RsaBest::Sha512, &["rsa-sha2-512"][..]),
            (RsaBest::Sha256, &["rsa-sha2-256"]),
            (RsaBest::Unknown, &["rsa-sha2-512", "rsa-sha2-256"]),
            (RsaBest::Sha1Only, &[]),
        ] {
            assert_eq!(names(RSA, rsa), expected);
            assert_eq!(names("ssh-ed25519", rsa), ["ssh-ed25519"]);
        }
        assert!(names("ssh-dss", RsaBest::Unknown).is_empty());
    }
}
