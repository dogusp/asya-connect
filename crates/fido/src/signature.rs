//! Signatures for SSH keys that live on a security key (OpenSSH's `PROTOCOL.u2f`): an assertion
//! (CTAP 2.1, section 6.2) for the application and key handle that the private key file holds.
//!
//! What is checked here is what the key has to say for the signature to be worth sending. Whether it holds
//! is checked by who asks, who has the public key.

use sha2::{Digest, Sha256};

use crate::error::FidoError;
use crate::request::{self, Application, is_credential_id};

/// What every application of an SSH key begins with (`ssh-keygen -O application`). Others are names of
/// websites and programs, the vault's among them: a signature for one of those would sign in there.
pub const SSH_APPLICATION: &str = "ssh:";
/// The longest text that is signed. A request to sign in has the certificate in it.
const MAX_MESSAGE: usize = 64 * 1024;
/// An Ed25519 signature.
const ED25519_BYTES: usize = 64;
/// An ECDSA signature for P-256 in DER: two numbers of 1 to 33 bytes.
const P256_BYTES: std::ops::RangeInclusive<usize> = 8..=72;

pub(crate) const USER_PRESENT: u8 = 0x01;
pub(crate) const USER_VERIFIED: u8 = 0x04;

/// The kinds of SSH keys a security key can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkAlgorithm {
    /// `sk-ssh-ed25519@openssh.com`.
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com`.
    EcdsaP256,
}

/// What to sign, and with which key.
#[derive(Clone, Copy)]
pub struct SshSign<'a> {
    /// The application the key was made for, `ssh:` or what begins so ([`SSH_APPLICATION`]). Any other is
    /// refused.
    pub application: &'a str,
    /// The key's name for it, from the private key file.
    pub key_handle: &'a [u8],
    /// What is signed, whole: the security key gets its SHA-256.
    pub message: &'a [u8],
    /// The key was made so that it signs only for a user it verified.
    pub verify_user: bool,
    /// The kind of key.
    pub algorithm: SkAlgorithm,
}

/// What the security key made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkSignature {
    /// The signature: 64 bytes for Ed25519, DER (`SEQUENCE` of two `INTEGER`s) for ECDSA.
    pub signature: Vec<u8>,
    /// The flags it signed: 1, the user touched the key; 4, it verified them.
    pub flags: u8,
    /// Its counter.
    pub counter: u32,
}

impl SshSign<'_> {
    pub(crate) fn application(&self) -> Application<'_> {
        Application {
            id: self.application,
            name: "SSH",
        }
    }

    #[cfg_attr(windows, allow(dead_code, reason = "Windows makes the hash itself"))]
    pub(crate) fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.message).into()
    }

    /// Refuses what no key could take, before one is asked.
    pub(crate) fn check(&self) -> Result<(), FidoError> {
        request::check(&self.application(), &[])?;
        if !self.application.starts_with(SSH_APPLICATION) {
            return Err(FidoError::InvalidRequest("the application of an SSH key"));
        }
        if !is_credential_id(self.key_handle) {
            return Err(FidoError::InvalidRequest("the length of the key handle"));
        }
        if self.message.len() > MAX_MESSAGE {
            return Err(FidoError::InvalidRequest("the length of what is signed"));
        }
        Ok(())
    }

    /// The signature out of the authenticator data and the signature that a key gave.
    pub(crate) fn read(&self, data: &[u8], signature: &[u8]) -> Result<SkSignature, FidoError> {
        let wrong = FidoError::Misbehaves("its signature");
        let Some((hash, [flags, counter @ ..])) = data.split_first_chunk::<32>() else {
            return Err(wrong);
        };
        // Nothing may follow the counter: an SSH server would not get it, and the signature not hold there.
        let counter = <[u8; 4]>::try_from(counter).map_err(|_| wrong.clone())?;
        if *hash != <[u8; 32]>::from(Sha256::digest(self.application)) {
            return Err(wrong);
        }
        if flags & USER_PRESENT == 0 || (self.verify_user && flags & USER_VERIFIED == 0) {
            return Err(FidoError::Misbehaves("it did not verify its user"));
        }
        let has_its_form = match self.algorithm {
            SkAlgorithm::Ed25519 => signature.len() == ED25519_BYTES,
            SkAlgorithm::EcdsaP256 => {
                P256_BYTES.contains(&signature.len()) && signature.first() == Some(&0x30)
            }
        };
        if !has_its_form {
            return Err(wrong);
        }
        Ok(SkSignature {
            signature: signature.to_vec(),
            flags: *flags,
            counter: u32::from_be_bytes(counter),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: SshSign<'static> = SshSign {
        application: "ssh:",
        key_handle: &[1; 64],
        message: b"what is signed",
        verify_user: false,
        algorithm: SkAlgorithm::Ed25519,
    };

    fn data(application: &str, flags: u8) -> Vec<u8> {
        let hash: [u8; 32] = Sha256::digest(application).into();
        [&hash[..], &[flags, 1, 2, 3, 4]].concat()
    }

    #[test]
    fn requests_are_checked() {
        REQUEST.check().unwrap();
        let named = SshSign {
            application: "ssh:work",
            ..REQUEST
        };
        named.check().unwrap();
        for bad in [
            // The vault's own, a website's, and what only looks like SSH's.
            SshSign {
                application: "io.github.dogusp.AsyaConnect",
                ..REQUEST
            },
            SshSign {
                application: "https://example.org",
                ..REQUEST
            },
            SshSign {
                application: "example.org/ssh:",
                ..REQUEST
            },
            SshSign {
                application: "SSH:",
                ..REQUEST
            },
            SshSign {
                application: "",
                ..REQUEST
            },
            SshSign {
                application: "ssh:\n",
                ..REQUEST
            },
            SshSign {
                key_handle: &[],
                ..REQUEST
            },
            SshSign {
                key_handle: &[1; 1024],
                ..REQUEST
            },
            SshSign {
                message: &vec![0; MAX_MESSAGE + 1],
                ..REQUEST
            },
        ] {
            assert!(matches!(bad.check(), Err(FidoError::InvalidRequest(_))));
        }
    }

    #[test]
    fn a_signature_is_read_with_its_flags_and_counter() {
        let read = REQUEST.read(&data("ssh:", 5), &[7; 64]).unwrap();
        assert_eq!((read.flags, read.counter), (5, 0x0102_0304));
        assert_eq!(read.signature, [7; 64]);
        let ecdsa = SshSign {
            algorithm: SkAlgorithm::EcdsaP256,
            ..REQUEST
        };
        ecdsa
            .read(&data("ssh:", 1), &[0x30, 6, 2, 1, 1, 2, 1, 1])
            .unwrap();
        assert!(ecdsa.read(&data("ssh:", 1), &[7; 64]).is_err());
    }

    #[test]
    fn what_would_not_hold_at_a_server_is_refused() {
        let good = data("ssh:", 1);
        let longer = [&good[..], &[0]].concat();
        for data in [
            &data("ssh:other", 1)[..],
            // Nobody touched it.
            &data("ssh:", 4),
            &longer,
            &good[..36],
            &good[..31],
            &[],
        ] {
            assert!(REQUEST.read(data, &[7; 64]).is_err());
        }
        assert!(REQUEST.read(&good, &[7; 63]).is_err());
        let verified = SshSign {
            verify_user: true,
            ..REQUEST
        };
        assert!(verified.read(&good, &[7; 64]).is_err());
        verified.read(&data("ssh:", 5), &[7; 64]).unwrap();
    }
}
