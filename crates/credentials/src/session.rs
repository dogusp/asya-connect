//! The proof that has to come before anything is signed, and the bytes that are signed (docs/SSH.md
//! section 5.3).

use std::fmt;

use asya_connect_hostkeys::{PublicKey, RsaHashes, SignatureProblem, verify};
use asya_connect_ssh_wire::Binding;

use crate::wire::{put, size_of};

/// `SSH_MSG_USERAUTH_REQUEST` (RFC 4252 section 6).
pub(crate) const USERAUTH_REQUEST: u8 = 50;
pub(crate) const SERVICE: &str = "ssh-connection";
pub(crate) const PUBLICKEY: &str = "publickey";

/// The length of a session's identifier: a hash, from SHA-1 to SHA-512.
pub(crate) const SESSION_ID: std::ops::RangeInclusive<usize> = 20..=64;

/// A session whose identifier the accepted host key signed.
///
/// This is the only way to a signature ([`SigningKey::sign`](crate::SigningKey::sign)) and to an agent
/// ([`UsersAgent`](crate::UsersAgent)), and only [`ProvenSession::check`] makes one. So nothing can be
/// signed before a server was accepted, nor for a session that its host key did not sign.
///
/// It does not prove that the session is the one our worker is in: the holder of a host key can sign any
/// identifier (docs/SSH.md section 5.3 says what follows from that).
#[derive(Clone)]
pub struct ProvenSession {
    binding: Binding,
    host_key: PublicKey,
}

/// Why a session is not the accepted server's. The connection ends, and nothing was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotProven {
    /// It names another host key than the one that was accepted.
    #[error("the session names another host key than the one that was accepted")]
    AnotherKey,
    /// Its identifier has a length none can have.
    #[error("the session's identifier is not one")]
    SessionId,
    /// The host key did not sign it.
    #[error("the host key did not sign this session")]
    Signature,
}

impl From<SignatureProblem> for NotProven {
    fn from(_problem: SignatureProblem) -> Self {
        Self::Signature
    }
}

impl ProvenSession {
    /// Checks what the worker says of its session against `accepted`, the host key that is known or that
    /// the user trusts; for a certificate the key in it. `hashes` is [`RsaHashes::Sha1Too`] only in a
    /// connection that accepts older host keys.
    ///
    /// # Errors
    /// [`NotProven`].
    pub fn check(
        accepted: &PublicKey,
        binding: &Binding,
        hashes: RsaHashes,
    ) -> Result<Self, NotProven> {
        let named = PublicKey::from_wire(&binding.host_key).map_err(|_| NotProven::AnotherKey)?;
        if named != *accepted {
            return Err(NotProven::AnotherKey);
        }
        if !SESSION_ID.contains(&binding.session_id.len()) {
            return Err(NotProven::SessionId);
        }
        verify(accepted, &binding.session_id, &binding.signature, hashes)?;
        Ok(Self {
            binding: binding.clone(),
            host_key: named,
        })
    }

    /// The session's identifier.
    pub fn id(&self) -> &[u8] {
        &self.binding.session_id
    }

    /// The server's host key.
    pub fn host_key(&self) -> &PublicKey {
        &self.host_key
    }

    pub(crate) fn binding(&self) -> &Binding {
        &self.binding
    }
}

impl fmt::Debug for ProvenSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvenSession")
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

/// What is signed to sign in as `user` with `key` (RFC 4252 section 7). `key` is the public key or the
/// certificate that is offered.
///
/// Nobody signs what this gives: [`SigningKey::sign`](crate::SigningKey::sign) takes the parts and makes
/// the bytes itself. It is public so that `crates/ssh` can show that the worker sends the same ones.
pub fn userauth_bytes(session_id: &[u8], user: &str, algorithm: &str, key: &[u8]) -> Vec<u8> {
    let strings: [&[u8]; 5] = [
        user.as_bytes(),
        SERVICE.as_bytes(),
        PUBLICKEY.as_bytes(),
        algorithm.as_bytes(),
        key,
    ];
    let mut out = Vec::with_capacity(size_of(&[session_id]) + 2 + size_of(&strings));
    let [user, service, method, algorithm, key] = strings;
    put(&mut out, session_id);
    out.push(USERAUTH_REQUEST);
    for part in [user, service, method] {
        put(&mut out, part);
    }
    out.push(1);
    put(&mut out, algorithm);
    put(&mut out, key);
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::key::{OpenKey, tests::ed25519};

    /// A session of a server with a made-up host key, and that key.
    pub(crate) fn session(id: &[u8]) -> (ProvenSession, OpenKey) {
        let host = ed25519();
        let session =
            ProvenSession::check(&host.public, &binding(&host, id), RsaHashes::Sha2).unwrap();
        (session, host)
    }

    /// The proof of a session, signed by `host`.
    pub(crate) fn binding(host: &OpenKey, id: &[u8]) -> Binding {
        use signature::Signer;

        let signature: ssh_key::Signature = host.private.try_sign(id).unwrap();
        Binding {
            host_key: host.public.to_wire().unwrap().try_into().unwrap(),
            session_id: id.to_vec().try_into().unwrap(),
            signature: Vec::<u8>::try_from(signature).unwrap().try_into().unwrap(),
        }
    }

    #[test]
    fn only_the_accepted_servers_own_session_is_proven() {
        let (host, other) = (ed25519(), ed25519());
        let check = |accepted: &OpenKey, binding: &Binding| {
            ProvenSession::check(&accepted.public, binding, RsaHashes::Sha2).map(|_| ())
        };
        let good = binding(&host, &[7; 32]);
        assert_eq!(check(&host, &good), Ok(()));

        // Of another server, true as it is.
        assert_eq!(check(&other, &good), Err(NotProven::AnotherKey));
        assert_eq!(
            check(&host, &binding(&other, &[7; 32])),
            Err(NotProven::AnotherKey)
        );
        // The right key's name over another one's signature.
        let borrowed = Binding {
            signature: binding(&other, &[7; 32]).signature,
            ..good.clone()
        };
        assert_eq!(check(&host, &borrowed), Err(NotProven::Signature));
        // The signature of another session.
        let moved = Binding {
            session_id: vec![8; 32].try_into().unwrap(),
            ..good.clone()
        };
        assert_eq!(check(&host, &moved), Err(NotProven::Signature));
        // No hash: a host that signs any bytes can't be used to have others signed.
        for length in [0, 19] {
            let short = binding(&host, &vec![7; length]);
            assert_eq!(check(&host, &short), Err(NotProven::SessionId));
        }
        let none = Binding {
            host_key: Vec::new().try_into().unwrap(),
            ..good
        };
        assert_eq!(check(&host, &none), Err(NotProven::AnotherKey));
    }

    /// RFC 4252 section 7, written out by hand.
    #[test]
    fn the_signed_bytes_are_the_rfcs() {
        let expected = b"\0\0\0\x03\x01\x02\x03\
            \x32\
            \0\0\0\x04root\
            \0\0\0\x0essh-connection\
            \0\0\0\x09publickey\
            \x01\
            \0\0\0\x0bssh-ed25519\
            \0\0\0\x02\xaa\xbb";
        let bytes = userauth_bytes(&[1, 2, 3], "root", "ssh-ed25519", &[0xaa, 0xbb]);
        assert_eq!(bytes, expected);
        assert_eq!(bytes.capacity(), bytes.len());
    }
}
