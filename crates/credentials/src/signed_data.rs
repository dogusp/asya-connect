//! What an agent's signature is for, read out of the bytes that are signed (docs/SSH.md section 10.5).
//!
//! A server that may use the user's agent says what it wants signed and not what for. But an agent signs
//! exactly these bytes, so what they are good for is in them. A text is only taken for what it says when
//! it is whole, nothing is left over, and it is for the very key that is asked for.

use asya_connect_hostkeys::{CertificateKind, HostKey, PublicKey};
use asya_connect_ssh_wire::Plain;

use crate::algorithm;
use crate::session::{PUBLICKEY, SERVICE, SESSION_ID, USERAUTH_REQUEST};
use crate::wire::Reader;

/// What a signature would be for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// To sign in (RFC 4252 section 7), with the plain method or `publickey-hostbound-v00@openssh.com`.
    SignIn {
        /// The user to sign in as.
        user: Plain<128>,
        /// The session it is good for, and no other.
        session_id: Vec<u8>,
        /// The server's key, where the bytes name it: the signature is then good there alone.
        host_key: Option<PublicKey>,
    },
    /// To sign a file or a commit (OpenSSH's `PROTOCOL.sshsig`).
    File {
        /// What the signature counts for, such as `git` or `file`.
        namespace: Plain<64>,
    },
    /// Anything else.
    Unknown,
}

/// What signing `data` with `key` would be for.
pub fn purpose(data: &[u8], key: &PublicKey) -> Purpose {
    sign_in(data, key)
        .or_else(|| file(data))
        .unwrap_or(Purpose::Unknown)
}

/// Text that is shown whole or not at all: what is cut off could be what matters.
fn whole<const MAX: usize>(text: &str) -> Option<Plain<MAX>> {
    let plain = Plain::new(text);
    (!text.is_empty() && plain.as_str() == text).then_some(plain)
}

fn sign_in(data: &[u8], key: &PublicKey) -> Option<Purpose> {
    let mut reader = Reader::new(data);
    let session_id = reader.string()?;
    if !SESSION_ID.contains(&session_id.len()) || reader.byte()? != USERAUTH_REQUEST {
        return None;
    }
    let user = whole(reader.text()?)?;
    if reader.text()? != SERVICE {
        return None;
    }
    let is_bound = match reader.text()? {
        PUBLICKEY => false,
        "publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if !reader.boolean()? {
        return None;
    }
    let name = reader.text()?;
    let offered = HostKey::from_wire(reader.string()?).ok()?;
    let with_certificate = match offered.certificate() {
        // A host's signs nobody in.
        Some(certificate) if certificate.kind() != CertificateKind::User => return None,
        certificate => certificate.is_some(),
    };
    let fits = algorithm::of_key(&key.algorithm())
        .any(|algorithm| algorithm.name(with_certificate) == name);
    if offered.public_key() != key || !fits {
        return None;
    }
    let host_key = if is_bound {
        Some(
            HostKey::from_wire(reader.string()?)
                .ok()?
                .public_key()
                .clone(),
        )
    } else {
        None
    };
    reader.is_empty().then(|| Purpose::SignIn {
        user,
        session_id: session_id.to_vec(),
        host_key,
    })
}

fn file(data: &[u8]) -> Option<Purpose> {
    let mut reader = Reader::new(data);
    if reader.take(6)? != b"SSHSIG" {
        return None;
    }
    let namespace = whole(reader.text()?)?;
    // Reserved, and empty in every version there is.
    if !reader.string()?.is_empty() {
        return None;
    }
    let length = match reader.text()? {
        "sha256" => 32,
        "sha512" => 64,
        _ => return None,
    };
    (reader.string()?.len() == length && reader.is_empty()).then_some(Purpose::File { namespace })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::key::tests::{certified, ed25519, rsa};
    use crate::session::userauth_bytes;
    use crate::wire::put;

    const SESSION: [u8; 32] = [7; 32];

    fn wire(key: &PublicKey) -> Vec<u8> {
        key.to_wire().unwrap()
    }

    fn signs_in(user: &str, host_key: Option<&PublicKey>) -> Purpose {
        Purpose::SignIn {
            user: Plain::new(user),
            session_id: SESSION.to_vec(),
            host_key: host_key.cloned(),
        }
    }

    fn bound(user: &str, key: &PublicKey, host: &PublicKey) -> Vec<u8> {
        let mut data = Vec::new();
        put(&mut data, &SESSION);
        data.push(50);
        for part in [
            user.as_bytes(),
            b"ssh-connection",
            b"publickey-hostbound-v00@openssh.com",
        ] {
            put(&mut data, part);
        }
        data.push(1);
        put(&mut data, key.algorithm().as_bytes());
        put(&mut data, &wire(key));
        put(&mut data, &wire(host));
        data
    }

    fn sshsig(namespace: &[u8], reserved: &[u8], hash: &[u8], length: usize) -> Vec<u8> {
        let mut data = b"SSHSIG".to_vec();
        for part in [namespace, reserved, hash, &vec![1; length]] {
            put(&mut data, part);
        }
        data
    }

    #[test]
    fn signing_in_is_read_out_of_the_bytes() {
        let (key, host) = (ed25519().public, ed25519().public);
        let data = userauth_bytes(&SESSION, "root", "ssh-ed25519", &wire(&key));
        assert_eq!(purpose(&data, &key), signs_in("root", None));
        let data = bound("root", &key, &host);
        assert_eq!(purpose(&data, &key), signs_in("root", Some(&host)));

        let key = rsa().public;
        let data = userauth_bytes(&SESSION, "root", "rsa-sha2-256", &wire(&key));
        assert_eq!(purpose(&data, &key), signs_in("root", None));
    }

    #[test]
    fn a_certificate_counts_for_its_key() {
        use base64ct::{Base64, Encoding};
        use ssh_key::certificate::{Builder, CertType};

        let (key, line) = certified();
        let blob = Base64::decode_vec(line.split(' ').nth(1).unwrap()).unwrap();
        let name = "ssh-ed25519-cert-v01@openssh.com";
        let data = userauth_bytes(&SESSION, "root", name, &blob);
        assert_eq!(purpose(&data, &key.public), signs_in("root", None));
        // A host's certificate for the same key.
        let public = key.private.public_key();
        let mut host = Builder::new(vec![1; 32], public.key_data().clone(), 0, u64::MAX).unwrap();
        host.cert_type(CertType::Host).unwrap();
        host.key_id("web-01").unwrap();
        host.valid_principal("web-01").unwrap();
        let host = host.sign(&key.private).unwrap().to_bytes().unwrap();
        let data = userauth_bytes(&SESSION, "root", name, &host);
        assert_eq!(purpose(&data, &key.public), Purpose::Unknown);
        // The plain name over a certificate is nobody's request.
        let data = userauth_bytes(&SESSION, "root", "ssh-ed25519", &blob);
        assert_eq!(purpose(&data, &key.public), Purpose::Unknown);
    }

    #[test]
    fn what_is_not_exactly_a_sign_in_is_unknown() {
        let (key, other, host) = (ed25519().public, ed25519().public, ed25519().public);
        let good = userauth_bytes(&SESSION, "root", "ssh-ed25519", &wire(&key));
        // For another key, cut anywhere, and with something behind it.
        assert_eq!(purpose(&good, &other), Purpose::Unknown);
        for text in [&good, &bound("root", &key, &host)] {
            for cut in 0..text.len() {
                assert_eq!(purpose(&text[..cut], &key), Purpose::Unknown);
            }
            assert_eq!(purpose(&[&text[..], &[0]].concat(), &key), Purpose::Unknown);
        }
        let long = "r".repeat(129);
        for (session, user, algorithm) in [
            (&SESSION[..19], "root", "ssh-ed25519"),
            (&[7; 65], "root", "ssh-ed25519"),
            (&SESSION, "", "ssh-ed25519"),
            // Cut off, it would be shown as another user.
            (&SESSION, &long, "ssh-ed25519"),
            (&SESSION, "ro\u{202e}ot", "ssh-ed25519"),
            (&SESSION, "root", "rsa-sha2-512"),
        ] {
            let data = userauth_bytes(session, user, algorithm, &wire(&key));
            assert_eq!(purpose(&data, &key), Purpose::Unknown, "{user} {algorithm}");
        }
        // SHA-1 is not among what is known.
        let key = rsa().public;
        let data = userauth_bytes(&SESSION, "root", "ssh-rsa", &wire(&key));
        assert_eq!(purpose(&data, &key), Purpose::Unknown);
    }

    #[test]
    fn signing_a_file_is_read_with_its_namespace() {
        let key = ed25519().public;
        let file = |namespace| Purpose::File {
            namespace: Plain::new(namespace),
        };
        assert_eq!(
            purpose(&sshsig(b"git", b"", b"sha512", 64), &key),
            file("git")
        );
        assert_eq!(
            purpose(&sshsig(b"file", b"", b"sha256", 32), &key),
            file("file")
        );
        for data in [
            sshsig(b"", b"", b"sha512", 64),
            sshsig(&[b'g'; 65], b"", b"sha512", 64),
            sshsig(b"git", b"x", b"sha512", 64),
            sshsig(b"git", b"", b"sha512", 32),
            sshsig(b"git", b"", b"sha1", 20),
            sshsig(b"\xff", b"", b"sha512", 64),
            [&sshsig(b"git", b"", b"sha512", 64)[..], b"x"].concat(),
        ] {
            assert_eq!(purpose(&data, &key), Purpose::Unknown);
        }
    }

    proptest! {
        #[test]
        fn what_it_says_is_what_is_signed(user in "[a-z]{1,32}", session in any::<[u8; 32]>()) {
            let key = ed25519().public;
            let blob = wire(&key);
            let data = userauth_bytes(&session, &user, "ssh-ed25519", &blob);
            let Purpose::SignIn { user: said, session_id, host_key } = purpose(&data, &key) else {
                return Err(TestCaseError::fail("it is a sign-in"));
            };
            prop_assert_eq!(host_key, None);
            prop_assert_eq!(userauth_bytes(&session_id, &said, "ssh-ed25519", &blob), data);
        }

        #[test]
        fn nonsense_is_unknown(data: Vec<u8>) {
            prop_assert_eq!(purpose(&data, &ed25519().public), Purpose::Unknown);
        }
    }
}
