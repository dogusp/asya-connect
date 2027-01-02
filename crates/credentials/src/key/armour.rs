//! The text around a key: lines of Base64 between `-----BEGIN …-----` and `-----END …-----`, as OpenSSL,
//! OpenSSH and the cloud providers write them.
//!
//! Read here and not by the `pem` crates, as those leave copies of the key in memory that is not wiped, and
//! refuse what OpenSSL writes around a key (the parameters of a curve, lines about the key above it).

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use super::KeyProblem;

/// What kind of key is between the lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Label {
    OpenSsh,
    Rsa,
    Ec,
    Pkcs8,
    EncryptedPkcs8,
}

impl Label {
    fn of(name: &[u8]) -> Option<Self> {
        match name {
            b"OPENSSH PRIVATE KEY" => Some(Self::OpenSsh),
            b"RSA PRIVATE KEY" => Some(Self::Rsa),
            b"EC PRIVATE KEY" => Some(Self::Ec),
            b"PRIVATE KEY" => Some(Self::Pkcs8),
            b"ENCRYPTED PRIVATE KEY" => Some(Self::EncryptedPkcs8),
            _ => None,
        }
    }
}

fn between<'a>(line: &'a [u8], before: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(before)?.strip_suffix(b"-----")
}

/// The first private key in `text` and its bytes; `None` when there is none at all.
pub(super) fn read(text: &[u8]) -> Result<Option<(Label, Zeroizing<Vec<u8>>)>, KeyProblem> {
    let mut lines = text.split(|byte| *byte == b'\n').map(<[u8]>::trim_ascii);
    let mut is_public = false;
    let label = loop {
        let Some(line) = lines.next() else {
            return if is_public {
                Err(KeyProblem::IsPublic)
            } else {
                Ok(None)
            };
        };
        if line.starts_with(b"---- BEGIN SSH2 PUBLIC KEY") {
            return Err(KeyProblem::IsPublic);
        }
        let Some(name) = between(line, b"-----BEGIN ") else {
            continue;
        };
        if let Some(label) = Label::of(name) {
            break label;
        }
        match name {
            b"DSA PRIVATE KEY" => return Err(KeyProblem::TooWeak),
            b"PUBLIC KEY" | b"RSA PUBLIC KEY" => is_public = true,
            _ => {}
        }
    };

    // Never longer than the text, so it never moves and leaves no copy behind.
    let mut encoded = Zeroizing::new(Vec::with_capacity(text.len()));
    let mut ended = false;
    for line in lines {
        if let Some(name) = between(line, b"-----END ") {
            if Label::of(name) != Some(label) {
                return Err(KeyProblem::Damaged);
            }
            ended = true;
            break;
        }
        // The headers of RFC 1421, which only the old encryption uses. Base64 has no colon.
        if line.contains(&b':') {
            if line.starts_with(b"Proc-Type:") && line.ends_with(b"ENCRYPTED") {
                return Err(KeyProblem::OldEncryption);
            }
            continue;
        }
        encoded.extend_from_slice(line);
    }
    if !ended {
        return Err(KeyProblem::Damaged);
    }
    decode(&encoded).map(|bytes| Some((label, bytes)))
}

/// Decodes Base64 into memory of its final size.
pub(super) fn decode(encoded: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyProblem> {
    let mut bytes = Zeroizing::new(vec![0; encoded.len() / 4 * 3 + 3]);
    let length = Base64::decode(encoded, &mut bytes)
        .map_err(|_| KeyProblem::Damaged)?
        .len();
    bytes.truncate(length);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(text: &str) -> Result<Option<(Label, Vec<u8>)>, KeyProblem> {
        read(text.as_bytes()).map(|found| found.map(|(label, bytes)| (label, bytes.to_vec())))
    }

    #[test]
    fn a_key_is_found_among_what_openssl_writes_around_it() {
        let text = "Bag Attributes\n    friendlyName: mine\nKey Attributes: <No Attributes>\n\
            -----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\r\n\
            -----BEGIN EC PRIVATE KEY-----\r\nAQID\r\n  BA==  \r\n-----END EC PRIVATE KEY-----\r\n\
            -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert_eq!(bytes(text).unwrap(), Some((Label::Ec, vec![1, 2, 3, 4])));
    }

    #[test]
    fn what_is_no_usable_key_is_told_apart() {
        for (text, problem) in [
            (
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n\
                 AAAA\n-----END RSA PRIVATE KEY-----\n",
                KeyProblem::OldEncryption,
            ),
            (
                "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n",
                KeyProblem::TooWeak,
            ),
            (
                "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
                KeyProblem::IsPublic,
            ),
            ("---- BEGIN SSH2 PUBLIC KEY ----\n", KeyProblem::IsPublic),
            // Cut off, ended as something else, and no Base64.
            ("-----BEGIN PRIVATE KEY-----\nAAAA\n", KeyProblem::Damaged),
            (
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
                KeyProblem::Damaged,
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nA!AA\n-----END PRIVATE KEY-----\n",
                KeyProblem::Damaged,
            ),
        ] {
            assert_eq!(bytes(text).err(), Some(problem), "{text}");
        }
        for nothing in ["", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n"] {
            assert_eq!(bytes(nothing).unwrap(), None);
        }
    }
}
