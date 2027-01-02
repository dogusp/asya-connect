//! What the tests of signatures share.

#![allow(
    unreachable_pub,
    reason = "each test file is a crate of its own that takes this in"
)]

use base64ct::{Base64, Encoding};
use rsa::sha2::{Digest, Sha512};

/// An SSH `string`.
pub fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// Takes one `string` off the front.
pub fn take<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let (length, rest) = bytes.split_first_chunk::<4>().unwrap();
    let (value, rest) = rest.split_at(usize::try_from(u32::from_be_bytes(*length)).unwrap());
    *bytes = rest;
    value
}

/// An armoured signature (`PROTOCOL.sshsig`) of this message: what was signed, and the signature in it.
pub fn sshsig(armoured: &str, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let text: String = armoured
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let bytes = Base64::decode_vec(&text).unwrap();
    let mut rest = bytes.strip_prefix(b"SSHSIG\0\0\0\x01").unwrap();
    let _key = take(&mut rest);
    let (namespace, reserved, hash) = (take(&mut rest), take(&mut rest), take(&mut rest));
    let signature = take(&mut rest);
    assert!(rest.is_empty());
    assert_eq!(hash, b"sha512");
    let signed = [
        b"SSHSIG".to_vec(),
        string(namespace),
        string(reserved),
        string(hash),
        string(&Sha512::digest(message)),
    ]
    .concat();
    (signed, signature.to_vec())
}
