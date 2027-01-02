//! Signatures of host keys ([`verify`]): published ones, the forms that must not hold, and keys made here.
//!
//! `tests/data/openssh` holds public test data of OpenSSH 10.7p1: `regress/unittests/sshsig/testdata` and
//! `regress/unittests/sshkey/testdata/rsa_1_sha1-cert.pub`. Signatures made by the OpenSSH that is
//! installed are in `openssh_interop.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::fs;
use std::path::{Path, PathBuf};

use asya_connect_hostkeys::{HostKey, PublicKey, RsaHashes, SignatureProblem, verify};
use base64ct::{Base64, Encoding};
use signature::Signer;
use ssh_key::Signature;
use ssh_key::private::{Ed25519Keypair, MlDsa44Ed25519Keypair};

use common::{sshsig, string, take};

mod common;

const BOTH: [RsaHashes; 2] = [RsaHashes::Sha2, RsaHashes::Sha1Too];

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn public(name: &str) -> PublicKey {
    PublicKey::from_openssh(&fs::read_to_string(data(name)).unwrap()).unwrap()
}

fn blob(name: &str, signature: &[u8]) -> Vec<u8> {
    [string(name.as_bytes()), string(signature)].concat()
}

fn published(name: &str) -> (PublicKey, Vec<u8>, Vec<u8>) {
    let armoured = fs::read_to_string(data(&format!("openssh/{name}.sig"))).unwrap();
    let (signed, signature) = sshsig(&armoured, b"This is a test, this is only a test");
    (public(&format!("openssh/{name}.pub")), signed, signature)
}

#[test]
fn published_signatures_of_every_kind_hold() {
    let names = ["ed25519", "ecdsa", "rsa", "ed25519_sk", "ecdsa_sk"];
    let vectors: Vec<_> = names.iter().map(|name| published(name)).collect();
    for (index, (key, signed, signature)) in vectors.iter().enumerate() {
        let name = names[index];
        for rsa in BOTH {
            assert_eq!(verify(key, signed, signature, rsa), Ok(()), "{name}");
        }
        let check =
            |signed: &[u8], signature: &[u8]| verify(key, signed, signature, RsaHashes::Sha2);
        // Another message, or none.
        assert_eq!(
            check(&signed[1..], signature),
            Err(SignatureProblem::DoesNotHold),
            "{name}"
        );
        assert_eq!(check(b"", signature), Err(SignatureProblem::DoesNotHold));
        // Something behind it, or something missing at the end.
        let longer = [signature.as_slice(), &[0]].concat();
        assert_eq!(check(signed, &longer), Err(SignatureProblem::Malformed));
        for end in 0..signature.len() {
            assert_eq!(
                check(signed, &signature[..end]),
                Err(SignatureProblem::Malformed),
                "{name} {end}"
            );
        }
        // Another kind of key.
        for (other, ..) in vectors.iter().filter(|(other, ..)| other != key) {
            assert_eq!(
                verify(other, signed, signature, RsaHashes::Sha1Too),
                Err(SignatureProblem::WrongAlgorithm),
                "{name}"
            );
        }
    }
}

/// A security key signs its flags and its counter too, and the name of what it is for.
#[test]
fn what_a_security_key_says_is_part_of_what_it_signs() {
    for name in ["ed25519_sk", "ecdsa_sk"] {
        let (key, signed, signature) = published(name);
        for from_end in 1..=5 {
            let mut changed = signature.clone();
            let at = changed.len() - from_end;
            changed[at] ^= 1;
            assert_eq!(
                verify(&key, &signed, &changed, RsaHashes::Sha2),
                Err(SignatureProblem::DoesNotHold),
                "{name} {from_end}"
            );
        }
        // `ssh:` at the key's end, for `ssx:`.
        let mut wire = key.to_wire().unwrap();
        let at = wire.len() - 2;
        wire[at] = b'x';
        let other = PublicKey::from_wire(&wire).unwrap();
        assert_eq!(
            verify(&other, &signed, &signature, RsaHashes::Sha2),
            Err(SignatureProblem::DoesNotHold)
        );
    }
    // What a browser signs is never a host key's signature, though `ssh` reads it elsewhere.
    let (key, signed, signature) = published("ecdsa_sk_webauthn");
    assert_eq!(
        verify(&key, &signed, &signature, RsaHashes::Sha2),
        Err(SignatureProblem::WrongAlgorithm)
    );
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn ed25519(key: &[u8; 32]) -> PublicKey {
    PublicKey::from_wire(&[string(b"ssh-ed25519"), string(key)].concat()).unwrap()
}

/// RFC 8032, section 7.1, TEST 1 to TEST 3.
#[test]
fn the_ed25519_signatures_of_rfc_8032_hold() {
    for (key, message, signature) in [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            &[][..],
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            &[0xaf, 0x82],
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ] {
        let key = ed25519(&hex(key));
        let signature = blob("ssh-ed25519", &hex::<64>(signature));
        assert_eq!(verify(&key, message, &signature, RsaHashes::Sha2), Ok(()));
    }
}

/// Adds the order of Ed25519's group to a signature's `S`: the same equation, and another signature.
fn with_second_s(signature: &mut [u8]) {
    let order: [u8; 32] = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let at = signature.len() - 32;
    let mut carry = 0;
    for (byte, add) in signature[at..].iter_mut().zip(order) {
        let sum = u16::from(*byte) + u16::from(add) + carry;
        *byte = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
}

#[test]
fn ed25519_signatures_that_would_hold_for_too_much_do_not() {
    let sha2 = RsaHashes::Sha2;
    // The key is the group's neutral element, R the base point and S one: it holds for every message.
    let mut neutral = [0; 32];
    neutral[0] = 1;
    let mut base = [0x66; 32];
    base[0] = 0x58;
    let signature = blob("ssh-ed25519", &[base, neutral].concat());
    assert_eq!(
        verify(&ed25519(&neutral), b"anything", &signature, sha2),
        Err(SignatureProblem::WeakKey)
    );
    // An ordinary key (of 32 bytes of 9), and R the neutral element: the equation holds.
    let key = ed25519(&Ed25519Keypair::from_seed(&[9; 32]).public.0);
    assert_eq!(
        key,
        ed25519(&hex(
            "fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f618"
        ))
    );
    let s: [u8; 32] = hex("e87c5b3ba0a541874c7c2f485ac3f63badc1b6bfe1361babd81861b26682b002");
    let signature = blob("ssh-ed25519", &[neutral, s].concat());
    assert_eq!(
        verify(&key, b"asya-connect weak R", &signature, sha2),
        Err(SignatureProblem::DoesNotHold)
    );
    // A second signature made out of a good one.
    let (key, signed, mut signature) = published("ed25519");
    with_second_s(&mut signature);
    assert_eq!(
        verify(&key, &signed, &signature, sha2),
        Err(SignatureProblem::DoesNotHold)
    );
}

#[test]
fn ml_dsa_with_ed25519_needs_both_halves() {
    let pair = MlDsa44Ed25519Keypair::from_seed(&[3; 64]).unwrap();
    let wire = ssh_key::PublicKey::from(pair.public().clone())
        .to_bytes()
        .unwrap();
    let key = PublicKey::from_wire(&wire).unwrap();
    let signature: Signature = pair.sign(b"message");
    let signature = Vec::<u8>::try_from(signature).unwrap();
    let check = |signature: &[u8]| verify(&key, b"message", signature, RsaHashes::Sha2);
    assert_eq!(check(&signature), Ok(()));
    // One bit in each half.
    for from_end in [1, 64, 65, 2484] {
        let mut changed = signature.clone();
        let at = changed.len() - from_end;
        changed[at] ^= 1;
        assert_eq!(check(&changed), Err(SignatureProblem::DoesNotHold));
    }
    let mut second = signature.clone();
    with_second_s(&mut second);
    assert_eq!(check(&second), Err(SignatureProblem::DoesNotHold));
    assert_eq!(
        check(&blob("ssh-mldsa44-ed25519", &[1; 2483])),
        Err(SignatureProblem::Malformed)
    );
    // An Ed25519 half of small order is no second half.
    let mut weak = wire;
    let at = weak.len() - 32;
    weak[at..].fill(0);
    let weak = PublicKey::from_wire(&weak).unwrap();
    assert_eq!(
        verify(&weak, b"message", &signature, RsaHashes::Sha2),
        Err(SignatureProblem::WeakKey)
    );
}

#[test]
fn the_numbers_of_an_ecdsa_signature_are_read_as_openssh_does() {
    let (key, signed, signature) = published("ecdsa");
    let mut rest = signature.as_slice();
    let (name, mut inner) = (take(&mut rest), take(&mut rest));
    let (r, s) = (take(&mut inner), take(&mut inner));
    assert_eq!(name, b"ecdsa-sha2-nistp256");
    let check = |r: &[u8], s: &[u8]| {
        let inner = [string(r), string(s)].concat();
        let signature = blob("ecdsa-sha2-nistp256", &inner);
        verify(&key, &signed, &signature, RsaHashes::Sha2)
    };
    assert_eq!(check(r, s), Ok(()));
    // Both numbers of this signature begin with a zero, without which they would be negative.
    assert_eq!((r[0], s[0]), (0, 0));
    assert_eq!(check(&r[1..], s), Err(SignatureProblem::Malformed));
    assert_eq!(check(r, &s[1..]), Err(SignatureProblem::Malformed));
    assert_eq!(check(s, r), Err(SignatureProblem::DoesNotHold));
    for none in [&b""[..], b"\0"] {
        assert!(check(none, s).is_err());
        assert!(check(r, none).is_err());
    }
    // Longer than the curve.
    assert_eq!(check(&[1; 33], s), Err(SignatureProblem::Malformed));
}

/// The CA's signature in a certificate of OpenSSH's tests, made with SHA-1.
fn with_sha1() -> (PublicKey, Vec<u8>, Vec<u8>) {
    let line = fs::read_to_string(data("openssh/rsa_1_sha1-cert.pub")).unwrap();
    signed_certificate(&line)
}

/// A certificate's CA, what it signed, and its signature.
fn signed_certificate(line: &str) -> (PublicKey, Vec<u8>, Vec<u8>) {
    let wire = Base64::decode_vec(line.split_whitespace().nth(1).unwrap()).unwrap();
    let certificate = HostKey::from_wire(&wire).unwrap();
    let certificate = certificate.certificate().unwrap();
    let ca = certificate.ca().clone();
    // The signature is the last field, right behind the CA's key.
    let key = string(&ca.to_wire().unwrap());
    let at = wire
        .windows(key.len())
        .rposition(|window| window == key)
        .unwrap()
        + key.len();
    let signature = take(&mut &wire[at..]).to_vec();
    (ca, wire[..at].to_vec(), signature)
}

#[test]
fn sha1_holds_only_where_it_was_asked_for() {
    let (key, signed, signature) = with_sha1();
    assert!(signature.starts_with(b"\0\0\0\x07ssh-rsa"));
    assert_eq!(
        verify(&key, &signed, &signature, RsaHashes::Sha2),
        Err(SignatureProblem::WrongAlgorithm)
    );
    assert_eq!(
        verify(&key, &signed, &signature, RsaHashes::Sha1Too),
        Ok(())
    );
    // Under another name it is another hash.
    let number = &signature[15..];
    for name in ["rsa-sha2-256", "rsa-sha2-512"] {
        for rsa in BOTH {
            assert_eq!(
                verify(&key, &signed, &blob(name, number), rsa),
                Err(SignatureProblem::DoesNotHold)
            );
        }
    }
    // And a good signature is none of SHA-1.
    let (key, signed, signature) = published("rsa");
    let number = &signature[20..];
    assert_eq!(
        verify(
            &key,
            &signed,
            &blob("rsa-sha2-512", number),
            RsaHashes::Sha2
        ),
        Ok(())
    );
    assert_eq!(
        verify(&key, &signed, &blob("ssh-rsa", number), RsaHashes::Sha1Too),
        Err(SignatureProblem::DoesNotHold)
    );
    assert_eq!(
        verify(&key, &signed, &blob("ssh-rsa", number), RsaHashes::Sha2),
        Err(SignatureProblem::WrongAlgorithm)
    );
}

/// A certificate is never believed by a SHA-1 signature, though this crate can now calculate one.
#[test]
fn a_certificate_signed_with_sha1_stays_unverified() {
    let line = fs::read_to_string(data("openssh/rsa_1_sha1-cert.pub")).unwrap();
    let wire = Base64::decode_vec(line.split_whitespace().nth(1).unwrap()).unwrap();
    let key = HostKey::from_wire(&wire).unwrap();
    let certificate = key.certificate().unwrap();
    assert_eq!(certificate.signature_algorithm(), "ssh-rsa");
    assert!(!certificate.signature_verified());
}

/// One RSA signature in 256 begins with a zero byte, which some servers leave out.
#[test]
fn a_short_rsa_signature_is_filled_up() {
    // A key of 2,048 bits made for this test; its private half was thrown away.
    let key = PublicKey::from_openssh("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDL/s6CXCIJ5gXStGXD6Og+dNDuQ94q0uIMO3Gtm56FO9Hv0ME5TeJly+uyNKotWhjrLNnldpIwjEpeiJgS7mvN5HISzq9EEt9cQYc7UL4RYCTk0HFuhpWSlAIt9WWccIH2RiX7EdBFFqw4KWhVOLpDp8sYzZM7T2FJ3VejtJvLViBemgV/rthVRJd5ZIXLbmUA+ykffRAUpsmTHifW370txlQBTMNdp90tzBoWHtWPmk4AHtjVmd5N/Fc3cnhxbbYRb8MUYsiYvtpUvjhGJkwxggOYPqAdNIPfFPSzUgLNurphV9BblohTlkNgEgggaWZPSkrl/IRIMmCYMvZrlb2h").unwrap();
    let message = b"asya-connect short signature 1";
    let short = Base64::decode_vec("njS1aD4nUh/BFKXXzDHZ1ORYFPR2Mx2B6eg0c6HX40sBqF0NvOqSMLTCUGyd65CVpxNDhYosBmzbsLRifBCWbwgYlo70dHbfCc0PpfnLj81c+cRqIiK9ywVlw30XZql4+oVhaMPnRvoWykZ9EXiD9IwyZaRGw4M7oyNkqxDStFA2/1rlLsVDBl+zrXaiiAgpko4x1qZUBi+Iijoc5NJNxumJvse1FjsusE9Pk6QlH3UTBohwH3qWVTYk72Kup1fK3WiFjZ8EJBs/HzOBhzdYOIOhQUXBmM684g3Omfc7XWD9IRdwDR0e/6UhzLl9pxJ7vq60pxCIzhWmFn+RFo31").unwrap();
    assert_eq!(short.len(), 255);
    let check = |number: &[u8]| {
        let signature = blob("rsa-sha2-256", number);
        verify(&key, message, &signature, RsaHashes::Sha2)
    };
    let whole = [&[0], short.as_slice()].concat();
    assert_eq!(check(&short), Ok(()));
    assert_eq!(check(&whole), Ok(()));
    // Longer than the key is no form of it.
    assert_eq!(
        check(&[&[0], whole.as_slice()].concat()),
        Err(SignatureProblem::Malformed)
    );
    assert_eq!(check(b""), Err(SignatureProblem::Malformed));
    assert_eq!(check(&short[1..]), Err(SignatureProblem::DoesNotHold));
    // Zero, and a number that is not below the modulus.
    assert_eq!(check(&[0]), Err(SignatureProblem::DoesNotHold));
    assert_eq!(check(&[0xff; 256]), Err(SignatureProblem::DoesNotHold));
}

/// Made with `ssh-keygen -t rsa -b 16384` (`openssh_interop.rs`).
#[test]
fn the_longest_rsa_key_openssh_reads() {
    let line = fs::read_to_string(data("rsa16384-host-cert.pub")).unwrap();
    let (key, signed, mut signature) = signed_certificate(&line);
    assert_eq!(key.bits(), 16384);
    assert_eq!(verify(&key, &signed, &signature, RsaHashes::Sha2), Ok(()));
    let last = signature.len() - 1;
    signature[last] ^= 1;
    assert_eq!(
        verify(&key, &signed, &signature, RsaHashes::Sha2),
        Err(SignatureProblem::DoesNotHold)
    );
}

#[test]
fn a_signature_that_is_too_long_is_not_read() {
    let (key, signed, _) = published("rsa");
    for length in [8 * 1024, 1024 * 1024] {
        assert_eq!(
            verify(
                &key,
                &signed,
                &blob("rsa-sha2-512", &vec![1; length]),
                RsaHashes::Sha2
            ),
            Err(SignatureProblem::Malformed)
        );
    }
}

proptest::proptest! {
    /// Whatever a server sends, nothing but a signature holds, and nothing panics.
    #[test]
    fn nothing_else_holds(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..200),
        named in proptest::bool::ANY,
        pick in 0_usize..5,
    ) {
        let name = ["ed25519", "ecdsa", "rsa", "ed25519_sk", "ecdsa_sk"][pick];
        let (key, signed, _) = published(name);
        let signature = if named {
            let name = key.algorithm().replace("ssh-rsa", "rsa-sha2-256");
            [string(name.as_bytes()), bytes].concat()
        } else {
            bytes
        };
        proptest::prop_assert!(verify(&key, &signed, &signature, RsaHashes::Sha1Too).is_err());
    }

    /// A published signature with any one bit changed does not hold.
    #[test]
    fn no_bit_of_a_signature_is_free(
        at in proptest::num::usize::ANY,
        bit in 0_u8..8,
        pick in 0_usize..5,
    ) {
        let name = ["ed25519", "ecdsa", "rsa", "ed25519_sk", "ecdsa_sk"][pick];
        let (key, signed, mut signature) = published(name);
        let at = at % signature.len();
        signature[at] ^= 1 << bit;
        proptest::prop_assert!(verify(&key, &signed, &signature, RsaHashes::Sha2).is_err());
    }
}
