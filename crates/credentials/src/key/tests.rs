use proptest::prelude::*;

use super::vectors::vector;
use super::*;
use crate::wire::put;

/// Made-up keys for the tests, new each time.
pub(crate) fn ed25519() -> OpenKey {
    Arc::into_inner(fresh().unwrap()).unwrap()
}

/// The published RSA key of 2,048 bits.
pub(crate) fn rsa() -> OpenKey {
    unlocked(vector("pkcs1/rsa2048-priv.pem"))
}

/// The published key for P-256.
pub(crate) fn p256() -> OpenKey {
    unlocked(vector("sec1/p256-priv.pem"))
}

/// The published key of ML-DSA-44 with Ed25519.
pub(crate) fn mldsa() -> OpenKey {
    unlocked(vector("ssh-key/mldsa44_ed25519_1"))
}

/// The published certificate for the published Ed25519 key, and that key.
pub(crate) fn certified() -> (OpenKey, &'static str) {
    (
        unlocked(vector("ssh-key/id_ed25519")),
        include_str!("vectors/id_ed25519-cert-with-p256-ca.pub"),
    )
}

pub(crate) fn encrypted() -> &'static [u8] {
    vector("ssh-key/id_ed25519.aes256-ctr.enc")
}

pub(crate) fn encrypted_public() -> &'static [u8] {
    vector("ssh-key/id_ed25519.pub")
}

pub(crate) fn encrypted_pkcs8() -> &'static [u8] {
    vector("pkcs8/ed25519-encpriv-aes256-pbkdf2-sha256.pem")
}

pub(crate) const PASSPHRASE: &[u8] = b"hunter42";

pub(crate) fn unlocked(text: &[u8]) -> OpenKey {
    match read(text).unwrap() {
        ReadKey::Open(key) => Arc::into_inner(key).unwrap(),
        ReadKey::Locked(_) => panic!("it has a passphrase"),
    }
}

fn locked(text: &[u8]) -> LockedKey {
    match read(text).unwrap() {
        ReadKey::Locked(key) => key,
        ReadKey::Open(_) => panic!("it has no passphrase"),
    }
}

fn problem(text: &[u8]) -> KeyProblem {
    match read(text) {
        Err(problem) => problem,
        Ok(_) => panic!("it was read"),
    }
}

fn public(line: &[u8]) -> PublicKey {
    PublicKey::from_openssh(std::str::from_utf8(line).unwrap()).unwrap()
}

#[test]
fn keys_without_a_passphrase_are_read_in_every_form() {
    for (text, line) in [
        (
            vector("ssh-key/id_ed25519"),
            vector("ssh-key/id_ed25519.pub"),
        ),
        (
            vector("ssh-key/id_ed25519.ppk"),
            vector("ssh-key/id_ed25519.pub"),
        ),
        (
            vector("ssh-key/id_rsa_3072.ppk"),
            vector("ssh-key/id_rsa_3072.pub"),
        ),
        (
            vector("ssh-key/id_rsa_3072.ppk2"),
            vector("ssh-key/id_rsa_3072.pub"),
        ),
        (
            vector("ssh-key/mldsa44_ed25519_1"),
            vector("ssh-key/mldsa44_ed25519_1.pub"),
        ),
    ] {
        assert_eq!(unlocked(text).public, public(line));
    }
    for (text, kind, bits) in [
        (vector("pkcs1/rsa2048-priv.pem"), "RSA", 2048),
        (vector("pkcs8/rsa2048-priv.pem"), "RSA", 2048),
        (vector("sec1/p256-priv.pem"), "ECDSA", 256),
        (vector("pkcs8/p256-priv.pem"), "ECDSA", 256),
        (vector("pkcs8/ed25519-priv-pkcs8v1.pem"), "ED25519", 256),
    ] {
        let key = unlocked(text).public;
        assert_eq!((key.key_type(), key.bits()), (kind, bits));
    }
    // The same key in both of OpenSSL's forms.
    assert_eq!(
        unlocked(vector("sec1/p256-priv.pem")).public,
        unlocked(vector("pkcs8/p256-priv.pem")).public
    );
}

#[test]
fn keys_with_a_passphrase_open_with_it_alone() {
    for (text, line, passphrase) in [
        (encrypted(), vector("ssh-key/id_ed25519.pub"), PASSPHRASE),
        (
            vector("ssh-key/id_ed25519_enc.ppk"),
            vector("ssh-key/id_ed25519.pub"),
            b"123",
        ),
        (
            vector("ssh-key/id_rsa_3072_enc.ppk"),
            vector("ssh-key/id_rsa_3072.pub"),
            b"123",
        ),
        (
            vector("ssh-key/id_rsa_3072_enc.ppk2"),
            vector("ssh-key/id_rsa_3072.pub"),
            b"123",
        ),
        (
            vector("ssh-key/id_ecdsa_p256_enc.ppk"),
            vector("ssh-key/id_ecdsa_p256.pub"),
            b"123",
        ),
    ] {
        let key = locked(text);
        assert_eq!(key.public, Some(public(line)), "known without it");
        for wrong in [&b""[..], b"124", b"hunter43"] {
            assert_eq!(key.open(wrong).err(), Some(KeyProblem::WrongPassphrase));
        }
        assert_eq!(key.open(passphrase).unwrap().public, public(line));
    }
    let plain = unlocked(vector("pkcs8/ed25519-priv-pkcs8v1.pem")).public;
    for text in [
        encrypted_pkcs8(),
        vector("pkcs8/ed25519-encpriv-aes256-scrypt.pem"),
    ] {
        let key = locked(text);
        assert_eq!(key.public, None, "PKCS#8 doesn't say");
        assert_eq!(key.open(b"no").err(), Some(KeyProblem::WrongPassphrase));
        assert_eq!(key.open(PASSPHRASE).unwrap().public, plain);
    }
}

#[test]
fn what_is_no_key_to_use_is_named() {
    for (text, expected) in [
        (&b""[..], KeyProblem::NotAKey),
        (b"host = example.org\n", KeyProblem::NotAKey),
        (&[0xff; 100], KeyProblem::NotAKey),
        (vector("ssh-key/id_ed25519.pub"), KeyProblem::IsPublic),
        (vector("ssh-key/id_dsa_1024"), KeyProblem::TooWeak),
        (
            b"PuTTY-User-Key-File-1: ssh-rsa\n",
            KeyProblem::OldEncryption,
        ),
        (b"PuTTY-User-Key-File-4: ssh-rsa\n", KeyProblem::Unsupported),
        (b"PuTTY-User-Key-File-3: ssh-dss\n", KeyProblem::TooWeak),
    ] {
        assert_eq!(problem(text), expected);
    }
}

fn changed(text: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = std::str::from_utf8(text).unwrap();
    assert!(text.contains(from));
    text.replace(from, to).into_bytes()
}

#[test]
fn a_putty_file_that_was_changed_is_refused() {
    let plain = vector("ssh-key/id_ed25519.ppk");
    for (from, to) in [
        ("user@example.com", "user@example.net"),
        ("Encryption: none", "Encryption: des"),
        ("Private-Lines: 1", "Private-Lines: 2"),
        ("Public-Lines: 2", "Public-Lines: 4000000000"),
        ("Private-MAC: 94", "Private-MAC: 95"),
        ("Private-MAC: 94", "Private-MAC: 9"),
        ("Comment: ", "Remark: "),
    ] {
        assert!(read(&changed(plain, from, to)).is_err(), "{from} -> {to}");
    }
    // The line ends of Windows.
    let windows = changed(plain, "\n", "\r\n");
    assert_eq!(
        unlocked(&windows).public,
        public(vector("ssh-key/id_ed25519.pub"))
    );
}

#[test]
fn a_private_half_of_another_key_is_refused() {
    let (one, other) = (ed25519(), ed25519());
    let mut seed = Vec::new();
    let pair = one.private.key_data().ed25519().unwrap();
    put(&mut seed, &pair.private.to_bytes());
    let wire = |key: &OpenKey| key.public.to_wire().unwrap();
    let right = ppk::write("ssh-ed25519", &wire(&one), &seed);
    assert_eq!(unlocked(right.as_bytes()).public, one.public);
    let wrong = ppk::write("ssh-ed25519", &wire(&other), &seed);
    assert_eq!(problem(wrong.as_bytes()), KeyProblem::Damaged);
    let named = ppk::write("ssh-rsa", &wire(&one), &seed);
    assert_eq!(problem(named.as_bytes()), KeyProblem::Damaged);
}

#[test]
fn what_opening_costs_is_looked_at_first() {
    let putty = vector("ssh-key/id_ed25519_enc.ppk");
    for (from, to) in [
        ("Argon2-Memory: 8192", "Argon2-Memory: 1048577"),
        ("Argon2-Memory: 8192", "Argon2-Memory: 4294967295"),
        ("Argon2-Passes: 34", "Argon2-Passes: 2049"),
        ("Argon2-Passes: 34", "Argon2-Passes: 4294967295"),
        ("Argon2-Parallelism: 1", "Argon2-Parallelism: 65"),
    ] {
        assert_eq!(
            problem(&changed(putty, from, to)),
            KeyProblem::TooCostly,
            "{to}"
        );
    }
    assert_eq!(
        problem(&changed(putty, "Argon2-Passes: 34", "Argon2-Passes: 0")),
        KeyProblem::Damaged
    );

    // bcrypt's rounds, right behind its salt of 16 bytes.
    let (_, bytes) = armour::read(encrypted()).unwrap().unwrap();
    let mut bytes = bytes.to_vec();
    let salt = b"\0\0\0\x10\x4a\x1f\xde\xae\x8d\x6b\xa6\x07\xaf\xd6\x9d\x33\x4f\x8d\x37\x9a";
    let at = bytes
        .windows(salt.len())
        .position(|window| window == salt)
        .unwrap()
        + salt.len();
    assert!(open_ssh(&bytes).is_ok());
    bytes[at..at + 4].copy_from_slice(&1025_u32.to_be_bytes());
    assert_eq!(open_ssh(&bytes).err(), Some(KeyProblem::TooCostly));

    // Without a salt no passphrase is right. The options are 20 bytes of salt and 4 of rounds.
    bytes[at..at + 4].copy_from_slice(&16_u32.to_be_bytes());
    let start = at - salt.len();
    assert_eq!(bytes[start - 4..start], 24_u32.to_be_bytes());
    bytes[start - 4..start].copy_from_slice(&8_u32.to_be_bytes());
    bytes.splice(start..at, [0; 4]);
    assert_eq!(open_ssh(&bytes).err(), Some(KeyProblem::Damaged));
}

/// A key from a vault is no file and has the same bound.
#[test]
fn a_keys_size_is_bounded_wherever_it_is_from() {
    let mut text = vector("ssh-key/id_ed25519").to_vec();
    text.resize(64 * 1024, b'\n');
    assert!(read(&text).is_ok());
    text.push(b'\n');
    assert_eq!(problem(&text), KeyProblem::NotAKey);
}

#[test]
fn what_is_beside_a_key_is_held_against_it() {
    let right = unlocked(vector("pkcs8/ed25519-priv-pkcs8v1.pem")).public;
    let beside = |public: &PublicKey| {
        let key = read(encrypted_pkcs8()).unwrap();
        let key = key.or_beside(|| Some(public.clone()));
        assert_eq!(key.public(), Some(public));
        match key {
            ReadKey::Locked(key) => key.open(PASSPHRASE),
            ReadKey::Open(_) => panic!("it has a passphrase"),
        }
    };
    assert_eq!(beside(&right).unwrap().public, right);
    assert_eq!(
        beside(&ed25519().public).err(),
        Some(KeyProblem::AnotherPublic)
    );
    // A key that says itself which one it is isn't asked about.
    let known = read(encrypted()).unwrap();
    let known = known.or_beside(|| panic!("it says so itself"));
    assert_eq!(
        known.public(),
        Some(&public(vector("ssh-key/id_ed25519.pub")))
    );
}

/// On a security key only what was made for SSH is used: a file could name a website's credential.
#[test]
fn a_security_keys_application_is_sshs() {
    let pair = ed25519().private.key_data().ed25519().unwrap().clone();
    for (application, fits) in [
        ("ssh:", true),
        ("ssh:work", true),
        ("io.github.dogusp.AsyaConnect", false),
        ("https://example.org", false),
    ] {
        let public = ssh_key::public::SkEd25519::new(pair.public, application);
        let key = ssh_key::private::SkEd25519::new(public, 1, [7; 64]).unwrap();
        let read = open(KeypairData::SkEd25519(key));
        assert_eq!(read.err(), (!fits).then_some(KeyProblem::Unsupported));
    }
}

/// `EncryptedPrivateKeyInfo` with these parameters and nothing encrypted, in DER by hand.
fn pkcs8_with(kdf: &[u8]) -> Vec<u8> {
    let wrap = |tag: u8, parts: &[&[u8]]| {
        let inner = parts.concat();
        [&[tag, u8::try_from(inner.len()).unwrap()][..], &inner].concat()
    };
    // PBES2, and AES-256-CBC with a first block of zeros.
    let pbes2 = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d";
    let aes = wrap(
        0x30,
        &[
            b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a",
            &wrap(4, &[&[0; 16]]),
        ],
    );
    wrap(
        0x30,
        &[
            &wrap(0x30, &[pbes2, &wrap(0x30, &[kdf, &aes])]),
            &wrap(4, &[&[0; 16]]),
        ],
    )
}

fn scrypt(n: &[u8], r: u8, p: u8) -> Vec<u8> {
    let n_length = u8::try_from(n.len()).unwrap();
    let parameters = [
        &[4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 2, n_length][..],
        n,
        &[2, 1, r, 2, 1, p],
    ]
    .concat();
    let length = u8::try_from(parameters.len()).unwrap();
    [
        &[0x30, 13 + length][..],
        b"\x06\x09\x2b\x06\x01\x04\x01\xda\x47\x04\x0b\x30",
        &[length],
        &parameters,
    ]
    .concat()
}

/// PBKDF2 with one round of HMAC-SHA-256 that says how long its key is.
fn pbkdf2_with_length(length: u8) -> Vec<u8> {
    let prf = b"\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09\x05\x00";
    let parameters = [
        &[4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 1, 2, 1, length][..],
        prf,
    ]
    .concat();
    let size = u8::try_from(parameters.len()).unwrap();
    [
        &[0x30, 13 + size][..],
        b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c\x30",
        &[size],
        &parameters,
    ]
    .concat()
}

/// A file as it should be, but for the length of its key, in PEM.
pub(crate) fn contradicting_pkcs8() -> String {
    use base64ct::{Base64, Encoding};

    let body = Base64::encode_string(&pkcs8_with(&pbkdf2_with_length(16)));
    let name = "ENCRYPTED PRIVATE KEY";
    format!("-----BEGIN {name}-----\n{body}\n-----END {name}-----\n")
}

#[test]
fn the_costs_of_pkcs8_are_looked_at_first() {
    let check = |n: &[u8], r, p| der::check_encrypted(&pkcs8_with(&scrypt(n, r, p)));
    // N = 16,384, r = 8, p = 1: OpenSSL's own.
    assert_eq!(check(&[0x40, 0], 8, 1), Ok(()));
    // N = 2^20 and r = 8 are 1 GiB; twice that is too much, and so are 17 times through it.
    assert_eq!(check(&[0x10, 0, 0], 8, 1), Ok(()));
    assert_eq!(check(&[0x20, 0, 0], 8, 1), Err(KeyProblem::TooCostly));
    assert_eq!(check(&[0x40, 0], 8, 17), Err(KeyProblem::TooCostly));
    assert_eq!(
        check(&[0x40, 0, 0, 0, 0, 0, 0, 0], 8, 1),
        Err(KeyProblem::TooCostly)
    );
    // What scrypt isn't defined for; the library would panic at the first.
    for n in [&[0][..], &[1], &[3], &[0x40, 1]] {
        assert_eq!(check(n, 8, 1), Err(KeyProblem::Damaged), "{n:?}");
    }
    assert_eq!(check(&[0x40, 0], 0, 1), Err(KeyProblem::Damaged));
    assert_eq!(check(&[0x40, 0], 8, 0), Err(KeyProblem::Damaged));

    // PBKDF2 with too many rounds of HMAC-SHA-256, OpenSSL's own, and its default of HMAC-SHA-1.
    let pbkdf2 = |rounds: u32, prf: &[u8]| {
        let rounds = rounds.to_be_bytes();
        let length = u8::try_from(16 + prf.len()).unwrap();
        pkcs8_with(
            &[
                &[0x30, 13 + length][..],
                b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c\x30",
                &[length, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 2, 4],
                &rounds,
                prf,
            ]
            .concat(),
        )
    };
    // A length for the key that AES-256 doesn't have is no wrong passphrase.
    let (_, file) = armour::read(vector("pkcs8/ed25519-encpriv-aes256-scrypt.pem"))
        .unwrap()
        .unwrap();
    assert!(der::decrypt(&file, PASSPHRASE).is_ok());
    let short = pkcs8_with(&pbkdf2_with_length(16));
    assert_eq!(
        der::decrypt(&short, PASSPHRASE).err(),
        Some(KeyProblem::Damaged)
    );
    let sha256 = b"\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09\x05\x00";
    assert_eq!(
        der::check_encrypted(&pbkdf2(0x0100_0000, sha256)),
        Err(KeyProblem::TooCostly)
    );
    let (_, real) = armour::read(encrypted_pkcs8()).unwrap().unwrap();
    assert_eq!(der::check_encrypted(&real), Ok(()));
    assert_eq!(
        der::check_encrypted(&pbkdf2(0x0080_0000, &[])),
        Err(KeyProblem::OldEncryption)
    );
    // PBES1 with MD5 and DES, and what is no such structure at all.
    let pbes1 = b"\x30\x20\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x03\x30\x0d\x04\x08\
        \0\0\0\0\0\0\0\0\x02\x01\x01\x04\x02\0\0";
    assert_eq!(der::check_encrypted(pbes1), Err(KeyProblem::OldEncryption));
}

#[test]
fn a_damaged_key_is_an_error_wherever_it_is_cut() {
    for text in [
        vector("ssh-key/id_ed25519"),
        encrypted(),
        encrypted_pkcs8(),
        vector("ssh-key/id_ed25519_enc.ppk"),
        vector("pkcs1/rsa2048-priv.pem"),
        vector("sec1/p256-priv.pem"),
    ] {
        // Without its last line, in which the end or the authentication is.
        let whole = text.trim_ascii_end();
        for cut in (0..whole.len()).step_by(7) {
            assert!(read(&whole[..cut]).is_err());
        }
    }
}

proptest! {
    #[test]
    fn no_file_makes_it_panic(bytes: Vec<u8>, label in 0..6_usize) {
        use base64ct::{Base64, Encoding};

        let names = [
            "OPENSSH PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PUBLIC KEY",
        ];
        let _ = read(&bytes);
        let encoded = Base64::encode_string(&bytes);
        let name = names[label];
        let text = format!("-----BEGIN {name}-----\n{encoded}\n-----END {name}-----\n");
        let _ = read(text.as_bytes());
        // Each of these gets to its reader, and not only to "this is not a private key".
        match armour::read(text.as_bytes()) {
            Ok(Some((_, found))) => {
                prop_assert_ne!(name, "PUBLIC KEY");
                prop_assert_eq!(&found[..], &bytes[..]);
            }
            Ok(None) => prop_assert!(false, "{} is not known", name),
            Err(problem) => {
                prop_assert_eq!(name, "PUBLIC KEY");
                prop_assert_eq!(problem, KeyProblem::IsPublic);
            }
        }
        let _ = read(&[&b"PuTTY-User-Key-File-3: "[..], &bytes].concat());
    }
}
