use sha2::{Digest, Sha256};

use super::*;
use crate::agent::Listed;
use crate::agent::tests::holding;
use crate::key;
use crate::key::tests::{PASSPHRASE, certified, ed25519, encrypted, mldsa, p256, rsa};
use crate::key::vectors::METADATA;
use crate::label::KeyFrom;
use crate::session::tests::session;
use crate::wire::Reader;

/// Nobody has to touch anything here.
struct NoTouch;

impl Touch for NoTouch {
    fn window(&self) -> fido::Window {
        fido::Window(None)
    }
    fn show(&self, _step: Step) {
        panic!("no security key is asked");
    }
    fn ask_pin(&self, _prompt: PinPrompt) {
        panic!("no security key is asked");
    }
    fn pin_answer(&self, _wait: Duration) -> PinAnswer {
        panic!("no security key is asked");
    }
}

fn no_touch() -> Arc<dyn Touch> {
    Arc::new(NoTouch)
}

fn label() -> KeyLabel {
    KeyLabel {
        from: KeyFrom::File("~/.ssh/id_ed25519".to_owned()),
        public: None,
    }
}

fn in_file(key: OpenKey, certificate: Option<UserCertificate>) -> SigningKey {
    let public = key.public.clone();
    let held = HeldKey::new(ReadKey::Open(Arc::new(key)), Vec::new());
    SigningKey::new(label(), public, certificate, Source::Held(Arc::new(held))).unwrap()
}

fn certificate() -> (OpenKey, UserCertificate) {
    use base64ct::{Base64, Encoding};

    let (key, line) = certified();
    let blob = Base64::decode_vec(line.split(' ').nth(1).unwrap()).unwrap();
    (key, UserCertificate::from_wire(&blob).unwrap())
}

#[tokio::test]
async fn every_kind_of_key_signs_the_request_and_nothing_else() {
    let (session, _) = session(&[7; 32]);
    for key in [ed25519(), rsa(), p256(), mldsa()] {
        let key = in_file(key, None);
        for algorithm in key.algorithms(RsaBest::Unknown) {
            let blob = key
                .sign(&session, "deploy", algorithm, &no_touch())
                .await
                .unwrap();
            let data = userauth_bytes(&[7; 32], "deploy", algorithm, key.offered());
            assert!(verify(key.public(), &data, &blob, RsaHashes::Sha2).is_ok());
            assert_eq!(Reader::new(&blob).text(), Some(algorithm));
            let other = userauth_bytes(&[7; 32], "root", algorithm, key.offered());
            assert!(verify(key.public(), &other, &blob, RsaHashes::Sha2).is_err());
        }
    }
}

#[tokio::test]
async fn a_certificate_is_named_in_the_request_and_not_in_the_signature() {
    let (session, _) = session(&[7; 32]);
    let (key, certificate) = certificate();
    let blob = certificate.to_wire().to_vec();
    let key = in_file(key, Some(certificate));
    let name = "ssh-ed25519-cert-v01@openssh.com";
    assert_eq!(key.algorithms(RsaBest::Sha1Only), [name]);
    assert_eq!(key.offered(), blob);
    let signed = key
        .sign(&session, "deploy", name, &no_touch())
        .await
        .unwrap();
    assert_eq!(Reader::new(&signed).text(), Some("ssh-ed25519"));
    let data = userauth_bytes(&[7; 32], "deploy", name, &blob);
    assert!(verify(key.public(), &data, &signed, RsaHashes::Sha2).is_ok());
}

#[tokio::test]
async fn an_algorithm_that_is_not_the_keys_signs_nothing() {
    let (session, _) = session(&[7; 32]);
    for (key, wrong) in [
        (rsa(), "ssh-rsa"),
        (rsa(), "ssh-ed25519"),
        (ed25519(), "rsa-sha2-256"),
        (ed25519(), "ssh-ed25519-cert-v01@openssh.com"),
        (ed25519(), ""),
    ] {
        let signed = in_file(key, None)
            .sign(&session, "deploy", wrong, &no_touch())
            .await;
        assert!(matches!(signed, Err(SignError::Algorithm)), "{wrong}");
    }
    assert!(
        in_file(rsa(), None)
            .algorithms(RsaBest::Sha1Only)
            .is_empty()
    );
}

#[tokio::test]
async fn a_locked_key_signs_once_it_is_open() {
    let (session, _) = session(&[7; 32]);
    let held = Arc::new(HeldKey::new(key::read(encrypted()).unwrap(), Vec::new()));
    let public = held.public().unwrap();
    let key = SigningKey::new(label(), public, None, Source::Held(Arc::clone(&held))).unwrap();
    assert!(key.is_locked());
    let sign = || async {
        key.sign(&session, "deploy", "ssh-ed25519", &no_touch())
            .await
    };
    assert!(matches!(sign().await, Err(SignError::Locked)));
    let wrong = Arc::new(SecretBytes::copy_from(b"wrong"));
    assert_eq!(
        held.unlock(&wrong).await,
        Some(Err(KeyProblem::WrongPassphrase))
    );
    assert!(key.is_locked());
    let right = Arc::new(SecretBytes::copy_from(PASSPHRASE));
    assert_eq!(held.unlock(&right).await, Some(Ok(())));
    assert!(!key.is_locked());
    sign().await.unwrap();
}

/// A system that gives no random numbers.
struct NoRandom;

#[derive(Debug, thiserror::Error)]
#[error("none")]
struct Nothing;

impl rsa::rand_core::TryRng for NoRandom {
    type Error = Nothing;

    fn try_next_u32(&mut self) -> Result<u32, Nothing> {
        Err(Nothing)
    }
    fn try_next_u64(&mut self) -> Result<u64, Nothing> {
        Err(Nothing)
    }
    fn try_fill_bytes(&mut self, _bytes: &mut [u8]) -> Result<(), Nothing> {
        Err(Nothing)
    }
}

impl TryCryptoRng for NoRandom {}

/// Never without blinding, and the key is not called damaged for it.
#[test]
fn rsa_signs_only_with_random_numbers() {
    let key = rsa();
    let KeypairData::Rsa(pair) = key.private.key_data() else {
        unreachable!("it is an RSA key");
    };
    for hash in [HashAlg::Sha512, HashAlg::Sha256] {
        let error = with_rsa(pair, b"data", Some(hash), &mut NoRandom).unwrap_err();
        assert!(matches!(error, SignError::Random), "{error:?}");
        assert_eq!(error.to_string(), "the system gives no random numbers");
        // Blinding changes nothing in what comes out.
        let sign = || with_rsa(pair, b"data", Some(hash), &mut SysRng).unwrap();
        assert_eq!(sign(), sign());
        let blob = Vec::<u8>::try_from(sign()).unwrap();
        assert!(verify(&key.public, b"data", &blob, RsaHashes::Sha2).is_ok());
    }
    assert!(matches!(
        with_rsa(pair, b"data", None, &mut SysRng),
        Err(SignError::Algorithm)
    ));
}

/// Wiping and blinding in the libraries hang on features that only our manifest turns on, and that reach
/// `ssh-key` only while there is one version of each.
#[test]
fn the_features_that_wipe_and_blind_are_on() {
    let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let lock = std::fs::read_to_string(lock).unwrap();
    let list = |value: &serde_json::Value| value.as_array().unwrap().clone();
    let packages = list(&METADATA["packages"]);
    let id_of = |name: &str| {
        let package = packages.iter().find(|package| package["name"] == name);
        package.unwrap()["id"].clone()
    };
    let ours = id_of("asya-connect-credentials");
    let ours = packages.iter().find(|package| package["id"] == ours);
    let dependencies = list(&ours.unwrap()["dependencies"]);
    let nodes = list(&METADATA["resolve"]["nodes"]);
    for (name, feature) in [
        ("bcrypt-pbkdf", "zeroize"),
        ("ed25519-dalek", "zeroize"),
        ("rsa", "getrandom"),
        ("sha1", "zeroize"),
        ("sha2", "zeroize"),
    ] {
        let line = format!("name = \"{name}\"");
        let versions = lock.lines().filter(|found| *found == line).count();
        assert_eq!(versions, 1, "versions of {name} in Cargo.lock");
        // Our own manifest asks for it, and not only another crate of the workspace.
        let asked = dependencies
            .iter()
            .find(|dependency| dependency["name"] == name && dependency["kind"].is_null())
            .unwrap_or_else(|| panic!("{name} is no dependency"));
        assert!(list(&asked["features"]).contains(&feature.into()), "{name}");
        // And it is there under this name.
        let id = id_of(name);
        let node = nodes.iter().find(|node| node["id"] == id).unwrap();
        assert!(list(&node["features"]).contains(&feature.into()), "{name}");
    }
}

/// One key is opened at a time. Who stops waiting leaves the queue, and the key can still be opened.
#[tokio::test]
async fn openings_wait_for_each_other() {
    let held = HeldKey::new(key::read(encrypted()).unwrap(), Vec::new());
    let passphrase = Arc::new(SecretBytes::copy_from(PASSPHRASE));
    let turn = OPENING.acquire().await.unwrap();
    let waited = tokio::time::timeout(Duration::from_millis(50), held.unlock(&passphrase)).await;
    assert!(waited.is_err());
    assert!(held.is_locked());
    drop(turn);
    assert_eq!(held.unlock(&passphrase).await, Some(Ok(())));
    // Open: nobody waits for it again.
    let _turn = OPENING.acquire().await.unwrap();
    assert_eq!(held.unlock(&passphrase).await, Some(Ok(())));
}

/// The public half that was shown and offered is another key's.
#[tokio::test]
async fn a_signature_that_does_not_hold_never_leaves() {
    let (session, _) = session(&[7; 32]);
    let held = HeldKey::new(ReadKey::Open(Arc::new(ed25519())), Vec::new());
    let source = Source::Held(Arc::new(held));
    let key = SigningKey::new(label(), ed25519().public, None, source).unwrap();
    let signed = key
        .sign(&session, "deploy", "ssh-ed25519", &no_touch())
        .await;
    assert!(matches!(signed, Err(SignError::DoesNotHold)));
}

#[tokio::test]
async fn the_agents_keys_sign_the_same_request() {
    let (session, _) = session(&[7; 32]);
    for key in [ed25519(), rsa()] {
        let public = key.public.clone();
        let listed = Listed {
            key: public.to_wire().unwrap(),
            comment: asya_connect_ssh_wire::Plain::new("a key"),
        };
        let connection = Arc::new(tokio::sync::Mutex::new(holding(vec![key])));
        let source = Source::Agent(AgentKey::new(connection, &listed));
        let key = SigningKey::new(label(), public, None, source).unwrap();
        assert!(!key.is_locked());
        for algorithm in key.algorithms(RsaBest::Unknown) {
            let blob = key
                .sign(&session, "deploy", algorithm, &no_touch())
                .await
                .unwrap();
            let data = userauth_bytes(&[7; 32], "deploy", algorithm, key.offered());
            assert!(verify(key.public(), &data, &blob, RsaHashes::Sha2).is_ok());
            assert_eq!(Reader::new(&blob).text(), Some(algorithm));
        }
    }
}

#[test]
fn nothing_secret_is_printed() {
    let key = in_file(ed25519(), None);
    let Source::Held(held) = &key.source else {
        unreachable!("it is in a file");
    };
    let open = held.open().unwrap();
    let KeypairData::Ed25519(pair) = open.private.key_data() else {
        unreachable!("it is an Ed25519 key");
    };
    let printed = format!("{key:?}");
    assert!(!printed.contains(&format!("{:?}", pair.private.to_bytes())));
    assert!(printed.starts_with("SigningKey"));
}

/// A security key signs over its own text; here its part is played by ordinary keys.
#[test]
fn a_security_keys_signature_is_written_as_openssh_does() {
    const FLAGS: u8 = 1;
    const COUNTER: u32 = 0x0102_0304;
    let message = b"the request";
    let mut signed = Sha256::digest(b"ssh:").to_vec();
    signed.push(FLAGS);
    signed.extend_from_slice(&COUNTER.to_be_bytes());
    signed.extend_from_slice(&Sha256::digest(message));

    for (key, algorithm, name) in [
        (
            ed25519(),
            SkAlgorithm::Ed25519,
            "sk-ssh-ed25519@openssh.com",
        ),
        (
            p256(),
            SkAlgorithm::EcdsaP256,
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ),
    ] {
        let signature: Signature = key.private.key_data().try_sign(&signed).unwrap();
        let signature = match algorithm {
            SkAlgorithm::Ed25519 => signature.as_bytes().to_vec(),
            // Its two numbers, as DER has them.
            SkAlgorithm::EcdsaP256 => {
                let mut reader = Reader::new(signature.as_bytes());
                let mut inner = Vec::new();
                for _ in 0..2 {
                    let number = reader.string().unwrap();
                    inner.extend_from_slice(&[2, u8::try_from(number.len()).unwrap()]);
                    inner.extend_from_slice(number);
                }
                [&[0x30, u8::try_from(inner.len()).unwrap()], &inner[..]].concat()
            }
        };
        let signed = SkSignature {
            signature,
            flags: FLAGS,
            counter: COUNTER,
        };
        let blob = sk_blob(algorithm, &signed).unwrap();

        let plain = key.public.to_wire().unwrap();
        let mut reader = Reader::new(&plain);
        reader.string().unwrap();
        let mut public = Vec::new();
        put(&mut public, name.as_bytes());
        while let Some(part) = reader.string() {
            put(&mut public, part);
        }
        put(&mut public, b"ssh:");
        let public = PublicKey::from_wire(&public).unwrap();
        assert!(verify(&public, message, &blob, RsaHashes::Sha2).is_ok());
        assert!(verify(&public, b"another", &blob, RsaHashes::Sha2).is_err());
    }
}

#[test]
fn two_numbers_are_exactly_two() {
    let with_sign = [&[0, 0, 0, 2, 0, 0x80][..], &[0, 0, 0, 1, 5]].concat();
    assert_eq!(
        two_numbers(&[0x30, 7, 2, 2, 0, 0x80, 2, 1, 5]),
        Some(with_sign)
    );
    for wrong in [
        &[][..],
        &[0x30, 3, 2, 1, 5],
        &[0x30, 9, 2, 1, 5, 2, 1, 5, 2, 1, 5],
        &[0x30, 6, 2, 1, 5, 2, 1, 5, 0],
        // Negative.
        &[0x30, 6, 2, 1, 0x80, 2, 1, 5],
    ] {
        assert_eq!(two_numbers(wrong), None, "{wrong:?}");
    }
}
