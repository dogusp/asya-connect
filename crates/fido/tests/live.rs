//! With a real security key, by hand. It is never run by itself:
//!
//! ```sh
//! ASYA_CONNECT_KEY=1 cargo test -p asya-connect-fido --test live -- --ignored --nocapture
//! ```
//!
//! Without the variable it says that it was not run: the live tests against servers run every ignored test
//! of the workspace, with nobody at a key.
//!
//! The key needs a PIN, which is typed in the terminal when it is asked for and not shown there. On
//! Windows, Windows asks for it. The key is touched twice while a credential is made and once for each time
//! it is opened; nothing is stored on it, save on an older Windows.
//!
//! The second test signs with an SSH key that `ssh-keygen -t ed25519-sk` or `-t ecdsa-sk` made for this
//! test, and checks the signature with its public key. It needs the key's file without a passphrase, in
//! `ASYA_CONNECT_KEY_SSH`.
//!
//! To see that one credential gives the same secret on every system, run it on the first with
//! `ASYA_CONNECT_KEY_CREDENTIAL` unset, and on the others with what it prints. What is compared is the
//! SHA-256 of the secret, of a credential that exists for this test only.

#![allow(
    clippy::print_stderr,
    reason = "it tells the person at the key what to do"
)]

use std::process::Command;
use std::time::Duration;

use asya_connect_fido::{
    Application, Cancel, Conversation, Credential, FidoError, KeySecret, Pin, PinAnswer, PinPrompt,
    SkAlgorithm, SshSign, Step, Window, add, key_present, open, sign,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const APPLICATION: Application<'static> = Application {
    id: "live-test.asya-connect.invalid",
    name: "Asya Connect live test",
};

/// A terminal that does not show what is typed, until this is dropped.
struct Quiet;

impl Quiet {
    fn new() -> Self {
        Self::echo("-echo");
        Self
    }

    fn echo(setting: &str) {
        // Without `stty`, or without a terminal, there is nothing to switch.
        let _ = Command::new("stty").arg(setting).status();
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        Self::echo("echo");
    }
}

struct Person {
    /// How often the PIN was asked for.
    asked: u32,
}

impl Person {
    fn typed() -> Option<Pin> {
        let _quiet = Quiet::new();
        // Room enough that the text is not moved while it is read.
        let mut pin = Zeroizing::new(String::with_capacity(256));
        std::io::stdin().read_line(&mut pin).ok()?;
        let end = pin.trim_end_matches(['\r', '\n']).len();
        pin.truncate(end);
        Some(Pin::new(pin))
    }
}

impl Conversation for Person {
    fn show(&mut self, step: Step) {
        eprintln!(
            ">> {}",
            match step {
                Step::PutIn => "put the security key in",
                Step::Choose => "several keys are in: touch the one to use",
                Step::Working => "the key is working",
                Step::TouchToAdd => "touch the key: it makes a credential",
                Step::TouchForSecret(_) => "touch the key: it gives its secret",
                Step::TouchToSign => "touch the key: it signs",
                Step::SystemWindow => "follow Windows' window",
                _ => "something new",
            }
        );
    }

    fn ask_pin(&mut self, prompt: PinPrompt) {
        self.asked += 1;
        let key = prompt.key.as_deref().unwrap_or("a key without a name");
        if self.asked == 1 {
            eprintln!(">> {key}: type its PIN and press Enter");
        } else {
            eprintln!(
                ">> {key}: the PIN was not taken ({:?}); {} tries are left",
                prompt.problem, prompt.tries_left
            );
        }
    }

    /// Waits for the line, however long: the terminal gives no other way.
    fn pin_answer(&mut self, _wait: Duration) -> PinAnswer {
        // Once only: a wrong one would use up the key's tries.
        if self.asked > 1 {
            return PinAnswer::GivenUp;
        }
        Self::typed().map_or(PinAnswer::GivenUp, PinAnswer::Given)
    }
}

fn person() -> Person {
    Person { asked: 0 }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn digest(secret: &KeySecret) -> String {
    hex(&Sha256::digest(secret.expose()))
}

#[test]
#[ignore = "needs a real security key and a person to touch it"]
fn a_real_key_gives_the_same_secret_again() {
    if std::env::var_os("ASYA_CONNECT_KEY").is_none() {
        eprintln!(">> NOT RUN: set ASYA_CONNECT_KEY=1 and have a security key ready");
        return;
    }
    eprintln!(">> a key is plugged in: {}", key_present());
    if let Ok(given) = std::env::var("ASYA_CONNECT_KEY_CREDENTIAL") {
        let parts: Vec<&str> = given.split(':').collect();
        let [id, salt, expected] = parts[..] else {
            panic!("ASYA_CONNECT_KEY_CREDENTIAL is not id:salt:digest");
        };
        let salt: [u8; 32] = unhex(salt).try_into().unwrap();
        let id = unhex(id);
        let credential = Credential {
            id: &id,
            salt: &salt,
        };
        let opened = open(
            &APPLICATION,
            &[credential],
            Window::default(),
            &mut person(),
            &Cancel::new(),
        )
        .unwrap();
        assert_eq!(digest(&opened.secret), expected);
        return;
    }

    let added = add(
        &APPLICATION,
        &[],
        Window::default(),
        &mut person(),
        &Cancel::new(),
    )
    .unwrap();
    eprintln!(">> the key keeps the credential: {}", added.stored);
    let credential = Credential {
        id: &added.credential_id,
        salt: &added.salt,
    };
    let opened = open(
        &APPLICATION,
        &[credential],
        Window::default(),
        &mut person(),
        &Cancel::new(),
    )
    .unwrap();
    assert_eq!(opened.secret.expose(), added.secret.expose());

    eprintln!(">> adding it again must be refused");
    let again = add(
        &APPLICATION,
        &[credential],
        Window::default(),
        &mut person(),
        &Cancel::new(),
    );
    assert!(
        matches!(again, Err(FidoError::AlreadyAdded(Some(0) | None))),
        "{again:?}"
    );
    eprintln!(
        ">> for the other systems: ASYA_CONNECT_KEY_CREDENTIAL={}:{}:{}",
        hex(&added.credential_id),
        hex(&added.salt),
        digest(&added.secret)
    );
}

/// Signs as `asya-connect-credentials` does. Its own tests check how the signature is written for SSH.
#[test]
#[ignore = "needs a real security key and a person to touch it"]
fn a_real_key_signs_for_ssh() {
    use p256::ecdsa::signature::Verifier;
    use ssh_key::private::KeypairData;

    let Some(file) = std::env::var_os("ASYA_CONNECT_KEY_SSH") else {
        eprintln!(
            ">> NOT RUN: set ASYA_CONNECT_KEY_SSH to the file of an SSH key on a security key"
        );
        return;
    };
    let key = ssh_key::PrivateKey::from_openssh(std::fs::read(file).unwrap()).unwrap();
    let (algorithm, application, key_handle, flags) = match key.key_data() {
        KeypairData::SkEd25519(key) => (
            SkAlgorithm::Ed25519,
            key.public().application(),
            key.key_handle(),
            key.flags(),
        ),
        KeypairData::SkEcdsaSha2NistP256(key) => (
            SkAlgorithm::EcdsaP256,
            key.public().application(),
            key.key_handle(),
            key.flags(),
        ),
        _ => panic!("ASYA_CONNECT_KEY_SSH is not a key that lives on a security key"),
    };
    // Bytes as SSH signs them, which are no JSON: what Windows makes of them is seen here.
    let message = b"\0\0\0\x20\xff\xfe not text \x32";
    let signed = sign(
        &SshSign {
            application,
            key_handle,
            message,
            verify_user: flags & 4 != 0,
            algorithm,
        },
        Window::default(),
        &mut person(),
        &Cancel::new(),
    )
    .unwrap();
    eprintln!(">> flags {}, counter {}", signed.flags, signed.counter);

    let mut data = Sha256::digest(application).to_vec();
    data.push(signed.flags);
    data.extend(signed.counter.to_be_bytes());
    data.extend(Sha256::digest(message));
    match key.public_key().key_data() {
        ssh_key::public::KeyData::SkEd25519(public) => {
            let signature =
                ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, signed.signature).unwrap();
            public.public_key().verify(&data, &signature).unwrap();
        }
        ssh_key::public::KeyData::SkEcdsaSha2NistP256(public) => {
            let signature = p256::ecdsa::Signature::from_der(&signed.signature).unwrap();
            p256::ecdsa::VerifyingKey::from_sec1_bytes(public.ec_point().as_bytes())
                .unwrap()
                .verify(&data, &signature)
                .unwrap();
        }
        _ => panic!("its public half is of another kind"),
    }
}
