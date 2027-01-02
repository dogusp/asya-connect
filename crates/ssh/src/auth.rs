//! One try to sign in (RFC 4252, RFC 4256; docs/SSH.md section 5).
//!
//! The worker never sees a private key: the server is asked whether it takes the public one, and only
//! then the main process is asked for the signature, which it makes over bytes it puts together itself.
//! A password and the answers to questions come for one try, are given to russh, and are gone with it.

use std::time::Duration;

use asya_connect_ipc::BoundedVec;
use asya_connect_ssh_wire::{
    Attempt, MAX_PROMPTS, Method, MethodSet, Plain, Prompt, Questions, SignatureBlob, SshEvent,
    Step, Tried,
};
use russh::client::{AuthResult, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::{Algorithm, Certificate, HashAlg, PublicKey};
use tokio::sync::{mpsc, watch};
use tokio::time::sleep;
use zeroize::{Zeroize, Zeroizing};

use crate::Out;

/// How long the server may think without an answer. PAM waits seconds after a wrong password, and a
/// directory can be slow. It does not count while the user or the main process is asked.
pub(crate) const STEP_TIME: Duration = Duration::from_secs(60);

/// Rounds of questions in one try. A server that asks more asks for ever.
const MAX_ROUNDS: usize = 32;

/// What the main process answers while a try runs.
pub(crate) enum Reply {
    /// To [`SshEvent::SignatureWanted`].
    Signed {
        step: Step,
        signature: Option<SignatureBlob>,
    },
    /// To [`SshEvent::Asked`]: all answers one after the other.
    Answers {
        step: Step,
        lengths: Vec<u16>,
        text: Zeroizing<Vec<u8>>,
    },
}

/// One try.
pub(crate) struct Try {
    pub(crate) attempt: Attempt,
    pub(crate) step: Step,
    pub(crate) user: String,
    pub(crate) method: Method,
    /// Empty but for [`Method::Password`].
    pub(crate) password: Zeroizing<Vec<u8>>,
}

/// What became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The server answered, or the try ended on this side.
    Tried(Tried),
    /// The connection is over.
    Gone,
    /// The server asks for what it may not.
    Broken,
}

/// Makes one try. `left` is what the server named last, for a try that ends before it is asked.
///
/// The future may be dropped; the connection cannot be used for another try then.
pub(crate) async fn step<H: Handler>(
    handle: &mut Handle<H>,
    what: Try,
    out: &Out,
    replies: &mut mpsc::Receiver<Reply>,
    left: MethodSet,
) -> Outcome {
    let (waiting, waits) = watch::channel(false);
    let mut asked = Asked {
        attempt: what.attempt,
        step: what.step,
        out,
        replies,
        waiting,
    };
    let refused = Outcome::Tried(Tried::Refused {
        partial: false,
        left,
    });
    let trying = async {
        match what.method {
            Method::None => tried(handle.authenticate_none(what.user).await),
            Method::Password => match text(what.password) {
                Some(password) => tried(handle.authenticate_password(what.user, password).await),
                None => refused,
            },
            Method::KeyboardInteractive => questions(handle, what.user, &mut asked)
                .await
                .unwrap_or(refused),
            Method::PublicKey { algorithm, key } => match Key::read(&algorithm, &key) {
                Some(key) => public_key(handle, what.user, key, &mut asked, refused).await,
                None => refused,
            },
        }
    };
    tokio::select! {
        outcome = trying => outcome,
        () = patience(waits) => Outcome::Tried(Tried::NoAnswer),
    }
}

/// Resolves when the server was waited for too long at a stretch.
async fn patience(mut waits: watch::Receiver<bool>) {
    loop {
        if waits.wait_for(|waiting| !*waiting).await.is_err() {
            // Nobody will be asked any more.
            return sleep(STEP_TIME).await;
        }
        tokio::select! {
            () = sleep(STEP_TIME) => return,
            changed = waits.changed() => if changed.is_err() {
                return sleep(STEP_TIME).await;
            },
        }
    }
}

/// The question to the main process that a try can have.
struct Asked<'a> {
    attempt: Attempt,
    step: Step,
    out: &'a Out,
    replies: &'a mut mpsc::Receiver<Reply>,
    /// True while the server does not have to answer.
    waiting: watch::Sender<bool>,
}

impl Asked<'_> {
    /// Says `event` and gives the first reply `take` takes. `None` if the session ends.
    async fn ask<T>(
        &mut self,
        event: SshEvent,
        mut take: impl FnMut(Reply) -> Option<T> + Send,
    ) -> Option<T> {
        self.waiting.send_replace(true);
        self.out.send(event).await.ok()?;
        let taken = loop {
            if let Some(taken) = take(self.replies.recv().await?) {
                break taken;
            }
        };
        self.waiting.send_replace(false);
        Some(taken)
    }

    async fn signature(&mut self) -> Option<Option<SignatureBlob>> {
        let ours = self.step;
        let wanted = SshEvent::SignatureWanted {
            attempt: self.attempt,
            step: ours,
        };
        self.ask(wanted, |reply| match reply {
            Reply::Signed { step, signature } if step == ours => Some(signature),
            _ => None,
        })
        .await
    }

    async fn answers(&mut self, questions: Questions) -> Option<(Vec<u16>, Zeroizing<Vec<u8>>)> {
        let ours = self.step;
        let asked = SshEvent::Asked {
            attempt: self.attempt,
            step: ours,
            questions,
        };
        self.ask(asked, |reply| match reply {
            Reply::Answers {
                step,
                lengths,
                text,
            } if step == ours => Some((lengths, text)),
            _ => None,
        })
        .await
    }
}

/// A server's list of ways. russh has left out the names it does not know.
pub(crate) fn ways(left: &russh::MethodSet) -> MethodSet {
    left.iter()
        .map(|method| MethodSet::named(<&'static str>::from(method)))
        .collect()
}

fn tried(result: Result<AuthResult, russh::Error>) -> Outcome {
    match result {
        Ok(AuthResult::Success) => Outcome::Tried(Tried::SignedIn),
        Ok(AuthResult::Failure {
            remaining_methods,
            partial_success,
        }) => Outcome::Tried(Tried::Refused {
            partial: partial_success,
            left: ways(&remaining_methods),
        }),
        Err(_) => Outcome::Gone,
    }
}

/// A secret as the text SSH wants (RFC 4252 section 8: UTF-8), without a copy. russh wipes it after use.
fn text(mut secret: Zeroizing<Vec<u8>>) -> Option<String> {
    String::from_utf8(std::mem::take(&mut *secret))
        .map_err(|error| error.into_bytes().zeroize())
        .ok()
}

/// A key to sign in with, as russh wants it.
enum Key {
    Plain(PublicKey, Option<HashAlg>),
    Certificate(Box<Certificate>, Option<HashAlg>),
}

impl Key {
    /// `None` if it cannot be read, or `algorithm` is not one of its own. `ssh-rsa`, which signs with
    /// SHA-1, never is (docs/SSH.md section 4.3).
    fn read(algorithm: &str, blob: &[u8]) -> Option<Self> {
        let rsa = |algorithm: &Algorithm| matches!(algorithm, Algorithm::Rsa { .. });
        let hash = match algorithm {
            "rsa-sha2-512" | "rsa-sha2-512-cert-v01@openssh.com" => Some(HashAlg::Sha512),
            "rsa-sha2-256" | "rsa-sha2-256-cert-v01@openssh.com" => Some(HashAlg::Sha256),
            _ => None,
        };
        if algorithm.contains("-cert-v01@") {
            let certificate = Certificate::from_bytes(blob).ok()?;
            let of = certificate.algorithm();
            let fits = if rsa(&of) {
                hash.is_some()
            } else {
                of.to_certificate_type() == algorithm
            };
            fits.then(|| Self::Certificate(Box::new(certificate), hash))
        } else {
            let key = PublicKey::from_bytes(blob).ok()?;
            let of = key.algorithm();
            let fits = if rsa(&of) {
                hash.is_some()
            } else {
                of.as_str() == algorithm
            };
            fits.then(|| Self::Plain(key, hash))
        }
    }
}

/// Gets the signature from the main process.
struct Signer<'a, 'b> {
    asked: &'a mut Asked<'b>,
    signed: bool,
}

/// Why there is no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoSignature {
    /// The user, the agent or the security key gave none.
    Declined,
    /// The connection or the session is over.
    Gone,
    /// The server wants a second one in the same try.
    Twice,
}

impl From<russh::SendError> for NoSignature {
    fn from(_: russh::SendError) -> Self {
        Self::Gone
    }
}

impl russh::Signer for Signer<'_, '_> {
    type Error = NoSignature;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, NoSignature> {
        if std::mem::replace(&mut self.signed, true) {
            return Err(NoSignature::Twice);
        }
        let signature = self
            .asked
            .signature()
            .await
            .ok_or(NoSignature::Gone)?
            .ok_or(NoSignature::Declined)?;
        // russh sends what it gave with a `string` behind it that holds the signature (RFC 4252
        // section 7). A signature blob is at most 8 KiB, so its length fits.
        let blob = signature.as_slice();
        to_sign.extend_from_slice(&u32::try_from(blob.len()).unwrap_or(0).to_be_bytes());
        to_sign.extend_from_slice(blob);
        Ok(to_sign)
    }
}

async fn public_key<H: Handler>(
    handle: &mut Handle<H>,
    user: String,
    key: Key,
    asked: &mut Asked<'_>,
    refused: Outcome,
) -> Outcome {
    let mut signer = Signer {
        asked,
        signed: false,
    };
    let result = match key {
        Key::Plain(key, hash) => {
            handle
                .authenticate_publickey_with(user, key, hash, &mut signer)
                .await
        }
        Key::Certificate(certificate, hash) => {
            handle
                .authenticate_certificate_with(user, *certificate, hash, &mut signer)
                .await
        }
    };
    match result {
        Ok(result) => tried(Ok(result)),
        Err(NoSignature::Declined) => refused,
        Err(NoSignature::Gone) => Outcome::Gone,
        Err(NoSignature::Twice) => Outcome::Broken,
    }
}

/// `keyboard-interactive` (RFC 4256). `None` if the answers do not fit the questions, which only happens
/// when the main process did not understand them.
async fn questions<H: Handler>(
    handle: &mut Handle<H>,
    user: String,
    asked: &mut Asked<'_>,
) -> Option<Outcome> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await;
    for _ in 0..MAX_ROUNDS {
        let (name, instructions, prompts) = match response {
            Ok(KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            }) => (name, instructions, prompts),
            Ok(KeyboardInteractiveAuthResponse::Success) => {
                return Some(tried(Ok(AuthResult::Success)));
            }
            Ok(KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            }) => {
                return Some(tried(Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                })));
            }
            Err(_) => return Some(Outcome::Gone),
        };
        let wanted = prompts.len();
        let prompts: Vec<(String, bool)> = prompts
            .into_iter()
            .map(|prompt| (prompt.prompt, prompt.echo))
            .collect();
        let Some((lengths, text)) = asked.answers(shown(&name, &instructions, &prompts)).await
        else {
            return Some(Outcome::Gone);
        };
        let answers = apart(&lengths, &text)?;
        if answers.len() != wanted {
            return None;
        }
        response = handle
            .authenticate_keyboard_interactive_respond(answers)
            .await;
    }
    Some(Outcome::Broken)
}

/// What the user is shown of a server's questions.
fn shown(name: &str, text: &str, prompts: &[(String, bool)]) -> Questions {
    let more = prompts.len() > MAX_PROMPTS
        || name.len() > Plain::<256>::MAX
        || text.len() > Plain::<4096>::MAX
        || prompts
            .iter()
            .any(|(prompt, _)| prompt.len() > Plain::<512>::MAX);
    let prompts = prompts
        .iter()
        .take(MAX_PROMPTS)
        .map(|(prompt, shown)| Prompt {
            text: Plain::new(prompt),
            shown: *shown,
        })
        .collect();
    Questions {
        name: Plain::new(name),
        text: Plain::new(text),
        // No more than fit were taken.
        prompts: BoundedVec::new(prompts).unwrap_or_default(),
        more,
    }
}

/// The answers one by one. `None` if `lengths` and `text` do not belong together, or an answer is no
/// text.
fn apart(lengths: &[u16], text: &[u8]) -> Option<Vec<String>> {
    let mut rest = text;
    let mut answers = Vec::with_capacity(lengths.len());
    for length in lengths {
        let split = rest.split_at_checked(usize::from(*length));
        let answer = split.and_then(|(answer, after)| {
            rest = after;
            std::str::from_utf8(answer).ok()
        });
        match answer {
            Some(answer) => answers.push(answer.to_owned()),
            None => {
                answers.zeroize();
                return None;
            }
        }
    }
    if rest.is_empty() {
        Some(answers)
    } else {
        answers.zeroize();
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_secret_that_is_no_text_is_not_sent() {
        assert_eq!(
            text(Zeroizing::new(b"made up".to_vec())).as_deref(),
            Some("made up")
        );
        assert_eq!(text(Zeroizing::new(vec![0xFF, 0xFE])), None);
    }

    #[test]
    fn too_many_questions_are_cut_and_said() {
        let few = [("Code:".to_owned(), false)];
        let questions = shown("", "", &few);
        assert!(!questions.more);
        assert_eq!(questions.prompts.len(), 1);

        let many = vec![("Code:".to_owned(), true); 10_000];
        let questions = shown("", "", &many);
        assert!(questions.more);
        assert_eq!(questions.prompts.len(), MAX_PROMPTS);

        assert!(shown("", "", &[("x".repeat(1 << 20), false)]).more);
        assert!(shown(&"x".repeat(257), "", &few).more);
        assert!(shown("", &"x".repeat(4097), &few).more);
    }

    #[test]
    fn keys_that_do_not_fit_their_algorithm_are_not_offered() {
        // An Ed25519 public key made of ones, which is only looked at for its form.
        let mut blob = Vec::new();
        for part in [b"ssh-ed25519".as_slice(), &[1; 32]] {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        assert!(Key::read("ssh-ed25519", &blob).is_some());
        for wrong in [
            "ssh-rsa",
            "rsa-sha2-512",
            "ssh-ed25519-cert-v01@openssh.com",
            "",
        ] {
            assert!(Key::read(wrong, &blob).is_none(), "{wrong}");
        }
        assert!(Key::read("ssh-ed25519", b"made up").is_none());
    }

    #[test]
    fn sha1_is_never_used_to_sign() {
        // `string "ssh-rsa", mpint e, mpint n` with a number of 2,048 bits.
        let mut blob = Vec::new();
        let mut number = vec![0x00, 0xC1];
        number.resize(257, 0x01);
        for part in [b"ssh-rsa".as_slice(), &[1, 0, 1], &number] {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        assert!(Key::read("rsa-sha2-256", &blob).is_some());
        assert!(Key::read("rsa-sha2-512", &blob).is_some());
        assert!(Key::read("ssh-rsa", &blob).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn patience_does_not_count_while_somebody_is_asked() {
        let (waiting, waits) = watch::channel(false);
        let start = tokio::time::Instant::now();
        let asking = async {
            sleep(Duration::from_secs(50)).await;
            waiting.send_replace(true);
            sleep(Duration::from_secs(600)).await;
            waiting.send_replace(false);
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = patience(waits) => {}
            () = asking => {}
        }
        assert_eq!(start.elapsed().as_secs(), 50 + 600 + 60);
    }

    proptest! {
        #[test]
        fn answers_come_apart_as_they_were_put_together(
            answers in prop::collection::vec("\\PC{0,20}", 0..8),
        ) {
            let lengths: Vec<u16> = answers
                .iter()
                .map(|answer| u16::try_from(answer.len()).unwrap())
                .collect();
            let text = answers.concat();
            prop_assert_eq!(apart(&lengths, text.as_bytes()), Some(answers));
        }

        #[test]
        fn lengths_that_lie_are_refused(
            lengths in prop::collection::vec(any::<u16>(), 0..8),
            text in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let sum: usize = lengths.iter().map(|length| usize::from(*length)).sum();
            if sum != text.len() {
                prop_assert_eq!(apart(&lengths, &text), None);
            }
        }
    }
}
