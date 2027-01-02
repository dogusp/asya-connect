//! Further keys a known server announces (`hostkeys-00@openssh.com`, OpenSSH's `PROTOCOL` section 2.5 and
//! `client_input_hostkeys` in `clientloop.c`), so that a planned change of its key is not an alarm.
//!
//! An announced key is never trusted for that. The proof shows that whoever is at the other end holds it, and
//! that is all: somebody who has a server for an hour can announce a key of their own. So
//! [`Snapshot::news`] only says which keys are worth remembering, [`verify_proof`] whether the server holds
//! one, local state keeps it aside, and [`KnownHosts::add_proven`] saves it when the server used
//! it ([`verify_exchange`]) and the user said yes. Nothing here takes a key away.
//!
//! Both signatures make a [`ProvenKey`], and nothing else does. Local state and `add_proven` take no other,
//! so neither can be given a key whose proof was forgotten.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Found, KeyKind, KnownHosts, Saved, Snapshot, Source, Target, Verdict, append_line};
use crate::error::KnownHostsError;
use crate::key::{HostKey, PublicKey};
use crate::known_hosts::{Line, lines};
use crate::verify::{RsaHashes, SignatureProblem, verify};

/// The most keys of one announcement that are looked at. A server has one of each kind, and a few more
/// while it changes them.
pub const MAX_OFFERED_KEYS: usize = 16;
/// The request whose answer is the proof, as it stands in the bytes that are signed.
const PROVE_REQUEST: &[u8] = b"hostkeys-prove-00@openssh.com";
/// A session id is the hash of the first key exchange: SHA-1 to SHA-512.
const SESSION_ID: std::ops::RangeInclusive<usize> = 20..=64;

/// Why nothing that a server announced is remembered. Each says so in words for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotUpdated {
    /// The connection names its keys by an alias (`HostKeyAlias`), which may stand for many machines.
    #[error("this connection looks its key up under another name")]
    Alias,
    /// The key the server proved is not saved for this host and port by a line of Asya Connect's own file:
    /// it was trusted once, by an authority, or is known from OpenSSH's files only.
    #[error("the server's key is not saved in Asya Connect's known hosts")]
    NotOurs,
    /// A certificate authority or a revocation is set for this host. Whoever did that looks after its keys.
    #[error("a certificate authority or a revoked key is set for this host")]
    Marked,
    /// A line for this host holds a pattern or several hosts, so its keys are not this host's alone.
    #[error("this host's key is saved together with other hosts'")]
    Shared,
    /// Asya Connect's own file has damaged lines, one of which may be about one of these keys.
    #[error("the known hosts have damaged lines")]
    OwnFileDamaged,
    /// More than [`MAX_OFFERED_KEYS`].
    #[error("the server announced too many keys")]
    TooMany,
    /// One key came twice.
    #[error("the server announced a key twice")]
    Twice,
    /// The key itself is not worth remembering: it is saved for another host already, or is of a kind that
    /// no server is asked for. [`Snapshot::news`] passes over it without a word; only
    /// [`KnownHosts::add_proven`] says it.
    #[error("the new key is saved for another host, or is of a kind that is not used")]
    NotNew,
}

/// A key that the server of this connection has proved to hold, by a signature that was checked here. It says
/// nothing about who the server is.
#[must_use = "a proof is for what is done with the key"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenKey(PublicKey);

impl ProvenKey {
    /// The key.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.0
    }
}

impl Snapshot {
    /// Which of the keys a server announced (`offered`) are new for `target` and may be remembered, in the
    /// server's order, when `known` is the key it proved in the key exchange. None of them is trusted, or even
    /// proven ([`verify_proof`]).
    ///
    /// Passed over without a word: keys that are saved for the host already; keys saved for another host,
    /// which then would be known by two names; revoked ones; kinds we ask no server for (security keys), and
    /// RSA below 2,048 bits.
    ///
    /// The caller does not ask at all in a connection whose own host key was `ssh-rsa`, as its key exchange
    /// says too little about who is there.
    ///
    /// # Errors
    /// [`NotUpdated`] when nothing of this server may be remembered: nothing changes then.
    pub fn news(
        &self,
        target: &Target,
        known: &PublicKey,
        offered: &[PublicKey],
    ) -> Result<Vec<PublicKey>, NotUpdated> {
        if offered.len() > MAX_OFFERED_KEYS {
            return Err(NotUpdated::TooMany);
        }
        if (1..offered.len()).any(|index| offered[..index].contains(&offered[index])) {
            return Err(NotUpdated::Twice);
        }
        self.may_learn(target, known)?;
        Ok(offered
            .iter()
            .zip(self.saved_anywhere(offered))
            .filter(|(key, saved)| self.is_new(target, key, *saved))
            .map(|(key, _)| key.clone())
            .collect())
    }

    /// Whether anything new may be learned from the server of `target`, which proved `known`: the
    /// conditions for remembering what it announces, and again for saving it.
    fn may_learn(&self, target: &Target, known: &PublicKey) -> Result<(), NotUpdated> {
        if target.alias.is_some() {
            return Err(NotUpdated::Alias);
        }
        let name = target.lookup_name();
        let mut skipped = Vec::new();
        let found = self.collect(&name, &mut skipped);
        let portless = target
            .portless_name()
            .map(|name| self.collect(&name, &mut skipped))
            .unwrap_or_default();
        if found.iter().chain(&portless).any(|f| f.marker.is_some()) {
            return Err(NotUpdated::Marked);
        }
        if !is_ours(&found, known) {
            return Err(NotUpdated::NotOurs);
        }
        if self.is_shared(&name) {
            return Err(NotUpdated::Shared);
        }
        if !self
            .own_damage(target, &HostKey::Plain(known.clone()))
            .all
            .is_empty()
        {
            return Err(NotUpdated::OwnFileDamaged);
        }
        Ok(())
    }

    /// Whether a key is new for `target`, of which another one is known. `saved`: some line has it already.
    fn is_new(&self, target: &Target, key: &PublicKey, saved: bool) -> bool {
        // The time plays no part for a plain key. A new key beside a known one is "changed".
        is_asked_for(key)
            && !saved
            && matches!(
                self.check(target, &HostKey::Plain(key.clone()), UNIX_EPOCH)
                    .verdict,
                Verdict::Changed { .. }
            )
    }

    /// Whether a line without a marker that names `name` names more than one host (`hostspec_is_complex` in
    /// `clientloop.c`): a pattern, or a list other than the name followed by its address, as `ssh` writes it.
    fn is_shared(&self, name: &str) -> bool {
        self.files
            .iter()
            .flat_map(|file| lines(&file.contents))
            .any(|(_, line)| match line {
                Line::Entry(entry) => {
                    entry.matches(name) == Ok(true)
                        && !entry.is_hashed()
                        && names_others(entry.hosts_field(), name)
                }
                Line::Comment | Line::Skipped(_) => false,
            })
    }

    /// Of each key whether a line of any file has it, whatever host that names and whatever it says of it.
    fn saved_anywhere(&self, keys: &[PublicKey]) -> Vec<bool> {
        let mut saved = vec![false; keys.len()];
        for file in &self.files {
            for (_, line) in lines(&file.contents) {
                let Line::Entry(entry) = line else {
                    continue;
                };
                let Ok(found) = entry.key() else {
                    continue;
                };
                for (key, saved) in keys.iter().zip(&mut saved) {
                    *saved |= key == &found;
                }
            }
        }
        saved
    }
}

impl KnownHosts {
    /// "Use the new key": saves a key that the server announced while it proved `known`, and now uses
    /// ([`verify_exchange`]), beside `known`, which stays. Every condition of [`Snapshot::news`] is asked
    /// again on the files as they are now, under the writers' lock. That it was announced is for the
    /// caller to know, from local state.
    ///
    /// # Errors
    /// [`KnownHostsError::KeyChangedMeanwhile`] when `known` is no longer saved for the target in our own file:
    /// what was announced under it is worth nothing then. [`KnownHostsError::KeyRevoked`] when either of the
    /// two is revoked, [`KnownHostsError::OwnFileDamaged`] when our own file has damaged lines, and
    /// [`KnownHostsError::NotAdded`] when another condition no longer holds.
    /// Otherwise as [`KnownHosts::trust`].
    pub fn add_proven(
        &self,
        target: &Target,
        known: &PublicKey,
        proven: &ProvenKey,
        now: SystemTime,
    ) -> Result<Saved, KnownHostsError> {
        let key = proven.key();
        let name = target.savable_name()?;
        self.locked(|own| {
            let snapshot = self.snapshot_with(Some(own))?;
            // First of all, as a revocation is also a reason for the conditions not to hold.
            let mut is_saved = false;
            for key in [known, key] {
                let offered = HostKey::Plain(key.clone());
                is_saved = match snapshot.check(target, &offered, now).verdict {
                    Verdict::Revoked { .. } => return Err(KnownHostsError::KeyRevoked),
                    Verdict::OwnFileDamaged { .. } => return Err(KnownHostsError::OwnFileDamaged),
                    Verdict::Known(_) => true,
                    Verdict::Changed { .. } | Verdict::Unknown => false,
                };
            }
            snapshot
                .may_learn(target, known)
                .map_err(|problem| match problem {
                    NotUpdated::NotOurs => KnownHostsError::KeyChangedMeanwhile,
                    NotUpdated::OwnFileDamaged => KnownHostsError::OwnFileDamaged,
                    other => KnownHostsError::NotAdded(other),
                })?;
            if is_saved {
                return Ok(Saved::Confirmed);
            }
            let is_elsewhere = snapshot.saved_anywhere(std::slice::from_ref(key)) != [false];
            if !snapshot.is_new(target, key, is_elsewhere) {
                return Err(KnownHostsError::NotAdded(NotUpdated::NotNew));
            }
            let mut updated = own.read()?.unwrap_or_default();
            append_line(&mut updated, &name, key, now)?;
            own.write(&updated)
        })
    }
}

/// Checks the proof that the server holds `key`, which it announced: its signature (`blob`, as [`verify`]
/// reads it) in this very connection. What is signed is put together here, from what the main process
/// knows (`client_global_hostkeys_prove_confirm` in `clientloop.c`): the request's name, the
/// session id of the first key exchange, and the key. SHA-1 never holds.
///
/// # Errors
/// [`SignatureProblem`]; the key is then not remembered.
pub fn verify_proof(
    key: &PublicKey,
    session_id: &[u8],
    blob: &[u8],
) -> Result<ProvenKey, SignatureProblem> {
    let message = proof_message(key, session_id).ok_or(SignatureProblem::DoesNotHold)?;
    verify(key, &message, blob, RsaHashes::Sha2)?;
    Ok(ProvenKey(key.clone()))
}

/// Checks that the server used `key` in this connection: `blob` is its signature of the first key exchange,
/// whose hash is the session id (RFC 4253 sections 7.2 and 8). For [`KnownHosts::add_proven`], when the
/// server shows a key that it announced before. SHA-1 never holds, also where the connection accepts it:
/// such a key exchange says too little to save a key for it.
///
/// # Errors
/// [`SignatureProblem`]; the key is then not saved.
pub fn verify_exchange(
    key: &PublicKey,
    session_id: &[u8],
    blob: &[u8],
) -> Result<ProvenKey, SignatureProblem> {
    if !SESSION_ID.contains(&session_id.len()) {
        return Err(SignatureProblem::DoesNotHold);
    }
    verify(key, session_id, blob, RsaHashes::Sha2)?;
    Ok(ProvenKey(key.clone()))
}

/// The bytes a server signs to prove `key`; `None` for what is no session id.
fn proof_message(key: &PublicKey, session_id: &[u8]) -> Option<Vec<u8>> {
    if !SESSION_ID.contains(&session_id.len()) {
        return None;
    }
    let key = key.to_wire().ok()?;
    let mut message = Vec::with_capacity(12 + PROVE_REQUEST.len() + session_id.len() + key.len());
    for part in [PROVE_REQUEST, session_id, &key] {
        message.extend_from_slice(&u32::try_from(part.len()).ok()?.to_be_bytes());
        message.extend_from_slice(part);
    }
    Some(message)
}

/// Whether one of these lines, without a marker and in our own file, has the key.
fn is_ours(found: &[Found], key: &PublicKey) -> bool {
    found
        .iter()
        .any(|f| f.marker.is_none() && f.entry.source == Source::AsyaConnect && &f.key == key)
}

/// Whether a server is ever asked for such a key. Certificates are none of these: a [`PublicKey`] is plain.
fn is_asked_for(key: &PublicKey) -> bool {
    match KeyKind::of(key) {
        KeyKind::Ed25519 | KeyKind::Ecdsa(_) | KeyKind::MlDsa44Ed25519 => true,
        KeyKind::Rsa => !key.is_short_rsa(),
        KeyKind::SkEd25519 | KeyKind::SkEcdsa | KeyKind::Other => false,
    }
}

fn names_others(hosts: &[u8], name: &str) -> bool {
    if hosts.iter().any(|byte| matches!(byte, b'*' | b'?' | b'!')) {
        return true;
    }
    let mut names = hosts.split(|&byte| byte == b',');
    let (first, second, third) = (names.next(), names.next(), names.next());
    let Some(second) = second else {
        return false;
    };
    third.is_some()
        || !first.is_some_and(|first| first.eq_ignore_ascii_case(name.as_bytes()))
        || is_address(name.as_bytes())
        || !is_address(second)
}

/// Whether a name of a line is an address: `192.0.2.1`, or `[192.0.2.1]:2222` with a port.
fn is_address(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let address = match name
        .strip_prefix('[')
        .and_then(|name| name.split_once("]:"))
    {
        Some((address, _)) => address,
        None => name,
    };
    // A link-local address has its interface behind it.
    let address = address
        .split_once('%')
        .map_or(address, |(address, _)| address);
    address.parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    use signature::Signer;
    use ssh_key::private::{Ed25519Keypair, MlDsa44Ed25519Keypair, PrivateKey};
    use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};

    use super::*;

    const HOST: &str = "a.example.org";

    /// Key pairs made for these tests from a number.
    fn pair(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn public(pair: &PrivateKey) -> PublicKey {
        PublicKey::from_wire(&pair.public_key().to_bytes().unwrap()).unwrap()
    }

    fn key(seed: u8) -> PublicKey {
        public(&pair(seed))
    }

    fn line(hosts: &str, key: &PublicKey) -> String {
        format!("{hosts} {}\n", key.to_openssh().unwrap())
    }

    fn snapshot(files: &[(Source, String)]) -> Snapshot {
        Snapshot::from_contents(
            files
                .iter()
                .map(|(source, text)| (*source, PathBuf::from("f"), text.clone().into_bytes()))
                .collect(),
        )
        .unwrap()
    }

    fn ours(text: String) -> Snapshot {
        snapshot(&[(Source::AsyaConnect, text)])
    }

    fn target() -> Target {
        Target::new(HOST, 22).unwrap()
    }

    #[test]
    fn new_keys_are_named_and_the_others_passed_over() {
        let (known, second, new) = (key(1), key(2), key(3));
        let security_key = PublicKey::from_key_data(KeyData::SkEd25519(SkEd25519::new(
            Ed25519PublicKey([9; 32]),
            "ssh:",
        )))
        .unwrap();
        let ml_dsa = PublicKey::from_key_data(KeyData::MlDsa44Ed25519(
            MlDsa44Ed25519Keypair::from_seed(&[5; 64])
                .unwrap()
                .public()
                .clone(),
        ))
        .unwrap();
        let snapshot = ours(line(HOST, &known) + &line(HOST, &second));
        let offered = [
            known.clone(),
            security_key,
            new.clone(),
            second,
            ml_dsa.clone(),
        ];
        assert_eq!(
            snapshot.news(&target(), &known, &offered),
            Ok(vec![new, ml_dsa])
        );
        assert_eq!(snapshot.news(&target(), &known, &[]), Ok(vec![]));
        assert_eq!(
            snapshot.news(&target(), &known, std::slice::from_ref(&known)),
            Ok(vec![])
        );
    }

    #[test]
    fn a_short_rsa_key_is_passed_over() {
        for (bytes, asked) in [(128, false), (255, false), (256, true)] {
            // A modulus of this length, which is all that is looked at.
            let mut modulus = vec![0xff; bytes];
            modulus[0] = 0x80;
            let public = ssh_key::public::RsaPublicKey::new(
                ssh_key::Mpint::from_bytes(&[1, 0, 1]).unwrap(),
                ssh_key::Mpint::from_bytes(&modulus).unwrap(),
            )
            .unwrap();
            let key = PublicKey::from_key_data(KeyData::Rsa(public)).unwrap();
            assert_eq!(is_asked_for(&key), asked, "{bytes}");
        }
    }

    #[test]
    fn a_key_of_another_host_is_not_remembered() {
        let (known, other) = (key(1), key(2));
        for (source, hosts) in [
            (Source::AsyaConnect, "b.example.org"),
            (Source::User, "b.example.org"),
            (Source::System, "*.example.net"),
            // Saved under the bare name, while this connection has another port.
            (Source::User, "a.example.org"),
            // A hashed name that is not this host's: whose it is cannot be seen.
            (
                Source::User,
                "|1|AAAAAAAAAAAAAAAAAAAAAAAAAAA=|AAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ] {
            let target = Target::new(HOST, 2222).unwrap();
            let snapshot = snapshot(&[
                (Source::AsyaConnect, line("[a.example.org]:2222", &known)),
                (source, line(hosts, &other)),
            ]);
            assert_eq!(
                snapshot.news(&target, &known, std::slice::from_ref(&other)),
                Ok(vec![]),
                "{hosts}"
            );
        }
    }

    #[test]
    fn a_revoked_key_is_never_remembered() {
        let (known, new) = (key(1), key(2));
        let offered = std::slice::from_ref(&new);
        // By a revoked keys file.
        let text = new.to_openssh().unwrap() + "\n";
        let snapshot = ours(line(HOST, &known))
            .with_revoked_keys(PathBuf::from("r"), text.into_bytes())
            .unwrap();
        assert_eq!(snapshot.news(&target(), &known, offered), Ok(vec![]));
        // By a line for another host.
        let snapshot = ours(line(HOST, &known) + "@revoked " + &line("b.example.org", &new));
        assert_eq!(snapshot.news(&target(), &known, offered), Ok(vec![]));
        // By a line for this host, nothing is remembered at all.
        let snapshot = ours(line(HOST, &known) + "@revoked " + &line("*", &new));
        assert_eq!(
            snapshot.news(&target(), &known, offered),
            Err(NotUpdated::Marked)
        );
    }

    #[test]
    fn nothing_is_remembered_where_a_condition_does_not_hold() {
        let (known, new) = (key(1), key(2));
        let offered = std::slice::from_ref(&new);
        let plain = line(HOST, &known);
        let marked = |marker: &str, hosts: &str| format!("{marker} {}", line(hosts, &key(7)));
        for (files, wanted) in [
            (vec![], NotUpdated::NotOurs),
            (vec![(Source::User, plain.clone())], NotUpdated::NotOurs),
            (
                vec![(Source::AsyaConnect, line(HOST, &key(7)))],
                NotUpdated::NotOurs,
            ),
            (
                vec![(
                    Source::AsyaConnect,
                    plain.clone() + &marked("@cert-authority", "*.example.org"),
                )],
                NotUpdated::Marked,
            ),
            (
                vec![
                    (Source::AsyaConnect, plain.clone()),
                    (Source::System, marked("@revoked", HOST)),
                ],
                NotUpdated::Marked,
            ),
            (
                vec![(Source::AsyaConnect, line("*.example.org", &known))],
                NotUpdated::Shared,
            ),
            (
                vec![
                    (Source::AsyaConnect, plain.clone()),
                    (Source::User, line("a.example.org,b.example.org", &known)),
                ],
                NotUpdated::Shared,
            ),
            (
                vec![(Source::AsyaConnect, plain.clone() + "garbage\n")],
                NotUpdated::OwnFileDamaged,
            ),
        ] {
            assert_eq!(
                snapshot(&files).news(&target(), &known, offered),
                Err(wanted)
            );
        }
        // Somebody else's damaged line is no matter, and neither is a name with its address.
        let fine = snapshot(&[
            (Source::AsyaConnect, plain.clone()),
            (
                Source::User,
                "garbage\n".to_owned() + &line("a.example.org,192.0.2.1", &known),
            ),
        ]);
        assert_eq!(fine.news(&target(), &known, offered), Ok(vec![new.clone()]));

        let snapshot = ours(plain);
        let alias = target().with_alias(HOST).unwrap();
        assert_eq!(
            snapshot.news(&alias, &known, offered),
            Err(NotUpdated::Alias)
        );
        assert_eq!(
            snapshot.news(&target(), &known, &[new.clone(), known.clone(), new]),
            Err(NotUpdated::Twice)
        );
        let many: Vec<PublicKey> = (10..=26).map(key).collect();
        assert_eq!(
            snapshot.news(&target(), &known, &many),
            Err(NotUpdated::TooMany)
        );
        assert_eq!(
            snapshot
                .news(&target(), &known, &many[..MAX_OFFERED_KEYS])
                .unwrap()
                .len(),
            MAX_OFFERED_KEYS
        );
    }

    #[test]
    fn lines_of_several_hosts() {
        for (hosts, name, others) in [
            ("a", "a", false),
            ("A,192.0.2.1", "a", false),
            ("a,2001:db8::1", "a", false),
            ("[a]:2222,[192.0.2.1]:2222", "[a]:2222", false),
            ("a,fe80::1%eth0", "a", false),
            ("192.0.2.1,a", "a", true),
            ("192.0.2.1,192.0.2.2", "192.0.2.1", true),
            ("a,b", "a", true),
            ("a,192.0.2.1,b", "a", true),
            ("a*", "ab", true),
            ("a?", "ab", true),
            ("ab,!b", "ab", true),
        ] {
            assert_eq!(names_others(hosts.as_bytes(), name), others, "{hosts}");
        }
    }

    #[test]
    fn a_proof_holds_for_its_key_and_its_session_only() {
        let pair = pair(4);
        let public = public(&pair);
        let session = [6; 32];
        let proof = |message: &[u8]| {
            Vec::<u8>::try_from(Signer::<ssh_key::Signature>::sign(&pair, message)).unwrap()
        };
        let message = proof_message(&public, &session).unwrap();
        // `string "hostkeys-prove-00@openssh.com", string session id, string key`.
        let mut wanted = b"\0\0\0\x1dhostkeys-prove-00@openssh.com\0\0\0\x20".to_vec();
        wanted.extend_from_slice(&session);
        wanted.extend_from_slice(&[0, 0, 0, 51]);
        wanted.extend_from_slice(&public.to_wire().unwrap());
        assert_eq!(message, wanted);

        let blob = proof(&message);
        let proven = verify_proof(&public, &session, &blob).unwrap();
        assert_eq!(proven.key(), &public);
        for (key, session) in [(&public, [7; 32]), (&key(5), session)] {
            assert_eq!(
                verify_proof(key, &session, &blob),
                Err(SignatureProblem::DoesNotHold)
            );
        }
        // What is no session id proves nothing, even when it was signed.
        for length in [0, 19, 65] {
            let session = vec![6; length];
            assert_eq!(
                verify_proof(&public, &session, &blob),
                Err(SignatureProblem::DoesNotHold)
            );
        }
        // A signature of the key exchange is no proof.
        assert_eq!(
            verify_proof(&public, &session, &proof(&session)),
            Err(SignatureProblem::DoesNotHold)
        );
        // It says that the key was used, and that is not what the other one says.
        assert_eq!(
            verify_exchange(&public, &session, &proof(&session)),
            Ok(ProvenKey(public.clone()))
        );
        for (key, session, blob) in [
            (&public, [6; 32], &blob),
            (&public, [7; 32], &proof(&session)),
            (&key(5), [6; 32], &proof(&session)),
        ] {
            assert_eq!(
                verify_exchange(key, &session, blob),
                Err(SignatureProblem::DoesNotHold)
            );
        }
        for length in [0, 19, 65] {
            let session = vec![6; length];
            assert_eq!(
                verify_exchange(&public, &session, &proof(&session)),
                Err(SignatureProblem::DoesNotHold)
            );
        }
    }

    fn store(text: &str) -> (tempfile::TempDir, KnownHosts) {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("known_hosts");
        fs::write(&own, text).unwrap();
        (dir, KnownHosts::new(own, vec![], vec![]))
    }

    #[test]
    fn a_new_key_is_saved_beside_the_old_one() {
        let (known, new) = (key(1), key(2));
        let before = line(HOST, &known);
        let (_dir, store) = store(&before);
        let now = UNIX_EPOCH + Duration::from_secs(1_796_203_964);
        let proven = ProvenKey(new.clone());
        store.add_proven(&target(), &known, &proven, now).unwrap();
        let after = fs::read_to_string(store.own_path()).unwrap();
        assert_eq!(
            after,
            format!(
                "{before}{} asya-connect-added:2026-12-02T09:32:44Z\n",
                line(HOST, &new).trim_end()
            )
        );
        for key in [&known, &new] {
            let check = store.check(&target(), &HostKey::Plain(key.clone()), now);
            assert!(matches!(check.unwrap().verdict, Verdict::Known(_)));
        }
        // Once more changes nothing.
        assert_eq!(
            store.add_proven(&target(), &known, &proven, now).unwrap(),
            Saved::Confirmed
        );
        assert_eq!(fs::read_to_string(store.own_path()).unwrap(), after);
    }

    #[test]
    fn a_new_key_is_not_saved_when_the_old_one_went_or_one_is_revoked() {
        let (known, new) = (key(1), key(2));
        let plain = line(HOST, &known);
        let revoked = |key: &PublicKey| format!("@revoked {}", line("*", key));
        let broken = "@revoked a.example.org ssh-ed25519 AA?A\n";
        let now = SystemTime::now();
        let proven = ProvenKey(new.clone());
        for (text, changed, is_revoked) in [
            (String::new(), true, false),
            (line(HOST, &key(7)), true, false),
            (line("b.example.org", &known), true, false),
            (plain.clone() + &revoked(&new), false, true),
            (plain.clone() + &revoked(&known), false, true),
            (plain.clone() + broken, false, false),
        ] {
            let (_dir, store) = store(&text);
            let error = store
                .add_proven(&target(), &known, &proven, now)
                .unwrap_err();
            let as_wanted = match error {
                KnownHostsError::KeyChangedMeanwhile => changed,
                KnownHostsError::KeyRevoked => is_revoked,
                KnownHostsError::OwnFileDamaged => !changed && !is_revoked,
                _ => false,
            };
            assert!(as_wanted, "{text}: {error:?}");
            assert_eq!(fs::read_to_string(store.own_path()).unwrap(), text);
        }
        // Known from the user's file only.
        let (dir, _) = store("");
        let theirs = dir.path().join("theirs");
        fs::write(&theirs, &plain).unwrap();
        let store = KnownHosts::new(dir.path().join("own"), vec![theirs], vec![]);
        assert!(matches!(
            store.add_proven(&target(), &known, &proven, now),
            Err(KnownHostsError::KeyChangedMeanwhile)
        ));
    }

    /// What [`Snapshot::news`] would not have remembered is not saved either, in whatever files the reason
    /// came up since.
    #[test]
    fn a_new_key_is_saved_only_where_it_would_still_be_remembered() {
        let (known, new) = (key(1), key(2));
        let plain = line(HOST, &known);
        let authority = "@cert-authority ".to_owned() + &line("*.example.org", &key(7));
        let several = line("a.example.org,b.example.org", &known);
        let elsewhere = line("b.example.org", &new);
        for (own, theirs, wanted) in [
            (
                plain.clone() + &authority,
                String::new(),
                NotUpdated::Marked,
            ),
            (plain.clone(), authority, NotUpdated::Marked),
            (several.clone(), String::new(), NotUpdated::Shared),
            (plain.clone(), several, NotUpdated::Shared),
            (
                plain.clone() + &elsewhere,
                String::new(),
                NotUpdated::NotNew,
            ),
            (plain.clone(), elsewhere, NotUpdated::NotNew),
        ] {
            let (dir, _) = store(&own);
            let users = dir.path().join("theirs");
            fs::write(&users, &theirs).unwrap();
            let store = KnownHosts::new(dir.path().join("known_hosts"), vec![users], vec![]);
            let result = store.add_proven(
                &target(),
                &known,
                &ProvenKey(new.clone()),
                SystemTime::now(),
            );
            assert!(
                matches!(&result, Err(KnownHostsError::NotAdded(why)) if *why == wanted),
                "{wanted:?}: {result:?}"
            );
            assert_eq!(fs::read_to_string(store.own_path()).unwrap(), own);
            // The same answer as before it was remembered.
            let news =
                store
                    .snapshot()
                    .unwrap()
                    .news(&target(), &known, std::slice::from_ref(&new));
            match wanted {
                NotUpdated::NotNew => assert_eq!(news, Ok(vec![])),
                wanted => assert_eq!(news, Err(wanted)),
            }
        }

        // Damage that is about no key in particular, and a name that is an alias.
        let (_dir, damaged) = store(&(plain.clone() + "garbage\n"));
        let proven = ProvenKey(new);
        assert!(matches!(
            damaged.add_proven(&target(), &known, &proven, SystemTime::now()),
            Err(KnownHostsError::OwnFileDamaged)
        ));
        let (_dir, store) = store(&plain);
        let alias = target().with_alias(HOST).unwrap();
        assert!(matches!(
            store.add_proven(&alias, &known, &proven, SystemTime::now()),
            Err(KnownHostsError::NotAdded(NotUpdated::Alias))
        ));
    }
}
