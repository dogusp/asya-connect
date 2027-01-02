use std::time::Duration;

use base64ct::{Base64, Encoding};

use super::*;
use crate::agent::tests::holding;
use crate::key::tests::{certified, ed25519};
use crate::key::{OpenKey, ReadKey};

fn label(name: &str) -> KeyLabel {
    KeyLabel {
        from: KeyFrom::File(name.to_owned()),
        public: None,
    }
}

fn in_file(key: OpenKey) -> FileKey {
    FileKey {
        label: label("file"),
        public: key.public.clone(),
        held: Some(Arc::new(HeldKey::new(
            ReadKey::Open(Arc::new(key)),
            Vec::new(),
        ))),
    }
}

fn public_only(key: &PublicKey) -> FileKey {
    FileKey {
        label: label("file.pub"),
        public: key.clone(),
        held: None,
    }
}

fn certificate() -> (OpenKey, FileCertificate, SystemTime) {
    let (key, line) = certified();
    let blob = Base64::decode_vec(line.split(' ').nth(1).unwrap()).unwrap();
    let certificate = UserCertificate::from_wire(&blob).unwrap();
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(certificate.valid_after());
    let path = PathBuf::from("cert.pub");
    (key, FileCertificate { path, certificate }, now)
}

async fn offer(keys: &AgentKeys, agent: Vec<OpenKey>, now: SystemTime) -> Offer {
    let mut connection = holding(agent);
    let listed = connection.list().await.unwrap();
    keys.with(Ok(Some((connection, listed))), now).unwrap()
}

fn with_files(files: Files) -> AgentKeys {
    AgentKeys {
        agent: None,
        files: Some(files),
        last: None,
    }
}

/// Each key, and whether the agent has it.
fn seen(offer: &Offer) -> Vec<(PublicKey, bool)> {
    offer
        .keys
        .iter()
        .map(|key| (key.public().clone(), key.held().is_none()))
        .collect()
}

#[tokio::test]
async fn an_agent_offers_sixteen_and_what_worked_first() {
    let keys: Vec<OpenKey> = (0..20).map(|_| ed25519()).collect();
    let publics: Vec<PublicKey> = keys.iter().map(|key| key.public.clone()).collect();
    let agent = AgentKeys {
        agent: None,
        files: None,
        last: Some(*publics[19].fingerprint().as_bytes()),
    };
    let offer = offer(&agent, keys, SystemTime::now()).await;
    assert_eq!((offer.keys.len(), offer.held), (16, 20));
    assert_eq!(*offer.keys[0].public(), publics[19]);
    assert_eq!(*offer.keys[1].public(), publics[0]);
}

#[tokio::test]
async fn an_agent_of_no_use_is_said() {
    let agent = AgentKeys {
        agent: None,
        files: None,
        last: None,
    };
    let connection = holding(Vec::new());
    let empty = agent.with(Ok(Some((connection, Vec::new()))), SystemTime::now());
    assert!(matches!(empty.err(), Some(AgentProblem::Empty)));
    let hung = agent.with(Err(AgentProblem::TimedOut), SystemTime::now());
    assert!(matches!(hung.err(), Some(AgentProblem::TimedOut)));
}

#[tokio::test]
async fn files_are_enough_without_an_agent() {
    let key = ed25519();
    let public = key.public.clone();
    let files = with_files(Files {
        keys: vec![in_file(key), public_only(&ed25519().public)],
        ..Files::default()
    });
    let without = files.with(Ok(None), SystemTime::now()).unwrap();
    assert_eq!(seen(&without), [(public.clone(), false)]);
    assert!(without.notes.is_empty());
    let broken = files
        .with(Err(AgentProblem::Ended), SystemTime::now())
        .unwrap();
    assert_eq!(seen(&broken), [(public, false)]);
    assert!(matches!(
        broken.notes[..],
        [Note::Agent(AgentProblem::Ended)]
    ));
}

#[tokio::test]
async fn keys_go_in_openssh_order() {
    let (certified, certificate, now) = certificate();
    let (named, stranger, only_in_file) = (ed25519(), ed25519(), ed25519());
    let of_certificate = certified.public.clone();
    let (named_public, stranger_public) = (named.public.clone(), stranger.public.clone());
    let only_public = only_in_file.public.clone();
    let files = Files {
        keys: vec![
            in_file(only_in_file),
            public_only(&named_public),
            in_file(certified),
        ],
        // Named in the configuration, and found beside the key.
        certificates: vec![certificate, self::certificate().1],
        only_these: false,
    };
    let expected = [
        (of_certificate.clone(), false),
        (named_public.clone(), true),
        (stranger_public, true),
        (only_public.clone(), false),
        (of_certificate.clone(), false),
    ];
    let first = offer(&with_files(files), vec![stranger, named], now).await;
    assert_eq!(seen(&first), expected);
    assert!(first.keys[0].certificate().is_some());
    assert!(first.keys[4].certificate().is_none());

    // `IdentitiesOnly`: the agent's stranger is left out.
    let (certified, certificate, now) = self::certificate();
    let (named, stranger) = (ed25519(), ed25519());
    let named_public = named.public.clone();
    let files = Files {
        keys: vec![public_only(&named_public), in_file(certified)],
        certificates: vec![certificate],
        only_these: true,
    };
    let second = offer(&with_files(files), vec![stranger, named], now).await;
    let expected = [
        (of_certificate.clone(), false),
        (named_public, true),
        (of_certificate, false),
    ];
    assert_eq!(seen(&second), expected);
}

#[tokio::test]
async fn a_certificate_signs_with_the_agents_key() {
    let (key, certificate, now) = certificate();
    let public = key.public.clone();
    let files = with_files(Files {
        certificates: vec![certificate],
        only_these: true,
        ..Files::default()
    });
    let found = offer(&files, vec![key], now).await;
    assert_eq!(seen(&found), [(public, true)]);
    assert!(found.keys[0].certificate().is_some());

    let none = offer(&files, vec![ed25519()], now).await;
    assert!(none.keys.is_empty());
    assert!(matches!(none.notes[..], [Note::CertificateFile(_, None)]));
}
