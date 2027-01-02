use tokio::io::duplex;

use super::*;
use crate::algorithm::of_key;
use crate::key::OpenKey;
use crate::key::tests::{certified, ed25519, rsa};
use crate::session::tests::session;
use crate::signing::in_memory;

/// An agent that gives these answers to requests, and hangs when there is none.
pub(crate) fn agent(
    mut answer: impl FnMut(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> Connection {
    let (ours, mut theirs) = duplex(64 * 1024);
    tokio::spawn(async move {
        while let Ok(length) = theirs.read_u32().await {
            let mut request = vec![0; usize::try_from(length).unwrap()];
            theirs.read_exact(&mut request).await.unwrap();
            let Some(answer) = answer(&request) else {
                return std::future::pending().await;
            };
            let mut framed = Vec::new();
            put(&mut framed, &answer);
            if theirs.write_all(&framed).await.is_err() {
                return;
            }
        }
    });
    Connection::over(ours)
}

/// The answer with these keys.
pub(crate) fn identities(keys: &[(&[u8], &str)]) -> Vec<u8> {
    let mut answer = vec![IDENTITIES_ANSWER];
    answer.extend_from_slice(&u32::try_from(keys.len()).unwrap().to_be_bytes());
    for (key, comment) in keys {
        put(&mut answer, key);
        put(&mut answer, comment.as_bytes());
    }
    answer
}

/// An honest agent that holds `keys`.
pub(crate) fn holding(keys: Vec<OpenKey>) -> Connection {
    agent(move |request| {
        let mut reader = Reader::new(request);
        Some(match reader.byte().unwrap() {
            REQUEST_IDENTITIES => {
                let blobs: Vec<_> = keys.iter().map(|k| k.public.to_wire().unwrap()).collect();
                identities(&blobs.iter().map(|b| (&b[..], "a key")).collect::<Vec<_>>())
            }
            SIGN_REQUEST => {
                let (blob, data) = (reader.string().unwrap(), reader.string().unwrap());
                let flags = reader.number().unwrap();
                let signed = keys
                    .iter()
                    .find(|key| key.public.to_wire().unwrap() == blob)
                    .map(|key| {
                        let way = of_key(&key.public.algorithm())
                            .find(|way| way.agent_flags == flags)
                            .unwrap();
                        in_memory(key.private.key_data(), data, way).unwrap()
                    });
                match signed {
                    Some(signed) => signature_answer(&signed),
                    None => vec![FAILURE],
                }
            }
            EXTENSION => vec![SUCCESS],
            _ => vec![FAILURE],
        })
    })
}

fn signature_answer(blob: &[u8]) -> Vec<u8> {
    let mut answer = vec![SIGN_RESPONSE];
    put(&mut answer, blob);
    answer
}

#[tokio::test]
async fn a_session_is_bound_as_openssh_does() {
    let (session, host) = session(&[7; 32]);
    let binding = session.binding().clone();
    let mut expected = vec![27];
    put(&mut expected, b"session-bind@openssh.com");
    put(&mut expected, &host.public.to_wire().unwrap());
    put(&mut expected, &[7; 32]);
    put(&mut expected, &binding.signature);
    expected.push(1);
    for (answer, bound) in [
        (SUCCESS, true),
        (FAILURE, false),
        (EXTENSION_FAILURE, false),
    ] {
        let expected = expected.clone();
        let mut agent = agent(move |request| {
            assert_eq!(request, expected);
            Some(vec![answer])
        });
        assert_eq!(agent.bind(&binding, true).await.unwrap(), bound);
    }
    let mut odd = agent(|_| Some(vec![SUCCESS, 0]));
    assert!(matches!(
        odd.bind(&binding, true).await,
        Err(AgentProblem::Malformed)
    ));
}

#[tokio::test]
async fn keys_are_listed_and_sign() {
    for key in [ed25519(), rsa()] {
        let public = key.public.clone();
        let blob = public.to_wire().unwrap();
        let mut agent = holding(vec![key]);
        let listed = agent.list().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, blob);
        for way in of_key(&public.algorithm()) {
            let signed = agent
                .sign(&blob, &public, b"data", way.agent_flags)
                .await
                .unwrap();
            assert!(verify(&public, b"data", &signed, RsaHashes::Sha2).is_ok());
        }
    }
}

#[tokio::test]
async fn an_rsa_signature_is_never_sha1() {
    let key = rsa().public;
    let blob = key.to_wire().unwrap();
    let mut agent = agent(|_| panic!("nothing is asked"));
    for flags in [0, 1, 6, 8] {
        assert!(matches!(
            agent.sign(&blob, &key, b"data", flags).await,
            Err(AgentProblem::Sha1)
        ));
    }
}

/// The flags mean something for RSA alone; what a server writes there for other keys stays here.
#[tokio::test]
async fn flags_are_for_rsa() {
    let key = ed25519();
    let public = key.public.clone();
    let blob = public.to_wire().unwrap();
    let way = of_key("ssh-ed25519").next().unwrap();
    let mut agent = agent(move |request| {
        assert!(request.ends_with(&[0; 4]), "{request:?}");
        let signed = in_memory(key.private.key_data(), b"data", way).unwrap();
        Some(signature_answer(&signed))
    });
    for flags in [0, AGENT_SHA256, u32::MAX] {
        agent.sign(&blob, &public, b"data", flags).await.unwrap();
    }
}

#[tokio::test]
async fn a_signature_that_is_not_one_ends_the_connection() {
    let (key, other) = (ed25519(), ed25519());
    let way = of_key("ssh-ed25519").next().unwrap();
    let blob = key.public.to_wire().unwrap();
    let sign = |key: &OpenKey, data: &[u8]| in_memory(key.private.key_data(), data, way).unwrap();
    for wrong in [
        // Another key's, another text's, cut off, with more behind it, and another answer.
        signature_answer(&sign(&other, b"data")),
        signature_answer(&sign(&key, b"another")),
        signature_answer(&sign(&key, b"data")[..40]),
        [&signature_answer(&sign(&key, b"data"))[..], &[0]].concat(),
        vec![SUCCESS],
    ] {
        let mut agent = agent(move |_| Some(wrong.clone()));
        let signed = agent.sign(&blob, &key.public, b"data", 0).await;
        assert!(matches!(signed, Err(AgentProblem::Malformed)));
        assert!(matches!(agent.list().await, Err(AgentProblem::Ended)));
    }
    // A no is an answer: the next key can be tried.
    let mut agent = agent(|_| Some(vec![FAILURE]));
    for _ in 0..2 {
        let signed = agent.sign(&blob, &key.public, b"data", 0).await;
        assert!(matches!(signed, Err(AgentProblem::Refused)));
    }
    assert!(agent.list().await.unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_agent_that_hangs_is_left() {
    let key = ed25519().public;
    let blob = key.to_wire().unwrap();
    let mut silent = agent(|_| None);
    assert!(matches!(silent.list().await, Err(AgentProblem::TimedOut)));
    let mut silent = agent(|_| None);
    let signed = silent.sign(&blob, &key, b"data", 0).await;
    assert!(matches!(signed, Err(AgentProblem::TimedOut)));
    // Its late answer would be taken for the next one's.
    assert!(matches!(silent.list().await, Err(AgentProblem::Ended)));

    let mut given_up = agent(|_| None);
    let _ = timeout(Duration::from_secs(1), given_up.list()).await;
    assert!(matches!(given_up.list().await, Err(AgentProblem::Ended)));
}

#[tokio::test]
async fn an_answers_length_is_bounded() {
    for length in [0, u32::try_from(MAX_ANSWER).unwrap() + 1, u32::MAX] {
        let (ours, mut theirs) = duplex(1024);
        theirs.write_u32(length).await.unwrap();
        let mut agent = Connection::over(ours);
        assert!(matches!(agent.list().await, Err(AgentProblem::Malformed)));
    }
    let (ours, theirs) = duplex(1024);
    drop(theirs);
    let ended = Connection::over(ours).list().await;
    assert!(matches!(ended, Err(AgentProblem::Ended)));
}

#[test]
fn lists_are_read_whole() {
    let key = ed25519().public.to_wire().unwrap();
    let good = identities(&[(&key, "one"), (&key, "two\u{202e}\n")]);
    let keys = listed(&good).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(!keys[1].comment.contains(['\u{202e}', '\n']));
    for cut in 0..good.len() {
        assert_eq!(listed(&good[..cut]), None);
    }
    assert_eq!(listed(&[&good[..], &[0]].concat()), None);
    // A number that lies reserves nothing.
    assert_eq!(listed(&[IDENTITIES_ANSWER, 255, 255, 255, 255]), None);
    let many = vec![(&b"k"[..], ""); MAX_LISTED + 1];
    assert_eq!(listed(&identities(&many)).unwrap().len(), MAX_LISTED);
}

#[test]
fn certificates_come_first_and_what_worked_before_all() {
    use base64ct::{Base64, Encoding};

    let (key, line) = certified();
    let certificate = Base64::decode_vec(line.split(' ').nth(1).unwrap()).unwrap();
    let valid = UserCertificate::from_wire(&certificate).unwrap();
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(valid.valid_after());
    let (one, two) = (ed25519().public, ed25519().public);
    let blobs = [
        b"nonsense".to_vec(),
        one.to_wire().unwrap(),
        two.to_wire().unwrap(),
        certificate.clone(),
    ];
    let keys: Vec<Listed> = blobs
        .iter()
        .map(|key| Listed {
            key: key.clone(),
            comment: Plain::new(""),
        })
        .collect();
    let order = |last: Option<&PublicKey>, now| -> Vec<Vec<u8>> {
        let last = last.map(|key| *key.fingerprint().as_bytes());
        in_order(keys.clone(), last.as_ref(), now)
            .into_iter()
            .map(|key| key.listed.key)
            .collect()
    };
    let [_, first, second, _] = blobs.clone();
    assert_eq!(
        order(None, now),
        [certificate.clone(), first.clone(), second.clone()]
    );
    assert_eq!(
        order(Some(&two), now),
        [second.clone(), certificate, first.clone()]
    );
    assert_eq!(in_order(keys.clone(), None, now)[0].public, key.public);
    // One that is not valid yet is of no use.
    assert_eq!(order(None, SystemTime::UNIX_EPOCH), [first, second]);
}
