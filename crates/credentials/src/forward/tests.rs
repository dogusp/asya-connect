use std::sync::{Arc, Mutex};

use super::*;
use crate::agent::tests::{agent, holding, identities};
use crate::key::tests::{ed25519, rsa};
use crate::session::tests::binding;
use crate::session::userauth_bytes;

const SUCCESS: u8 = 6;
const FAILURE: u8 = 5;
const NEXT: [u8; 32] = [9; 32];

#[tokio::test]
async fn the_server_sees_the_agents_keys_and_gets_signatures() {
    let key = ed25519();
    let public = key.public.clone();
    let blob = public.to_wire().unwrap();
    let mut forwarded = ForwardedAgent::over(holding(vec![key]));
    let lines = forwarded.list().await.unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].key.as_slice(), blob);

    let data = userauth_bytes(&NEXT, "root", "ssh-ed25519", &blob);
    let request = forwarded.request(&blob, &data, 0).unwrap();
    assert_eq!(*request.key(), public);
    let signed = forwarded.sign(request).await.unwrap();
    assert!(verify(&public, &data, &signed, RsaHashes::Sha2).is_ok());
}

#[tokio::test]
async fn a_server_is_named_only_when_it_is_proven() {
    let key = ed25519().public;
    let blob = key.to_wire().unwrap();
    let data = userauth_bytes(&NEXT, "root", "ssh-ed25519", &blob);
    let (next, other) = (ed25519(), ed25519());
    let asked = Arc::new(Mutex::new(0));
    let count = Arc::clone(&asked);
    let mut forwarded = ForwardedAgent::over(agent(move |_| {
        *count.lock().unwrap() += 1;
        Some(vec![SUCCESS])
    }));
    let server = |forwarded: &ForwardedAgent| {
        let request = forwarded.request(&blob, &data, 0).unwrap();
        assert!(matches!(request.purpose(), Purpose::SignIn { .. }));
        request.server().cloned()
    };
    assert_eq!(server(&forwarded), None);

    // Somebody else's signature for that session: not passed on, and nobody is named.
    let lie = Binding {
        host_key: next.public.to_wire().unwrap().try_into().unwrap(),
        ..binding(&other, &NEXT)
    };
    assert!(matches!(
        forwarded.bind(&lie, false).await,
        Err(AgentProblem::Refused)
    ));
    assert_eq!(*asked.lock().unwrap(), 0);
    assert_eq!(server(&forwarded), None);

    forwarded
        .bind(&binding(&other, &[1; 32]), false)
        .await
        .unwrap();
    assert_eq!(server(&forwarded), None, "that is another session");
    forwarded.bind(&binding(&next, &NEXT), false).await.unwrap();
    assert_eq!(server(&forwarded), Some(next.public));
}

#[tokio::test]
async fn sessions_are_counted() {
    let host = ed25519();
    let mut forwarded = ForwardedAgent::over(agent(|_| Some(vec![SUCCESS])));
    for _ in 0..MAX_SESSIONS {
        forwarded.bind(&binding(&host, &NEXT), true).await.unwrap();
    }
    assert!(matches!(
        forwarded.bind(&binding(&host, &NEXT), true).await,
        Err(AgentProblem::Refused)
    ));
}

/// An agent from before `session-bind`: the server is told so, and what was proven stays so.
#[tokio::test]
async fn an_agent_that_does_not_know_sessions_says_no() {
    let host = ed25519();
    let key = ed25519().public.to_wire().unwrap();
    let mut forwarded = ForwardedAgent::over(agent(|_| Some(vec![FAILURE])));
    assert!(matches!(
        forwarded.bind(&binding(&host, &NEXT), false).await,
        Err(AgentProblem::Refused)
    ));
    let data = userauth_bytes(&NEXT, "root", "ssh-ed25519", &key);
    let request = forwarded.request(&key, &data, 0).unwrap();
    assert_eq!(request.server(), Some(&host.public));
    assert!(forwarded.list().await.unwrap().is_empty());
}

#[tokio::test]
async fn what_is_not_understood_is_unknown_and_sha1_is_refused() {
    let key = rsa();
    let blob = key.public.to_wire().unwrap();
    let mut forwarded = ForwardedAgent::over(holding(vec![key]));
    assert!(forwarded.request(b"no key", b"data", 2).is_err());
    let request = forwarded.request(&blob, b"data", 2).unwrap();
    assert_eq!(*request.purpose(), Purpose::Unknown);
    assert_eq!(request.server(), None);
    assert!(!format!("{request:?}").contains("data"));
    forwarded.sign(request).await.unwrap();
    let request = forwarded.request(&blob, b"data", 0).unwrap();
    assert!(matches!(
        forwarded.sign(request).await,
        Err(AgentProblem::Sha1)
    ));
}

/// A key larger than a message takes is left out, and the others are still there.
#[tokio::test]
async fn keys_that_do_not_fit_are_left_out() {
    let mut forwarded = ForwardedAgent::over(agent(|_| {
        Some(identities(&[(&[1; 200 * 1024], "large"), (b"k", "small")]))
    }));
    let lines = forwarded.list().await.unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(&*lines[0].comment, "small");
}
