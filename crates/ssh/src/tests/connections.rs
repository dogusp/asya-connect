//! The handshake, the host key, signing in, and how connections end.

use asya_connect_ssh_wire::{HandshakeProblem, MethodSet, NoteCode};
use russh::keys::signature::Verifier;
use russh::keys::ssh_key::certificate::{Builder, CertType};

use super::*;

const FIRST: Attempt = 1;
const SECOND: Attempt = 2;

fn refused(left: MethodSet) -> Tried {
    Tried::Refused {
        partial: false,
        left,
    }
}

#[tokio::test(start_paused = true)]
async fn nothing_of_a_sign_in_leaves_before_the_host_key_was_accepted() {
    let plan = Plan::new();
    let mut main = Main::start();
    let mut server = main.meet(FIRST, &plan).await;
    // Too early: it is not kept for later either.
    main.sign_in(FIRST, 1, Method::Password, Some(PASSWORD))
        .await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(server.all_heard(), [""; 0]);

    let binding = main.accept(FIRST).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(server.all_heard(), [""; 0]);

    // The key proves itself by the session's identifier.
    assert_eq!(binding.host_key, public(&plan.host_key));
    let signature = Signature::try_from(binding.signature.as_slice()).unwrap();
    Verifier::verify(plan.host_key.public_key(), &binding.session_id, &signature).unwrap();
}

#[tokio::test(start_paused = true)]
async fn after_a_refused_host_key_there_is_no_other_connection() {
    let plan = Plan::new();
    let mut main = Main::start();
    let mut server = main.meet(FIRST, &plan).await;
    main.send(SshCommand::HostKey {
        attempt: FIRST,
        accepted: false,
    })
    .await;
    let why = Lost::Handshake(HandshakeProblem::HostKeyRefused);
    assert_eq!(main.lost(FIRST).await, why);
    assert_eq!(server.all_heard(), [""; 0]);

    let (client, mut other) = duplex(1024);
    main.connect_over(SECOND, client).await;
    assert_eq!(main.lost(SECOND).await, why);
    // Not a byte was said there.
    let mut came = Vec::new();
    other.read_to_end(&mut came).await.unwrap();
    assert!(came.is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_answer_for_another_attempt_is_none() {
    let plan = Plan::new();
    let mut main = Main::start();
    let _server = main.meet(SECOND, &plan).await;
    main.send(SshCommand::HostKey {
        attempt: FIRST,
        accepted: true,
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    main.send(SshCommand::Disconnect).await;
    assert_eq!(main.lost(SECOND).await, Lost::Closed);
    assert!(
        !main
            .said
            .iter()
            .any(|event| matches!(event, SshEvent::Secured { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn passwords_are_tried_and_the_ways_left_are_told() {
    let plan = Plan {
        wants_more: true,
        ..Plan::new()
    };
    let mut main = Main::start();
    let mut server = main.meet(FIRST, &plan).await;
    main.accept(FIRST).await;

    main.sign_in(FIRST, 1, Method::None, None).await;
    let Tried::Refused {
        partial: false,
        left,
    } = main.tried(1).await
    else {
        panic!("nobody is signed in without anything");
    };
    assert!(left.contains(MethodSet::PASSWORD.with(MethodSet::PUBLIC_KEY)));

    main.sign_in(FIRST, 2, Method::Password, Some("wrong"))
        .await;
    assert!(matches!(
        main.tried(2).await,
        Tried::Refused { partial: false, .. }
    ));
    main.sign_in(FIRST, 3, Method::Password, Some(PASSWORD))
        .await;
    assert_eq!(
        main.tried(3).await,
        Tried::Refused {
            partial: true,
            left: MethodSet::KEYBOARD_INTERACTIVE,
        }
    );

    main.sign_in(FIRST, 4, Method::KeyboardInteractive, None)
        .await;
    let questions = main
        .next(|event| match event {
            SshEvent::Asked {
                step: 4, questions, ..
            } => Some(questions.clone()),
            _ => None,
        })
        .await;
    assert_eq!(questions.prompts.len(), 2);
    assert!(!questions.prompts[0].shown && questions.prompts[1].shown);
    // The user may think for long, and an answer to an earlier try is passed over.
    tokio::time::sleep(Duration::from_secs(300)).await;
    for step in [3, 4] {
        let answers = SshCommand::Answers {
            attempt: FIRST,
            step,
            lengths: BoundedVec::new(vec![6, 5]).unwrap(),
        };
        main.send_with(answers, beside("123456green")).await;
    }
    assert_eq!(main.tried(4).await, Tried::SignedIn);
    let user_only = server.all_heard().iter().all(|heard| heard.ends_with(USER));
    assert!(user_only, "the same user in every try");
}

/// The signature is made over bytes the main process puts together by itself, and the server checks it.
/// So what russh sends and what the main process signs are the same.
#[tokio::test(start_paused = true)]
async fn a_key_signs_in_with_a_signature_of_the_main_process() {
    let plan = Plan::new();
    let mut main = Main::start();
    let mut server = main.meet(FIRST, &plan).await;
    let binding = main.accept(FIRST).await;
    let key = new_key();
    let method = Method::PublicKey {
        algorithm: BoundedString::new("ssh-ed25519").unwrap(),
        key: public(&key),
    };
    main.sign_in(FIRST, 1, method, None).await;
    main.next(|event| matches!(event, SshEvent::SignatureWanted { step: 1, .. }).then_some(()))
        .await;
    main.send(SshCommand::Signed {
        attempt: FIRST,
        step: 1,
        signature: Some(sign(
            &key,
            &binding.session_id,
            "ssh-ed25519",
            &public(&key),
        )),
    })
    .await;
    assert_eq!(main.tried(1).await, Tried::SignedIn);
    server.hears("signed someone ssh-ed25519").await;
}

#[tokio::test(start_paused = true)]
async fn a_certificate_signs_in_with_its_own_name() {
    const NAME: &str = "ssh-ed25519-cert-v01@openssh.com";
    let plan = Plan::new();
    let mut main = Main::start();
    let mut server = main.meet(FIRST, &plan).await;
    let binding = main.accept(FIRST).await;
    let (key, authority) = (new_key(), new_key());
    let mut builder =
        Builder::new([7; 16], key.public_key().key_data().clone(), 0, u64::MAX).unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.key_id("made-up").unwrap();
    builder.valid_principal(USER).unwrap();
    let certificate = builder.sign(&authority).unwrap().to_bytes().unwrap();
    let method = Method::PublicKey {
        algorithm: BoundedString::new(NAME).unwrap(),
        key: KeyBlob::new(certificate.clone()).unwrap(),
    };
    main.sign_in(FIRST, 1, method, None).await;
    main.next(|event| matches!(event, SshEvent::SignatureWanted { .. }).then_some(()))
        .await;
    main.send(SshCommand::Signed {
        attempt: FIRST,
        step: 1,
        signature: Some(sign(&key, &binding.session_id, NAME, &certificate)),
    })
    .await;
    assert_eq!(main.tried(1).await, Tried::SignedIn);
    server.hears("certificate someone made-up").await;
}

#[tokio::test(start_paused = true)]
async fn a_key_the_server_does_not_take_is_never_signed_with() {
    let plan = Plan {
        refuses_keys: true,
        ..Plan::new()
    };
    let mut main = Main::start();
    let _server = main.meet(FIRST, &plan).await;
    main.accept(FIRST).await;
    let method = |key: &PrivateKey| Method::PublicKey {
        algorithm: BoundedString::new("ssh-ed25519").unwrap(),
        key: public(key),
    };
    main.sign_in(FIRST, 1, method(&new_key()), None).await;
    assert!(matches!(main.tried(1).await, Tried::Refused { .. }));
    assert!(
        !main
            .said
            .iter()
            .any(|event| matches!(event, SshEvent::SignatureWanted { .. }))
    );
}

/// The user said no, or the security key was not touched: the connection goes on.
#[tokio::test(start_paused = true)]
async fn without_a_signature_the_next_way_is_tried() {
    let plan = Plan::new();
    let mut main = Main::start();
    let _server = main.meet(FIRST, &plan).await;
    main.accept(FIRST).await;
    let method = Method::PublicKey {
        algorithm: BoundedString::new("ssh-ed25519").unwrap(),
        key: public(&new_key()),
    };
    main.sign_in(FIRST, 1, method, None).await;
    main.next(|event| matches!(event, SshEvent::SignatureWanted { .. }).then_some(()))
        .await;
    main.send(SshCommand::Signed {
        attempt: FIRST,
        step: 1,
        signature: None,
    })
    .await;
    assert_eq!(main.tried(1).await, refused(MethodSet::EMPTY));
    main.sign_in(FIRST, 2, Method::Password, Some(PASSWORD))
        .await;
    assert_eq!(main.tried(2).await, Tried::SignedIn);
}

#[tokio::test(start_paused = true)]
async fn a_banner_is_shown_as_plain_text() {
    let plan = Plan {
        banner: Some("Made up\u{1b}[31m\r\nfor tests\u{202e}".to_owned()),
        ..Plan::new()
    };
    let mut main = Main::start();
    let _server = main.signed_in(FIRST, &plan).await;
    let text = main.said.iter().find_map(|event| match event {
        SshEvent::Banner { text, .. } => Some(text.as_str().to_owned()),
        _ => None,
    });
    let text = text.unwrap();
    assert!(text.contains("for tests"));
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
}

#[tokio::test(start_paused = true)]
async fn what_speaks_no_ssh_is_told_from_what_says_nothing() {
    let mut main = Main::start();
    let (client, mut server) = duplex(64 * 1024);
    main.connect_over(FIRST, client).await;
    // The server holds its end open and says nothing at all.
    let start = tokio::time::Instant::now();
    assert_eq!(
        main.lost(FIRST).await,
        Lost::Handshake(HandshakeProblem::TooSlow)
    );
    assert_eq!(start.elapsed().as_secs(), 15);
    let mut line = [0; 8];
    server.read_exact(&mut line).await.unwrap();
    assert_eq!(&line, b"SSH-2.0-");

    let (client, mut server) = duplex(64 * 1024);
    main.connect_over(SECOND, client).await;
    server
        .write_all("HTTP/1.1 400 Bad Request\r\n".repeat(50).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        main.lost(SECOND).await,
        Lost::Handshake(HandshakeProblem::NotSsh)
    );
}

#[tokio::test(start_paused = true)]
async fn garbage_after_the_first_line_ends_that_connection_and_nothing_else() {
    // Lengths that are none, a length over every limit, and a message that is no key exchange.
    for garbage in [
        vec![0xFF; 4096],
        [&[0, 0, 0, 0][..], &[0; 64]].concat(),
        [&[0, 0, 0, 12, 10][..], &[20; 11]].concat(),
    ] {
        let mut main = Main::start();
        let (client, mut server) = duplex(64 * 1024);
        main.connect_over(FIRST, client).await;
        server.write_all(b"SSH-2.0-MadeUp\r\n").await.unwrap();
        server.write_all(&garbage).await.unwrap();
        drop(server);
        let why = main.lost(FIRST).await;
        assert!(
            matches!(why, Lost::Protocol | Lost::Closed | Lost::Reset),
            "{why:?}"
        );
        // It is there, and answers.
        main.send(SshCommand::Files(asya_connect_ssh_wire::FileCommand::Open))
            .await;
        main.next(|event| matches!(event, SshEvent::Files(_)).then_some(()))
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_that_falls_silent_is_given_up_after_three_questions() {
    let plan = Plan::new();
    let mut main = Main::start();
    let server = main.signed_in(FIRST, &plan).await;
    // As long as it answers, it stays.
    tokio::time::sleep(Duration::from_secs(600)).await;
    server.frozen.send_replace(true);
    let start = tokio::time::Instant::now();
    assert_eq!(main.lost(FIRST).await, Lost::Silent);
    let gone = start.elapsed().as_secs();
    assert!((60..=121).contains(&gone), "{gone}");
    assert!(main.said.contains(&SshEvent::Note {
        code: NoteCode::KeepAliveAnswered
    }));
}

#[tokio::test(start_paused = true)]
async fn a_probe_finds_out_at_once() {
    let plan = Plan::new();
    let mut main = Main::start();
    let server = main.signed_in(FIRST, &plan).await;
    main.send(SshCommand::Probe { seconds: 5 }).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    server.frozen.send_replace(true);
    main.send(SshCommand::Probe { seconds: 5 }).await;
    let start = tokio::time::Instant::now();
    assert_eq!(main.lost(FIRST).await, Lost::Silent);
    assert!(start.elapsed().as_secs() <= 6);
}

#[tokio::test(start_paused = true)]
async fn a_goodbye_is_told_and_another_connection_can_follow() {
    let plan = Plan::new();
    let mut main = Main::start();
    let server = main.signed_in(FIRST, &plan).await;
    server
        .handle
        .disconnect(
            russh::Disconnect::ByApplication,
            "made up\u{7}".to_owned(),
            String::new(),
        )
        .await
        .unwrap();
    match main.lost(FIRST).await {
        Lost::ByServer { code: 11, text } => assert!(text.as_str().starts_with("made up")),
        other => panic!("{other:?}"),
    }
    main.signed_in(SECOND, &plan).await;
}
