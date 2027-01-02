//! The system's own services, for real. Each test asks the person at the computer or changes their
//! account for a moment, so all of them are started by hand, with `ASYA_CONNECT_LIVE=1`:
//!
//! ```text
//! ASYA_CONNECT_LIVE=1 cargo test -p asya-connect-platform --test live -- --ignored --nocapture
//! ```
//!
//! They use made-up names and take away what they made. The panels and notifications of macOS need a
//! main loop and a bundle, so those are looked at in the application itself.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(
    clippy::print_stderr,
    reason = "a live test says what to do and why it skips"
)]

use asya_connect_platform::agent::{self, AgentAddress};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

fn live() -> bool {
    let live = std::env::var_os("ASYA_CONNECT_LIVE").is_some_and(|value| value == "1");
    if !live {
        eprintln!("skipped: set ASYA_CONNECT_LIVE=1");
    }
    live
}

/// Asks the user's agent for its keys and says only how many it has.
#[tokio::test]
#[ignore = "live: needs a running ssh-agent and ASYA_CONNECT_LIVE=1"]
async fn the_users_agent_answers() {
    if !live() {
        return;
    }
    let mut stream = agent::connect(&AgentAddress::OfTheUser, std::env::var_os("SSH_AUTH_SOCK"))
        .await
        .unwrap();
    // `SSH_AGENTC_REQUEST_IDENTITIES`, answered by `SSH_AGENT_IDENTITIES_ANSWER` and the number.
    stream.write_all(&[0, 0, 0, 1, 11]).await.unwrap();
    let mut head = [0; 9];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[4], 12);
    eprintln!("the agent answered; it has {} keys", head[8]);
}

/// The user's credential store under a made-up server, never one in use.
#[cfg(any(windows, target_os = "macos"))]
#[tokio::test]
#[ignore = "live: writes to the user's credential store; needs ASYA_CONNECT_LIVE=1"]
async fn a_secret_is_kept_replaced_and_forgotten() {
    use asya_connect_platform::PlatformContext;
    use asya_connect_platform::secrets::{MAX_SECRET_BYTES, Prompting, SecretKey, SecretStore};

    if !live() {
        return;
    }
    let folder = tempfile::tempdir().unwrap();
    let context = PlatformContext::separate(folder.path(), "live")
        .await
        .unwrap();
    let store = SecretStore::open(&context).await.unwrap();
    let key = SecretKey::vault_token("https://live-test.invalid", None);
    let other = SecretKey::vault_token("https://live-test.invalid", Some("team"));
    let long = vec![b'x'; MAX_SECRET_BYTES];
    for secret in [&b"made up"[..], &long[..], &b"short again"[..]] {
        store
            .store(&key, "Asya Connect live test", secret)
            .await
            .unwrap();
        let kept = store.load(&key, Prompting::Never).await.unwrap().unwrap();
        assert!(*kept == secret, "another secret came back");
        assert!(
            store
                .load(&other, Prompting::Never)
                .await
                .unwrap()
                .is_none()
        );
    }
    // What holds something else than the caller says stays.
    let gone = store
        .delete(
            &key,
            |kept| kept.is_ok_and(|kept| kept == b"made up"),
            Prompting::Never,
        )
        .await
        .unwrap();
    assert!(!gone);
    let gone = store
        .delete(
            &key,
            |kept| kept.is_ok_and(|kept| kept == b"short again"),
            Prompting::Never,
        )
        .await
        .unwrap();
    assert!(gone);
    assert!(store.load(&key, Prompting::Never).await.unwrap().is_none());
}

/// A file dialog, a link and a toast of Windows. `ASYA_CONNECT_DIALOGS` names the built
/// `asya-connect-dialogs.exe`.
#[cfg(windows)]
#[tokio::test]
#[ignore = "live: opens windows; needs ASYA_CONNECT_DIALOGS and ASYA_CONNECT_LIVE=1"]
async fn windows_shows_a_dialog_a_link_and_a_toast() {
    use asya_connect_platform::PlatformContext;
    use asya_connect_platform::desktop::{DesktopParts, DesktopServices};
    use asya_connect_platform::values::{
        ChooserKind, FileChooserRequest, Notification, NotificationKey, NotificationPriority,
        NotificationTopic, OpenLinkRequest, WebLink,
    };

    if !live() {
        return;
    }
    let program = std::env::var_os("ASYA_CONNECT_DIALOGS").unwrap();
    let program = asya_connect_sandbox::UnconfinedProgram::open(program).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let context = PlatformContext::separate(folder.path(), "live")
        .await
        .unwrap();
    let (services, _clicks) = DesktopServices::start(&context, DesktopParts::dialogs(program))
        .await
        .unwrap();

    eprintln!("choose two files");
    let request = FileChooserRequest::new(ChooserKind::OpenFiles, "Choose two files").unwrap();
    let files = services.choose_files(request).await.unwrap().unwrap();
    assert_eq!(files.paths().len(), 2);
    eprintln!("press Cancel");
    let request = FileChooserRequest::new(ChooserKind::SaveFile, "Press Cancel").unwrap();
    assert_eq!(services.choose_files(request).await.unwrap(), None);
    eprintln!("the browser shows example.com");
    let link = WebLink::new("https://example.com/").unwrap();
    services
        .open_link(OpenLinkRequest::new(link))
        .await
        .unwrap();
    // `Missing` where Asya Connect was never installed: then there is no shortcut.
    let notification = Notification::new(
        NotificationKey::new(NotificationTopic::Transfer).unwrap(),
        "Asya Connect",
        "A test <b>notification</b>",
        NotificationPriority::Normal,
    )
    .unwrap();
    eprintln!("toast: {:?}", services.notify(notification).await);
    services.shutdown().await;
}
