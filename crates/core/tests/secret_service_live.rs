//! The token store against a real Secret Service on a private bus, with its keyrings and control
//! socket in a private folder, so the desktop's own keyring is never touched. The test runs only
//! when `ASYA_CONNECT_KEYRING_BUS` names that private bus. With GNOME Keyring:
//!
//! ```text
//! tmp=$(mktemp -d); mkdir -m 700 "$tmp/run" "$tmp/data"
//! XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" dbus-run-session -- sh -c \
//!   'printf test | gnome-keyring-daemon --unlock --components=secrets >/dev/null &&
//!    ASYA_CONNECT_KEYRING_BUS="$DBUS_SESSION_BUS_ADDRESS" \
//!    cargo test -p asya-connect-core --test secret_service_live -- --ignored'
//! ```
//!
//! The same test runs against KWallet's `ksecretd` and KeePassXC: start the one under test on the
//! private bus with a private `HOME` and `XDG_*` folders and a throwaway, unlocked wallet or
//! database, and set the same variable. Each call opens a session of its own, with new keys.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(clippy::print_stderr, reason = "a skipped live test says why")]

use asya_connect_core::{
    Prompting, SecretServiceStore, ServerTrust, TokenOrigin, TokenStore, VaultServer,
};
use asya_connect_hashivault::{Namespace, SecretText, VaultAddress, VaultToken};
use asya_connect_platform::secret_service::SecretService;
use asya_connect_platform::{BusAddress, SessionBus};

fn server(address: &str, namespace: Option<&str>) -> VaultServer {
    VaultServer {
        address: VaultAddress::parse(address).unwrap(),
        namespace: namespace.map(|n| Namespace::parse(n).unwrap()),
        trust: ServerTrust::System,
    }
}

fn token(text: &str) -> VaultToken {
    VaultToken::new(SecretText::copy_from(text)).unwrap()
}

async fn kept(store: &SecretServiceStore, server: &VaultServer) -> Option<String> {
    store
        .load(server, Prompting::Allowed)
        .await
        .unwrap()
        .map(|kept| kept.token.expose_secret().to_owned())
}

#[tokio::test]
#[ignore = "live: needs GNOME Keyring on a private bus named by ASYA_CONNECT_KEYRING_BUS"]
async fn tokens_are_kept_replaced_kept_apart_and_forgotten() {
    let Ok(address) = std::env::var("ASYA_CONNECT_KEYRING_BUS") else {
        eprintln!("skipped: run inside dbus-run-session with ASYA_CONNECT_KEYRING_BUS set");
        return;
    };
    // As the main process: not dumpable, so a service that looks the caller up in /proc (its
    // executable, its command line) is tested the way Asya Connect calls it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).unwrap();
    let bus = SessionBus::connect(&BusAddress::Address(address))
        .await
        .unwrap();
    // GNOME Keyring, `ksecretd` and KeePassXC all support the encrypted session.
    let session = SecretService::open(&bus).await.unwrap();
    assert!(session.is_encrypted());
    drop(session);
    let store = SecretServiceStore::new(bus);
    let (vault, team) = (
        server("https://vault.example:8200", None),
        server("https://vault.example:8200", Some("team/prod")),
    );

    assert_eq!(kept(&store, &vault).await, None);
    store
        .store(&vault, &token("hvs.first"), TokenOrigin::SignIn)
        .await
        .unwrap();
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.first"));
    // The same server and namespace: replaced, not added.
    store
        .store(&vault, &token("hvs.second"), TokenOrigin::Given)
        .await
        .unwrap();
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.second"));
    // Another namespace of the same server is another item.
    assert_eq!(kept(&store, &team).await, None);
    store
        .store(&team, &token("hvs.team"), TokenOrigin::SignIn)
        .await
        .unwrap();
    assert_eq!(kept(&store, &team).await.as_deref(), Some("hvs.team"));
    assert_eq!(kept(&store, &vault).await.as_deref(), Some("hvs.second"));

    // The keyring is open: nothing to ask. And a token that is not the one kept is not a reason
    // to delete that.
    store.unlock().await.unwrap();
    store
        .delete(&vault, &[&token("hvs.first")], true, Prompting::Never)
        .await
        .unwrap();
    // With where it came from, and only once.
    let all = store.load_all(&vault, Prompting::Never).await.unwrap();
    assert_eq!(all.tokens.len(), 1);
    assert_eq!(all.tokens[0].origin, TokenOrigin::Given);
    assert!(all.unreadable.is_none() && all.locked == 0);
    let team_token = store.load(&team, Prompting::Never).await.unwrap().unwrap();
    assert_eq!(team_token.origin, TokenOrigin::SignIn);

    store
        .delete(&vault, &[&token("hvs.second")], false, Prompting::Allowed)
        .await
        .unwrap();
    assert_eq!(kept(&store, &vault).await, None);
    assert_eq!(kept(&store, &team).await.as_deref(), Some("hvs.team"));
    // Forgetting what is not there is no error.
    store
        .delete(&vault, &[&token("hvs.second")], false, Prompting::Allowed)
        .await
        .unwrap();
    store
        .delete(&team, &[&token("hvs.team")], false, Prompting::Never)
        .await
        .unwrap();
    assert_eq!(kept(&store, &team).await, None);
}
