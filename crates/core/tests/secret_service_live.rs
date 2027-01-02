//! The token store against the system's own credential store, apart from the user's.
//!
//! **Linux**: a real Secret Service on a private bus, with its keyrings and control socket in a private
//! folder, so the desktop's own keyring is never touched. The tests run only when
//! `ASYA_CONNECT_KEYRING_BUS` names that private bus. With GNOME Keyring:
//!
//! ```text
//! tmp=$(mktemp -d); mkdir -m 700 "$tmp/run" "$tmp/data"
//! XDG_RUNTIME_DIR="$tmp/run" XDG_DATA_HOME="$tmp/data" dbus-run-session -- sh -c \
//!   'printf test | gnome-keyring-daemon --unlock --components=secrets >/dev/null &&
//!    ASYA_CONNECT_KEYRING_BUS="$DBUS_SESSION_BUS_ADDRESS" \
//!    cargo test -p asya-connect-core --test secret_service_live -- --ignored'
//! ```
//!
//! The same tests run against KWallet's `ksecretd` and KeePassXC: start the one under test on the
//! private bus with a private `HOME` and `XDG_*` folders and a throwaway, unlocked wallet or
//! database, and set the same variable. Each call opens a session of its own, with new keys.
//!
//! **Windows and macOS**: Credential Manager and the user's default keychain, under names that only
//! this run uses (`PlatformContext::separate`); what was stored is removed at the end, also when a test
//! fails. macOS may ask at the screen, as it does for every new program, so it runs only when
//! somebody is there:
//!
//! ```text
//! cargo test -p asya-connect-core --test secret_service_live -- --ignored
//! ```

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]
#![allow(clippy::print_stderr, reason = "a skipped live test says why")]

use asya_connect_core::{
    Prompting, ServerTrust, SystemTokenStore, TokenOrigin, TokenStore, VaultServer,
};
use asya_connect_hashivault::{Namespace, SecretText, VaultAddress, VaultToken};
use asya_connect_platform::PlatformContext;
use asya_connect_platform::secrets::{MAX_SECRET_BYTES, SecretKey, SecretStore};

#[cfg_attr(target_os = "linux", path = "secret_service_live/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "secret_service_live/other.rs")]
mod sys;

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

async fn kept(store: &SystemTokenStore, server: &VaultServer) -> Option<String> {
    store
        .load(server, Prompting::Allowed)
        .await
        .unwrap()
        .map(|kept| kept.token.expose_secret().to_owned())
}

/// Takes away everything that is kept for `servers`.
async fn clear(context: &PlatformContext, servers: &[VaultServer]) {
    let store = SecretStore::open(context).await.unwrap();
    for server in servers {
        let key = SecretKey::vault_token(
            &server.address.to_string(),
            server.namespace.as_ref().map(Namespace::as_str),
        );
        store
            .delete(&key, |_| true, Prompting::Allowed)
            .await
            .unwrap();
    }
}

/// Runs `test` between two clearings of everything under `servers`. A failure is passed on only after
/// the second.
async fn with_store(
    servers: Vec<VaultServer>,
    test: impl AsyncFnOnce(PlatformContext, Vec<VaultServer>) + 'static,
) {
    let folder = tempfile::tempdir().unwrap();
    let Some(context) = sys::context(folder.path()).await else {
        eprintln!("skipped: run inside dbus-run-session with ASYA_CONNECT_KEYRING_BUS set");
        return;
    };
    clear(&context, &servers).await;
    // A task of its own, so that its failure comes back here.
    let local = tokio::task::LocalSet::new();
    let (its_context, its_servers) = (context.clone(), servers.clone());
    let result = local.spawn_local(async move { test(its_context, its_servers).await });
    let result = local.run_until(result).await;
    clear(&context, &servers).await;
    if let Err(failed) = result {
        std::panic::resume_unwind(failed.into_panic());
    }
}

#[tokio::test]
#[ignore = "live: needs the system's credential store; on Linux one on a private bus named by ASYA_CONNECT_KEYRING_BUS"]
async fn tokens_are_kept_replaced_kept_apart_and_forgotten() {
    let servers = vec![
        server("https://vault.example:8200", None),
        server("https://vault.example:8200", Some("team/prod")),
    ];
    with_store(servers, async |context, servers| {
        let store = SystemTokenStore::new(context);
        everything(&store, &servers[0], &servers[1]).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "live: needs the system's credential store; on Linux one on a private bus named by ASYA_CONNECT_KEYRING_BUS"]
async fn the_longest_token_and_what_is_no_token() {
    let servers = vec![server("https://long.example:8200", None)];
    with_store(servers, async |context, servers| {
        let (store, server) = (SystemTokenStore::new(context.clone()), &servers[0]);
        let longest = "x".repeat(asya_connect_ipc::vault::MAX_TOKEN_BYTES);
        store
            .store(server, &token(&longest), TokenOrigin::SignIn)
            .await
            .unwrap();
        assert_eq!(kept(&store, server).await, Some(longest));
        // Shorter again: nothing of the long one is left in it.
        store
            .store(server, &token("hvs.short"), TokenOrigin::SignIn)
            .await
            .unwrap();
        assert_eq!(kept(&store, server).await.as_deref(), Some("hvs.short"));

        // Another program puts something else there.
        let key = SecretKey::vault_token(&server.address.to_string(), None);
        let raw = SecretStore::open(&context).await.unwrap();
        raw.store(&key, "another program's", b"two words")
            .await
            .unwrap();
        assert!(store.load(server, Prompting::Allowed).await.is_err());
        let all = store.load_all(server, Prompting::Allowed).await.unwrap();
        assert!(all.tokens.is_empty() && all.unreadable.is_some());
        // Only who accounts for it deletes it.
        store
            .delete(server, &[], false, Prompting::Allowed)
            .await
            .unwrap();
        assert!(store.load(server, Prompting::Allowed).await.is_err());
        store
            .delete(server, &[], true, Prompting::Allowed)
            .await
            .unwrap();
        assert_eq!(kept(&store, server).await, None);
        // And what is too large is not stored in part.
        let huge = vec![b'x'; MAX_SECRET_BYTES + 1];
        assert!(raw.store(&key, "too large", &huge).await.is_err());
        assert_eq!(kept(&store, server).await, None);
    })
    .await;
}

async fn everything(store: &SystemTokenStore, vault: &VaultServer, team: &VaultServer) {
    assert_eq!(kept(store, vault).await, None);
    store
        .store(vault, &token("hvs.first"), TokenOrigin::SignIn)
        .await
        .unwrap();
    assert_eq!(kept(store, vault).await.as_deref(), Some("hvs.first"));
    // The same server and namespace: replaced, not added.
    store
        .store(vault, &token("hvs.second"), TokenOrigin::Given)
        .await
        .unwrap();
    assert_eq!(kept(store, vault).await.as_deref(), Some("hvs.second"));
    // Another namespace of the same server is another item.
    assert_eq!(kept(store, team).await, None);
    store
        .store(team, &token("hvs.team"), TokenOrigin::SignIn)
        .await
        .unwrap();
    assert_eq!(kept(store, team).await.as_deref(), Some("hvs.team"));
    assert_eq!(kept(store, vault).await.as_deref(), Some("hvs.second"));

    // The keyring is open: nothing to ask. And a token that is not the one kept is not a reason
    // to delete that.
    store.unlock().await.unwrap();
    store
        .delete(vault, &[&token("hvs.first")], true, Prompting::Never)
        .await
        .unwrap();
    // With where it came from, and only once.
    let all = store.load_all(vault, Prompting::Never).await.unwrap();
    assert_eq!(all.tokens.len(), 1);
    assert_eq!(all.tokens[0].origin, TokenOrigin::Given);
    assert!(all.unreadable.is_none() && all.locked == 0);
    let team_token = store.load(team, Prompting::Never).await.unwrap().unwrap();
    assert_eq!(team_token.origin, TokenOrigin::SignIn);

    store
        .delete(vault, &[&token("hvs.second")], false, Prompting::Allowed)
        .await
        .unwrap();
    assert_eq!(kept(store, vault).await, None);
    assert_eq!(kept(store, team).await.as_deref(), Some("hvs.team"));
    // Forgetting what is not there is no error.
    store
        .delete(vault, &[&token("hvs.second")], false, Prompting::Allowed)
        .await
        .unwrap();
    store
        .delete(team, &[&token("hvs.team")], false, Prompting::Never)
        .await
        .unwrap();
    assert_eq!(kept(store, team).await, None);
}
