//! The account against a store made up for it. What needs Vault's answers runs with a real helper in
//! `crates/worker/tests/vault_client.rs`, and the system's own store in
//! `tests/secret_service_live.rs`.

use std::sync::atomic::{AtomicUsize, Ordering};

use asya_connect_broker::{Broker, BrokerConfig};
use asya_connect_hashivault::VaultAddress;
use asya_connect_sandbox::WorkerProgram;

use super::*;
use crate::session::{SessionConfig, SessionManager};
use crate::vault::{ServerTrust, VaultClientConfig};

/// A program that ends at once and never speaks.
const PROGRAM: &str = if cfg!(windows) {
    r"C:\Windows\System32\whoami.exe"
} else {
    "/usr/bin/true"
};

fn token(text: &str) -> VaultToken {
    VaultToken::new(SecretText::copy_from(text)).unwrap()
}

#[test]
fn the_store_keeps_where_a_token_came_from() {
    for origin in [TokenOrigin::SignIn, TokenOrigin::Given] {
        let text = encode(&token("hvs.one"), origin);
        let kept = decode(text.expose_secret().as_bytes()).unwrap();
        assert!(kept.token.is_same(&token("hvs.one")));
        assert_eq!(kept.origin, origin);
        assert!(!format!("{kept:?}").contains("hvs"));
    }
    // A bare token, as another program would write it, is not ours to revoke.
    let bare = decode(b"hvs.one").unwrap();
    assert_eq!(bare.origin, TokenOrigin::Given);
    for bad in [b"".as_slice(), b" sign-in", b"two words", b"a\nb", b"\xff"] {
        assert!(matches!(decode(bad), Err(TokenStoreError::NotAToken)));
    }
}

#[test]
fn the_longest_token_fits_every_system_s_store() {
    let longest = asya_connect_ipc::vault::MAX_TOKEN_BYTES + SIGN_IN_MARK.len();
    assert!(longest <= asya_connect_platform::secrets::MAX_SECRET_BYTES);
}

/// Makes the error a store ends a call with.
type Failure = fn() -> SecretStoreError;

/// A store that does as it is told.
#[derive(Default)]
struct Shelf {
    /// What it holds.
    holds: Mutex<Option<String>>,
    /// How storing ends.
    storing: Option<Failure>,
    /// Whether it keeps the token although storing failed.
    keeps: bool,
    /// How reading ends.
    reading: Option<Failure>,
    /// After how many reads a token that is still being stored appears.
    appears_after: Option<usize>,
    reads: AtomicUsize,
    late: Mutex<Option<String>>,
}

impl TokenStore for Arc<Shelf> {
    async fn load(
        &self,
        _server: &VaultServer,
        _prompting: Prompting,
    ) -> Result<Option<KeptToken>, TokenStoreError> {
        if let Some(failure) = self.reading {
            return Err(failure().into());
        }
        let reads = self.reads.fetch_add(1, Ordering::Relaxed);
        if self.appears_after.is_some_and(|after| reads >= after)
            && let Some(late) = self.late.lock().unwrap().take()
        {
            *self.holds.lock().unwrap() = Some(late);
        }
        let holds = self.holds.lock().unwrap();
        holds
            .as_ref()
            .map(|text| decode(text.as_bytes()))
            .transpose()
    }

    async fn load_all(
        &self,
        server: &VaultServer,
        prompting: Prompting,
    ) -> Result<KeptTokens, TokenStoreError> {
        Ok(KeptTokens {
            tokens: self.load(server, prompting).await?.into_iter().collect(),
            ..KeptTokens::default()
        })
    }

    async fn store(
        &self,
        _server: &VaultServer,
        token: &VaultToken,
        origin: TokenOrigin,
    ) -> Result<(), TokenStoreError> {
        let text = encode(token, origin).expose_secret().to_owned();
        let Some(failure) = self.storing else {
            *self.holds.lock().unwrap() = Some(text);
            return Ok(());
        };
        let place = if self.keeps { &self.holds } else { &self.late };
        *place.lock().unwrap() = Some(text);
        Err(failure().into())
    }

    async fn unlock(&self) -> Result<(), TokenStoreError> {
        Ok(())
    }

    async fn delete(
        &self,
        _server: &VaultServer,
        _tokens: &[&VaultToken],
        _unreadable: bool,
        _prompting: Prompting,
    ) -> Result<(), TokenStoreError> {
        *self.holds.lock().unwrap() = None;
        Ok(())
    }
}

fn client() -> Arc<VaultClient> {
    let program = WorkerProgram::open(PROGRAM).unwrap();
    let manager = SessionManager::new(program.clone(), SessionConfig::default()).unwrap();
    let broker = Broker::new(BrokerConfig::default(), manager.resolver()).unwrap();
    Arc::new(VaultClient::new(program, broker, VaultClientConfig::default()).unwrap())
}

fn account(shelf: Shelf) -> (VaultAccount<Arc<Shelf>>, mpsc::Receiver<AccountEvent>) {
    let server = VaultServer {
        address: VaultAddress::parse("https://vault.example:8200").unwrap(),
        namespace: None,
        trust: ServerTrust::System,
    };
    VaultAccount::new(client(), server, Arc::new(shelf))
}

/// Signs in with a token the user gave, which never expires: nothing of it goes to the server.
async fn keep(account: &VaultAccount<Arc<Shelf>>) -> Result<(), VaultAccountError> {
    let lease = TokenLease::new(Duration::ZERO, false, std::time::Instant::now());
    account
        .keep(token("hvs.new"), TokenOrigin::Given, lease)
        .await
}

fn failed() -> SecretStoreError {
    SecretStoreError::Failed {
        source: "refused".into(),
    }
}

fn old_remains() -> SecretStoreError {
    SecretStoreError::OldRemains {
        source: "refused".into(),
    }
}

#[tokio::test(start_paused = true)]
async fn a_store_that_refuses_leaves_nobody_signed_in() {
    let refusals: [Failure; 8] = [
        || SecretStoreError::Unavailable,
        || SecretStoreError::Busy,
        || SecretStoreError::NoDefaultKeyring,
        || SecretStoreError::Locked,
        || SecretStoreError::Dismissed,
        || SecretStoreError::TooLarge,
        || SecretStoreError::Damaged,
        || SecretStoreError::RandomUnavailable,
    ];
    for refusal in refusals {
        let (account, _events) = account(Shelf {
            storing: Some(refusal),
            ..Shelf::default()
        });
        let error = keep(&account).await.unwrap_err();
        // In the store's own words.
        assert_eq!(error.to_string(), refusal().to_string());
        assert!(account.lease().is_none(), "{error}");
        assert!(account.inner.pending().is_empty(), "{error}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_older_token_that_stays_is_told_and_no_failure() {
    let (account, mut events) = account(Shelf {
        storing: Some(old_remains),
        keeps: true,
        // It is not asked again what it has just said.
        reading: Some(failed),
        ..Shelf::default()
    });
    keep(&account).await.unwrap();
    assert!(account.lease().is_some());
    assert!(account.inner.pending().is_empty());
    assert!(matches!(
        events.recv().await,
        Some(AccountEvent::OldTokenRemains {
            error: TokenStoreError::Store(SecretStoreError::OldRemains { .. })
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn a_store_that_failed_and_kept_the_token_is_believed() {
    let failures: [Failure; 2] = [failed, || SecretStoreError::TimedOut];
    for failure in failures {
        let (account, _events) = account(Shelf {
            storing: Some(failure),
            keeps: true,
            ..Shelf::default()
        });
        keep(&account).await.unwrap();
        assert!(account.lease().is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn a_token_that_is_stored_late_signs_in_then() {
    // The user answers the keychain's question after we stopped waiting.
    let (account, mut events) = account(Shelf {
        storing: Some(|| SecretStoreError::StillStoring),
        appears_after: Some(2),
        ..Shelf::default()
    });
    let error = keep(&account).await.unwrap_err();
    assert!(error.to_string().contains("may still be stored"), "{error}");
    assert!(account.lease().is_none());
    assert_eq!(account.inner.pending().len(), 1);
    assert!(matches!(
        events.recv().await,
        Some(AccountEvent::SignedIn { .. })
    ));
    assert!(account.lease().is_some());
    assert!(account.inner.pending().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_token_that_never_appears_is_given_up() {
    let (account, _events) = account(Shelf {
        storing: Some(|| SecretStoreError::StillStoring),
        ..Shelf::default()
    });
    keep(&account).await.unwrap_err();
    tokio::time::sleep(RETRY_EVERY * 4).await;
    assert!(account.inner.pending().is_empty());
    assert!(account.lease().is_none());
}

#[tokio::test(start_paused = true)]
async fn an_answer_without_sense_gives_no_token_up() {
    // It may have kept the token, so that is not settled by asking it again and again.
    let (account, _events) = account(Shelf {
        storing: Some(failed),
        reading: Some(|| SecretStoreError::InvalidAnswer),
        ..Shelf::default()
    });
    keep(&account).await.unwrap_err();
    tokio::time::sleep(RETRY_EVERY * 20).await;
    assert_eq!(account.inner.pending().len(), 1);
}

#[tokio::test]
async fn what_the_store_holds_can_be_damaged_or_out_of_reach() {
    let unreadable: [Failure; 3] = [
        || SecretStoreError::Damaged,
        || SecretStoreError::TooLarge,
        || SecretStoreError::InvalidAnswer,
    ];
    for failure in unreadable {
        let (account, _events) = account(Shelf {
            reading: Some(failure),
            ..Shelf::default()
        });
        let resumed = account.resume().await.unwrap();
        let Resumed::Unreadable { error } = resumed else {
            panic!("{resumed:?}");
        };
        assert_eq!(error.to_string(), failure().to_string());
    }
    let unreachable: [Failure; 6] = [
        || SecretStoreError::Unavailable,
        || SecretStoreError::Busy,
        || SecretStoreError::Locked,
        || SecretStoreError::Dismissed,
        || SecretStoreError::TimedOut,
        failed,
    ];
    for failure in unreachable {
        let (account, _events) = account(Shelf {
            reading: Some(failure),
            ..Shelf::default()
        });
        for error in [
            account.resume().await.unwrap_err(),
            account
                .with_token(Prompting::Never, async |_, _, _| Ok(()))
                .await
                .unwrap_err(),
            account.sign_out().await.unwrap_err(),
        ] {
            assert!(matches!(error, VaultAccountError::Store(_)), "{error:?}");
            assert_eq!(error.to_string(), failure().to_string());
        }
    }
}

#[tokio::test]
async fn a_helper_that_ends_before_a_word_fails_the_request() {
    let (account, _events) = account(Shelf::default());
    let asked = account.sign_in_token(token("hvs.new")).await;
    let Err(VaultAccountError::Client(error)) = asked else {
        panic!("{asked:?}");
    };
    // The second where this computer cannot lock a process in.
    assert!(
        matches!(
            error,
            VaultClientError::HelperEnded { .. } | VaultClientError::Process(_)
        ),
        "{error:?}"
    );
    assert!(account.lease().is_none());
}
