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
    /// Older ones that could not be removed.
    older: Mutex<Vec<String>>,
    /// How many more it has in a locked keyring.
    locked: usize,
    /// How reading ends for something more that it has.
    unreadable: Option<Failure>,
    /// What somebody else stores right after everything was read.
    newer: Mutex<Option<String>>,
    /// At which call it hangs.
    hangs_at: Option<&'static str>,
    /// How deleting ends.
    deleting: Option<Failure>,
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

impl Shelf {
    async fn hang(&self, call: &str) {
        if self.hangs_at == Some(call) {
            std::future::pending::<()>().await;
        }
    }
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
        self.hang("load_all").await;
        let mut tokens: Vec<KeptToken> = self.load(server, prompting).await?.into_iter().collect();
        for older in self.older.lock().unwrap().iter() {
            tokens.push(decode(older.as_bytes())?);
        }
        if let Some(newer) = self.newer.lock().unwrap().take() {
            let old = self.holds.lock().unwrap().replace(newer);
            self.older.lock().unwrap().extend(old);
        }
        Ok(KeptTokens {
            tokens,
            unreadable: self.unreadable.map(|failure| failure().into()),
            locked: self.locked,
        })
    }

    async fn store(
        &self,
        _server: &VaultServer,
        token: &VaultToken,
        origin: TokenOrigin,
    ) -> Result<(), TokenStoreError> {
        self.hang("store").await;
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
        self.hang("unlock").await;
        Ok(())
    }

    async fn delete(
        &self,
        _server: &VaultServer,
        tokens: &[&VaultToken],
        _unreadable: bool,
        _prompting: Prompting,
    ) -> Result<(), TokenStoreError> {
        self.hang("delete").await;
        if let Some(failure) = self.deleting {
            return Err(failure().into());
        }
        let stays = |text: &String| {
            let kept = decode(text.as_bytes()).unwrap();
            !tokens.iter().any(|token| token.is_same(&kept.token))
        };
        self.older.lock().unwrap().retain(stays);
        let mut holds = self.holds.lock().unwrap();
        *holds = holds.take().filter(stays);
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
    account.keep(fresh(account, TokenOrigin::Given)).await
}

/// A token that the server just gave, or the user.
fn fresh(account: &VaultAccount<Arc<Shelf>>, origin: TokenOrigin) -> Fresh<Arc<Shelf>> {
    let lease = TokenLease::new(Duration::ZERO, false, std::time::Instant::now());
    Fresh::new(Arc::clone(&account.inner), token("hvs.new"), origin, lease)
}

/// How many requests the account has made of its server, answered or not.
fn requests(account: &VaultAccount<Arc<Shelf>>) -> u64 {
    account.inner.client.next_id.load(Ordering::Relaxed)
}

/// Whether there is another request than the `before` ones: what runs in the background gets its turn.
async fn asks_again(account: &VaultAccount<Arc<Shelf>>, before: u64) -> bool {
    for _ in 0..50 {
        if requests(account) != before {
            return true;
        }
        tokio::task::yield_now().await;
    }
    false
}

/// Goes on with `step` as far as it gets without waiting, and cancels it there.
async fn cancelled_at_its_first_wait<T>(step: impl Future<Output = T>) {
    let mut step = pin!(step);
    let waits =
        std::future::poll_fn(|cx| std::task::Poll::Ready(step.as_mut().poll(cx).is_pending()));
    assert!(waits.await, "it did not wait");
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_cancelled_before_it_has_its_turn_revokes_its_token() {
    for (origin, revokes) in [(TokenOrigin::SignIn, true), (TokenOrigin::Given, false)] {
        let (account, _events) = account(Shelf::default());
        let before = requests(&account);
        // Another sign-in or sign-out is under way.
        let turn = account.turn.lock().await;
        cancelled_at_its_first_wait(account.keep(fresh(&account, origin))).await;
        drop(turn);
        assert!(account.inner.pending().is_empty());
        assert_eq!(asks_again(&account, before).await, revokes, "{origin:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_cancelled_while_the_old_renewal_ends_revokes_its_token() {
    for (origin, revokes) in [(TokenOrigin::SignIn, true), (TokenOrigin::Given, false)] {
        let (account, _events) = account(Shelf::default());
        let before = requests(&account);
        *account.renewal.lock().unwrap() = Some(tokio::spawn(std::future::pending()));
        cancelled_at_its_first_wait(account.keep(fresh(&account, origin))).await;
        assert!(account.inner.pending().is_empty());
        assert_eq!(asks_again(&account, before).await, revokes, "{origin:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_cancelled_at_the_store_is_settled_and_revoked() {
    for call in ["unlock", "load_all", "store"] {
        let (account, _events) = account(Shelf {
            hangs_at: Some(call),
            ..Shelf::default()
        });
        let before = requests(&account);
        cancelled_at_its_first_wait(account.keep(fresh(&account, TokenOrigin::SignIn))).await;
        // It may be in the store: that is found out first.
        assert_eq!(account.inner.pending().len(), 1, "{call}");
        assert_eq!(requests(&account), before, "{call}");
        tokio::time::sleep(RETRY_EVERY * 4).await;
        assert!(account.inner.pending().is_empty(), "{call}");
        assert!(asks_again(&account, before).await, "{call}");
    }
}

#[tokio::test]
async fn a_token_nobody_took_is_revoked() {
    let (account, _events) = account(Shelf::default());
    let before = requests(&account);
    drop(fresh(&account, TokenOrigin::SignIn));
    assert!(asks_again(&account, before).await);
}

#[tokio::test(start_paused = true)]
async fn an_older_token_that_stays_is_called_valid_unless_it_is_revoked() {
    for (old, origin, valid) in [
        ("hvs.old sign-in", TokenOrigin::SignIn, false),
        ("hvs.old", TokenOrigin::SignIn, true),
        ("hvs.old sign-in", TokenOrigin::Given, true),
        ("hvs.old", TokenOrigin::Given, true),
    ] {
        let (account, mut events) = account(Shelf {
            holds: Mutex::new(Some(old.to_owned())),
            storing: Some(old_remains),
            keeps: true,
            ..Shelf::default()
        });
        let before = requests(&account);
        account.keep(fresh(&account, origin)).await.unwrap();
        let Some(AccountEvent::OldTokenRemains { may_be_valid, .. }) = events.recv().await else {
            panic!("nothing was told of {old}");
        };
        assert_eq!(may_be_valid, valid, "{old} {origin:?}");
        // Only what is called dead is revoked.
        assert_eq!(
            asks_again(&account, before).await,
            !valid,
            "{old} {origin:?}"
        );
    }
    // Nobody knows what is there.
    let (account, mut events) = account(Shelf {
        reading: Some(|| SecretStoreError::Locked),
        storing: Some(old_remains),
        keeps: true,
        ..Shelf::default()
    });
    let signed_in = account.keep(fresh(&account, TokenOrigin::SignIn));
    signed_in.await.unwrap();
    assert!(matches!(
        events.recv().await,
        Some(AccountEvent::OldTokenRemains {
            may_be_valid: true,
            ..
        })
    ));
}

/// What a start does once the kept token works.
#[tokio::test(start_paused = true)]
async fn a_start_removes_older_tokens_that_remained() {
    for (current, older, revokes) in [
        ("hvs.new sign-in", "hvs.old sign-in", true),
        ("hvs.new sign-in", "hvs.old", false),
        // It may have been made with the old one.
        ("hvs.new", "hvs.old sign-in", false),
    ] {
        let (account, mut events) = account(Shelf {
            holds: Mutex::new(Some(current.to_owned())),
            older: Mutex::new(vec![older.to_owned()]),
            ..Shelf::default()
        });
        let before = requests(&account);
        let kept = decode(current.as_bytes()).unwrap();
        account.inner.clear_older(&kept).await;
        let shelf = &account.inner.store;
        assert!(shelf.older.lock().unwrap().is_empty());
        assert_eq!(shelf.holds.lock().unwrap().as_deref(), Some(current));
        assert_eq!(asks_again(&account, before).await, revokes, "{current}");
        assert!(events.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_that_cannot_remove_an_older_token_tells_it() {
    for (older, valid) in [("hvs.old sign-in", false), ("hvs.old", true)] {
        let (account, mut events) = account(Shelf {
            holds: Mutex::new(Some("hvs.new sign-in".to_owned())),
            older: Mutex::new(vec![older.to_owned()]),
            deleting: Some(failed),
            ..Shelf::default()
        });
        let kept = decode(b"hvs.new sign-in").unwrap();
        account.inner.clear_older(&kept).await;
        let Ok(AccountEvent::OldTokenRemains { may_be_valid, .. }) = events.try_recv() else {
            panic!("nothing was told of {older}");
        };
        assert_eq!(may_be_valid, valid, "{older}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_touches_nothing_when_somebody_else_signed_in_since() {
    let (account, _events) = account(Shelf {
        holds: Mutex::new(Some("hvs.newest sign-in".to_owned())),
        older: Mutex::new(vec!["hvs.new sign-in".to_owned()]),
        ..Shelf::default()
    });
    let before = requests(&account);
    let kept = decode(b"hvs.new sign-in").unwrap();
    account.inner.clear_older(&kept).await;
    assert_eq!(account.inner.store.older.lock().unwrap().len(), 1);
    assert!(account.inner.store.holds.lock().unwrap().is_some());
    assert!(!asks_again(&account, before).await);
}

#[tokio::test(start_paused = true)]
async fn a_start_touches_nothing_when_somebody_else_signs_in_before_it_deletes() {
    let (account, mut events) = account(Shelf {
        holds: Mutex::new(Some("hvs.new sign-in".to_owned())),
        older: Mutex::new(vec!["hvs.old sign-in".to_owned()]),
        newer: Mutex::new(Some("hvs.newest sign-in".to_owned())),
        ..Shelf::default()
    });
    let before = requests(&account);
    let kept = decode(b"hvs.new sign-in").unwrap();
    account.inner.clear_older(&kept).await;
    assert_eq!(account.inner.store.older.lock().unwrap().len(), 2);
    assert_eq!(
        account.inner.store.holds.lock().unwrap().as_deref(),
        Some("hvs.newest sign-in")
    );
    assert!(!asks_again(&account, before).await);
    assert!(events.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn what_a_start_cannot_see_is_called_valid() {
    for (locked, unreadable) in [
        (1, None),
        (0, Some((|| SecretStoreError::Damaged) as Failure)),
    ] {
        let (account, mut events) = account(Shelf {
            holds: Mutex::new(Some("hvs.new sign-in".to_owned())),
            older: Mutex::new(vec!["hvs.old sign-in".to_owned()]),
            locked,
            unreadable,
            deleting: Some(failed),
            ..Shelf::default()
        });
        let kept = decode(b"hvs.new sign-in").unwrap();
        account.inner.clear_older(&kept).await;
        assert!(
            matches!(
                events.try_recv(),
                Ok(AccountEvent::OldTokenRemains {
                    may_be_valid: true,
                    ..
                })
            ),
            "{locked}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_cancelled_while_it_deletes_leaves_no_token_that_works() {
    for (older, revokes) in [("hvs.old sign-in", true), ("hvs.old", false)] {
        let (account, _events) = account(Shelf {
            holds: Mutex::new(Some("hvs.new sign-in".to_owned())),
            older: Mutex::new(vec![older.to_owned()]),
            hangs_at: Some("delete"),
            ..Shelf::default()
        });
        let before = requests(&account);
        let kept = decode(b"hvs.new sign-in").unwrap();
        cancelled_at_its_first_wait(account.inner.clear_older(&kept)).await;
        assert_eq!(asks_again(&account, before).await, revokes, "{older}");
    }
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
            may_be_valid: true,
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
