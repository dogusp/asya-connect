//! The user's own vault as the program keeps it (`asya_connect::vault`): what the interface hears, and that
//! lost changes are told until they were read. The vaults are real files with made-up contents.

mod common;

#[cfg_attr(target_os = "linux", path = "vault/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "vault/other.rs")]
mod sys;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asya_connect::vault::{Keeper, LOSS_FILE, News, Options, VAULT_FILE};
use asya_connect::view::vault::{Action, Problem, VaultState, VaultView};
use asya_connect_core::{LockPolicy, LockReason, Secret, SecretBytes, SecretString};
use common::TestResult;
use sys::Apart;
use tokio::runtime::Handle;
use tokio::sync::mpsc;

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Opening derives a key from the password at its real cost.
const PROMPTLY: Duration = Duration::from_secs(60);
const CLOSING: Duration = Duration::from_secs(10);
const PASSWORD: &str = "correct horse";

/// A program's vault, and what its interface hears.
struct Running {
    keeper: Keeper,
    news: mpsc::UnboundedReceiver<News>,
    /// What the window's message said of losses.
    losses: Arc<Mutex<Vec<String>>>,
}

fn pw(text: &str) -> SecretString {
    SecretString::from(text)
}

impl Running {
    async fn start(apart: &Apart, folder: &Path) -> AnyResult<Self> {
        let losses: Arc<Mutex<Vec<String>>> = Arc::default();
        let options = Options {
            context: Some(apart.context().await?),
            folder: Some(folder.to_owned()),
            policy: LockPolicy::default(),
            on_loss: Box::new({
                let losses = Arc::clone(&losses);
                move |loss| losses.lock().expect("the losses").push(loss.text.clone())
            }),
        };
        let keeper = Keeper::start(options, &Handle::current());
        let (sender, news) = mpsc::unbounded_channel();
        keeper.listen(Box::new(move |heard| sender.send(heard).is_ok()));
        Ok(Self {
            keeper,
            news,
            losses,
        })
    }

    /// Waits for a view that is as `wanted` says.
    async fn shows(&mut self, wanted: impl Fn(&VaultView) -> bool) -> AnyResult<VaultView> {
        let found = async {
            while let Some(news) = self.news.recv().await {
                if let News::View(view) = news
                    && wanted(&view)
                {
                    return Some(*view);
                }
            }
            None
        };
        let found = tokio::time::timeout(PROMPTLY, found).await;
        found
            .map_err(|_| format!("never shown; it is {:?}", self.keeper.view()))?
            .ok_or_else(|| "the news ended".into())
    }

    /// Waits for the end of what was asked for.
    async fn ends(&mut self, wanted: Action) -> AnyResult<Option<Problem>> {
        let ended = async {
            while let Some(news) = self.news.recv().await {
                if let News::Finished { action, problem } = news {
                    assert_eq!(action, wanted);
                    return Some(problem);
                }
            }
            None
        };
        let ended = tokio::time::timeout(PROMPTLY, ended).await?;
        ended.ok_or_else(|| "the news ended".into())
    }

    /// Makes the vault, which is open then.
    async fn create(&mut self) -> TestResult {
        self.shows(|view| view.state == VaultState::Missing).await?;
        self.keeper.create(pw(PASSWORD));
        assert_eq!(self.ends(Action::Create).await?, None);
        assert_eq!(self.keeper.view().state, VaultState::Open);
        Ok(())
    }

    /// Changes the vault after something else has written over its file, so that it cannot be saved.
    async fn spoil(&self, file: &Path) -> TestResult {
        std::fs::write(file, b"somebody else's")?;
        let vault = self.keeper.vault().ok_or("no vault")?;
        let secret = Secret::Password {
            user: None,
            password: SecretBytes::copy_from(b"made up"),
        };
        let added = vault.add("web".to_owned(), secret, String::new()).await;
        assert!(added.is_err());
        Ok(())
    }
}

fn place() -> AnyResult<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::tempdir()?;
    let folder = dir.path().join("data");
    Ok((dir, folder))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_is_made_locked_and_opened_and_the_interface_hears_it() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    let view = program.keeper.view();
    assert!(!view.details.ok_or("no details")?.unsaved);

    // The screen is locked.
    program.keeper.session_locked();
    let view = program
        .shows(|view| view.state == VaultState::Locked && view.ways.is_some())
        .await?;
    assert_eq!(view.locked, Some(LockReason::Session));
    assert_eq!(view.details, None);

    program.keeper.open_with_password(pw("wrong"));
    let problem = program.ends(Action::Open).await?.ok_or("it opened")?;
    assert_eq!(problem.kind, "wrongPassword");
    program.keeper.open_with_password(pw(PASSWORD));
    assert_eq!(program.ends(Action::Open).await?, None);
    assert_eq!(program.keeper.view().locked, None);

    // Nobody does anything.
    program.keeper.set_policy(LockPolicy {
        after: Some(Duration::from_millis(100)),
        with_session: true,
    });
    program
        .shows(|view| view.locked == Some(LockReason::Idle))
        .await?;

    assert_eq!(program.keeper.close(CLOSING).await, None);
    program.keeper.open_with_password(pw(PASSWORD));
    let problem = program.ends(Action::Open).await?.ok_or("it opened")?;
    assert_eq!(problem.kind, "closing");
    assert!(!folder.join(LOSS_FILE).exists());
    Ok(())
}

/// The settings say that the screen has nothing to do with the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_that_does_not_lock_with_the_screen_stays_open() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    program.keeper.set_policy(LockPolicy {
        after: None,
        with_session: false,
    });
    program.keeper.session_locked();
    assert!(program.keeper.vault().is_some_and(|vault| vault.is_open()));
    assert_eq!(program.keeper.close(CLOSING).await, None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_changes_are_told_at_every_start_until_they_were_read() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut first = Running::start(&apart, &folder).await?;
    first.create().await?;
    first.spoil(&folder.join(VAULT_FILE)).await?;
    first.keeper.lock();
    let view = first.shows(|view| view.loss.is_some()).await?;
    let loss = view.loss.ok_or("no loss")?;
    assert!(loss.certain);
    assert!(loss.text.contains("changed by something else"), "{loss:?}");
    assert_eq!(*first.losses.lock().expect("the losses"), [loss.text]);
    assert_eq!(first.keeper.close(CLOSING).await, None);

    // Nobody closed the message.
    for _ in 0..2 {
        let mut later = Running::start(&apart, &folder).await?;
        let view = later.shows(|view| view.loss.is_some()).await?;
        assert!(view.loss.is_some_and(|loss| loss.certain));
        assert_eq!(later.losses.lock().expect("the losses").len(), 1);
    }

    let mut read = Running::start(&apart, &folder).await?;
    read.shows(|view| view.loss.is_some()).await?;
    read.keeper.loss_read();
    read.shows(|view| view.loss.is_none()).await?;
    let gone = async {
        while folder.join(LOSS_FILE).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(PROMPTLY, gone).await?;
    Ok(())
}

/// There is no window any more that could tell it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_lost_while_closing_is_told_at_the_next_start() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut first = Running::start(&apart, &folder).await?;
    first.create().await?;
    first.spoil(&folder.join(VAULT_FILE)).await?;
    // It was written down before this returns, so nothing has to be said now.
    assert_eq!(first.keeper.close(CLOSING).await, None);
    assert!(folder.join(LOSS_FILE).exists());

    let mut next = Running::start(&apart, &folder).await?;
    let view = next.shows(|view| view.loss.is_some()).await?;
    assert!(view.loss.is_some_and(|loss| loss.certain));
    Ok(())
}

/// A Linux without a session bus.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_credential_store_to_ask_it_says_why() -> TestResult {
    let (_dir, folder) = place()?;
    let options = Options {
        context: None,
        folder: Some(folder.clone()),
        policy: LockPolicy::default(),
        on_loss: Box::new(|_| {}),
    };
    let keeper = Keeper::start(options, &Handle::current());
    let (sender, mut news) = mpsc::unbounded_channel();
    keeper.listen(Box::new(move |heard| sender.send(heard).is_ok()));
    assert_eq!(keeper.view().state, VaultState::Unavailable);
    keeper.create(pw(PASSWORD));
    keeper.used();
    keeper.session_locked();
    let ended = async {
        loop {
            if let Some(News::Finished { problem, .. }) = news.recv().await {
                return problem;
            }
        }
    };
    let problem = tokio::time::timeout(PROMPTLY, ended).await?.ok_or("made")?;
    assert_eq!(problem.kind, "unavailable");
    assert_eq!(keeper.close(CLOSING).await, None);
    assert!(!folder.exists());
    Ok(())
}
