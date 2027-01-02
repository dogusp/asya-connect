//! The user's own vault as the program keeps it (`asya_connect::vault`): what the interface hears, and that
//! changes that are not in its file are told until that was read. The vaults are real files with made-up contents.

mod common;

#[cfg_attr(target_os = "linux", path = "vault/linux.rs")]
#[cfg_attr(not(target_os = "linux"), path = "vault/other.rs")]
mod sys;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asya_connect::vault::{Keeper, LOSS_FILE, News, Options, Request, VAULT_FILE};
use asya_connect::view::vault::{Action, Lost, Problem, VaultState, VaultView};
use asya_connect_core::{LockPolicy, LockReason, Secret, SecretBytes, SecretString};
use asya_connect_platform::PlatformContext;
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
        Ok(Self::with(Some(apart.context().await?), folder))
    }

    fn with(context: Option<PlatformContext>, folder: &Path) -> Self {
        let losses: Arc<Mutex<Vec<String>>> = Arc::default();
        let options = Options {
            context,
            folder: Some(folder.to_owned()),
            policy: LockPolicy::default(),
            on_loss: Box::new({
                let losses = Arc::clone(&losses);
                move |loss| losses.lock().expect("the losses").push(loss.words())
            }),
        };
        let keeper = Keeper::start(options, &Handle::current());
        let (sender, news) = mpsc::unbounded_channel();
        keeper.listen(Box::new(move |heard| sender.send(heard).is_ok()));
        Self {
            keeper,
            news,
            losses,
        }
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
    async fn ends(&mut self, wanted: (Request, Action)) -> AnyResult<Option<Problem>> {
        let ended = async {
            while let Some(news) = self.news.recv().await {
                if let News::Finished {
                    request,
                    action,
                    problem,
                } = news
                {
                    assert_eq!((request, action), wanted);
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
        let asked = self.keeper.create(pw(PASSWORD));
        assert_eq!(self.ends((asked, Action::Create)).await?, None);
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

    let asked = program.keeper.open_with_password(pw("wrong"));
    let problem = program
        .ends((asked, Action::Open))
        .await?
        .ok_or("it opened")?;
    assert_eq!(problem.kind, "wrongPassword");
    let asked = program.keeper.open_with_password(pw(PASSWORD));
    assert_eq!(program.ends((asked, Action::Open)).await?, None);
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
    let asked = program.keeper.open_with_password(pw(PASSWORD));
    let problem = program
        .ends((asked, Action::Open))
        .await?
        .ok_or("it opened")?;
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

/// What the user types and clicks counts, and only while they do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_that_is_used_stays_open() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    program.keeper.set_policy(LockPolicy {
        after: Some(Duration::from_secs(4)),
        with_session: true,
    });
    for _ in 0..30 {
        program.keeper.used();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(program.keeper.vault().is_some_and(|vault| vault.is_open()));
    program
        .shows(|view| view.locked == Some(LockReason::Idle))
        .await?;
    Ok(())
}

/// The user typed the password and the screen locked before the vault was open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_opens_behind_a_locked_screen() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    program.keeper.lock();
    program
        .shows(|view| view.state == VaultState::Locked)
        .await?;
    let asked = program.keeper.open_with_password(pw(PASSWORD));
    program.keeper.session_locked();
    let problem = program.ends((asked, Action::Open)).await?;
    assert_eq!(problem.ok_or("it opened")?.kind, "locked");
    assert!(program.keeper.vault().is_some_and(|vault| !vault.is_open()));
    assert_eq!(program.keeper.close(CLOSING).await, None);
    Ok(())
}

/// After the keyring or a security key opened it, nobody knows whether the user still has the password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_password_can_be_checked_while_the_vault_is_open() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    let asked = program.keeper.check_password(pw("wrong horse"));
    let problem = program.ends((asked, Action::CheckPassword)).await?;
    assert_eq!(problem.ok_or("it was taken")?.kind, "wrongPassword");
    let asked = program.keeper.check_password(pw(PASSWORD));
    assert_eq!(program.ends((asked, Action::CheckPassword)).await?, None);
    let details = program.keeper.view().details.ok_or("no details")?;
    assert!(details.password_confirmed);
    let asked = program.keeper.change_password(pw(PASSWORD), pw("short"));
    let problem = program.ends((asked, Action::ChangePassword)).await?;
    assert_eq!(problem.ok_or("it was taken")?.kind, "passwordTooShort");
    Ok(())
}

/// Something else wrote the vault's file: neither version is lost, and the user hears where theirs is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_that_the_file_does_not_take_are_kept_beside_it() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut first = Running::start(&apart, &folder).await?;
    first.create().await?;
    let file = folder.join(VAULT_FILE);
    first.spoil(&file).await?;
    let asked = first.keeper.save();
    let problem = first.ends((asked, Action::Save)).await?.ok_or("saved")?;
    assert_eq!(problem.kind, "notSaved");
    let view = first.keeper.view();
    let details = view.details.ok_or("no details")?;
    assert!(details.unsaved && details.changed_on_disk);
    assert_eq!(view.loss, None);
    // If the process is ended now, nobody sees what becomes of the change.
    let marked = std::fs::read_to_string(folder.join(LOSS_FILE))?;
    assert_eq!(marked, "not known\n");

    first.keeper.lock();
    let view = first.shows(|view| view.loss.is_some()).await?;
    let loss = view.loss.ok_or("nothing told")?;
    assert_eq!(loss.lost, Lost::Nothing);
    let copy = loss.copies.first().ok_or("no copy")?.clone();
    assert!(loss.words().contains(&copy.display().to_string()));
    assert_eq!(*first.losses.lock().expect("the losses"), [loss.words()]);
    assert_eq!(std::fs::read(&file)?, b"somebody else's");
    assert_eq!(first.keeper.close(CLOSING).await, None);

    // Nobody closed the message.
    let mut next = Running::start(&apart, &folder).await?;
    let view = next.shows(|view| view.loss.is_some()).await?;
    let told = view.loss.ok_or("nothing told")?;
    assert_eq!((told.lost, &told.copies), (Lost::Nothing, &loss.copies));
    next.keeper.loss_read();
    let gone = async {
        while folder.join(LOSS_FILE).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(PROMPTLY, gone).await?;

    // It is a vault of its own, with the change, and opens with the same password.
    let (_elsewhere, other) = place()?;
    let mut opened = Running::start(&apart, &other).await?;
    opened.create().await?;
    opened.keeper.lock();
    opened
        .shows(|view| view.state == VaultState::Locked)
        .await?;
    std::fs::remove_file(other.join(format!("{VAULT_FILE}.bak"))).or_else(|error| {
        // There is none before the second save.
        if error.kind() == std::io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(error)
        }
    })?;
    std::fs::copy(&copy, other.join(VAULT_FILE))?;
    let asked = opened.keeper.open_with_password(pw(PASSWORD));
    assert_eq!(opened.ends((asked, Action::Open)).await?, None);
    let vault = opened.keeper.vault().ok_or("no vault")?;
    let names: Vec<_> = vault.credentials().await?;
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].name, "web");
    Ok(())
}

/// There is no window any more that could tell it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_happens_while_closing_is_told_at_the_next_start() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut first = Running::start(&apart, &folder).await?;
    first.create().await?;
    first.spoil(&folder.join(VAULT_FILE)).await?;
    // It was written down before this returns, so nothing has to be said now.
    assert_eq!(first.keeper.close(CLOSING).await, None);
    assert!(folder.join(LOSS_FILE).exists());

    let mut next = Running::start(&apart, &folder).await?;
    let view = next.shows(|view| view.loss.is_some()).await?;
    let loss = view.loss.ok_or("nothing told")?;
    assert_eq!((loss.lost, loss.copies.len()), (Lost::Nothing, 1));
    assert_eq!(*next.losses.lock().expect("the losses"), [loss.words()]);
    Ok(())
}

/// The disk is slow and the system ends the process: nobody says that it went well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_that_has_no_time_to_close_says_that_nobody_knows() -> TestResult {
    let (apart, (_dir, folder)) = (Apart::start()?, place()?);
    let mut program = Running::start(&apart, &folder).await?;
    program.create().await?;
    let untold = program.keeper.close(Duration::ZERO).await;
    assert_eq!(untold.ok_or("nothing to say")?.lost, Lost::NotKnown);
    // The write goes on for as long as the process is there.
    let marked = async {
        while !folder.join(LOSS_FILE).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(PROMPTLY, marked).await?;
    Ok(())
}

/// A Linux without a session bus: the password opens the vault all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_credential_store_the_vault_works() -> TestResult {
    let (_dir, folder) = place()?;
    let mut program = Running::with(None, &folder);
    assert!(!program.keeper.view().credential_store);
    program.create().await?;
    program.keeper.lock();
    program
        .shows(|view| view.state == VaultState::Locked)
        .await?;
    let asked = program.keeper.open_with_password(pw(PASSWORD));
    assert_eq!(program.ends((asked, Action::Open)).await?, None);
    assert_eq!(program.keeper.close(CLOSING).await, None);
    Ok(())
}

/// The system names no home folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_folder_it_says_why() -> TestResult {
    let options = Options {
        context: None,
        folder: None,
        policy: LockPolicy::default(),
        on_loss: Box::new(|_| {}),
    };
    let keeper = Keeper::start(options, &Handle::current());
    let (sender, mut news) = mpsc::unbounded_channel();
    keeper.listen(Box::new(move |heard| sender.send(heard).is_ok()));
    assert_eq!(keeper.view().state, VaultState::Unavailable);
    let asked = keeper.create(pw(PASSWORD));
    keeper.used();
    keeper.session_locked();
    let ended = async {
        loop {
            if let Some(News::Finished {
                request, problem, ..
            }) = news.recv().await
            {
                assert_eq!(request, asked);
                return problem;
            }
        }
    };
    let problem = tokio::time::timeout(PROMPTLY, ended).await?.ok_or("made")?;
    assert_eq!(problem.kind, "unavailable");
    assert_eq!(keeper.close(CLOSING).await, None);
    Ok(())
}
