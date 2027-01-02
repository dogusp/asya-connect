//! The keeper without a window: conversations with a security key that say what the test wants, and the ends
//! of a vault that no disk can be made to give on every system. tests/vault.rs has real vaults.

use asya_connect_core::{KeptReason, KeyStep, OldCopy, OldVersion, SecurityKeyError};
use tokio::sync::oneshot;

use super::*;
use crate::view::vault::Lost;

const PROMPTLY: Duration = Duration::from_secs(20);

/// The test's side of a conversation.
struct Key {
    says: mpsc::UnboundedSender<Heard>,
    /// Ends when it was given up.
    cancelled: oneshot::Receiver<()>,
}

/// The keeper's side.
struct Scripted {
    heard: mpsc::UnboundedReceiver<Heard>,
    cancel: Mutex<Option<oneshot::Sender<()>>>,
}

fn scripted() -> (Key, Scripted) {
    let (says, heard) = mpsc::unbounded_channel();
    let (cancel, cancelled) = oneshot::channel();
    let scripted = Scripted {
        heard,
        cancel: Mutex::new(Some(cancel)),
    };
    (Key { says, cancelled }, scripted)
}

impl Conversation for Scripted {
    async fn next(&mut self) -> Option<Heard> {
        self.heard.recv().await
    }

    fn cancel(&self) {
        if let Some(cancel) = lock(&self.cancel).take() {
            let _ = cancel.send(());
        }
    }
}

impl Key {
    fn says(&self, heard: Heard) {
        assert!(self.says.send(heard).is_ok(), "nobody follows");
    }

    fn ends(&self, done: Result<Came, OwnVaultError>) {
        self.says(Heard::Done(done));
    }

    /// Asks for its PIN. What was given comes out of the channel, which says whether it came in time.
    fn asks_for_its_pin(&self) -> oneshot::Receiver<SecretString> {
        let (give, given) = oneshot::channel();
        let answer = Box::new(move |pin| give.send(pin).is_ok());
        self.says(Heard::Pin(KeyView::pin(Some("Made-up"), 8, None), answer));
        given
    }
}

struct Kept {
    keeper: Keeper,
    news: mpsc::UnboundedReceiver<News>,
    /// What the window's message said.
    told: Arc<Mutex<Vec<Loss>>>,
}

fn keep(folder: PathBuf) -> Kept {
    let told: Arc<Mutex<Vec<Loss>>> = Arc::default();
    let options = Options {
        context: None,
        folder: Some(folder),
        policy: LockPolicy::default(),
        on_loss: Box::new({
            let told = Arc::clone(&told);
            move |loss| lock(&told).push(loss.clone())
        }),
    };
    let keeper = Keeper::start(options, &Handle::current());
    let (sender, news) = mpsc::unbounded_channel();
    keeper.listen(Box::new(move |new| sender.send(new).is_ok()));
    Kept { keeper, news, told }
}

impl Kept {
    /// The next end: its number, what ended, and the kind, which is empty when it went.
    async fn ended(&mut self) -> (Request, Action, &'static str) {
        let ended = async {
            loop {
                if let News::Finished {
                    request,
                    action,
                    problem,
                } = self.news.recv().await.unwrap()
                {
                    return (request, action, problem.map_or("", |problem| problem.kind));
                }
            }
        };
        tokio::time::timeout(PROMPTLY, ended).await.unwrap()
    }

    async fn shows(&mut self, wanted: impl Fn(&VaultView) -> bool) -> VaultView {
        let shown = async {
            // It may be so already, and the news of it be read.
            let mut view = self.keeper.view();
            while !wanted(&view) {
                if let News::View(next) = self.news.recv().await.unwrap() {
                    view = *next;
                }
            }
            view
        };
        tokio::time::timeout(PROMPTLY, shown).await.unwrap()
    }

    /// What the next start finds, once `wanted` is there.
    async fn marks(&self, wanted: Option<Lost>) {
        let marker = self.keeper.0.marker.clone().unwrap();
        let marked = async {
            loop {
                let mark = marker.read().unwrap();
                if marker.loss(&mark).map(|loss| loss.lost) == wanted {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(PROMPTLY, marked).await.unwrap();
    }

    async fn hears(&self, event: OwnVaultEvent) {
        self.keeper.heard(self.keeper.vault().unwrap(), event).await;
    }
}

fn pin() -> SecretString {
    SecretString::from("1234")
}

fn full() -> OwnVaultFailure {
    OwnVaultFailure::Io {
        step: asya_connect_core::IoStep::WriteTemp,
        source: std::io::Error::other("no space left"),
    }
}

fn locked(unsaved: Option<OwnVaultFailure>, copy: Option<PathBuf>) -> OwnVaultEvent {
    OwnVaultEvent::Locked {
        reason: LockReason::Asked,
        unsaved,
        copy: copy.map(|path| OldCopy { path, size: 7 }),
        ways_in_differ: false,
        kept_backup: None,
        old_copies: OldCopies::default(),
        keyring_lost: false,
    }
}

fn backup(path: PathBuf) -> KeptBackup {
    KeptBackup {
        path,
        reason: KeptReason::Newer,
        is_new: true,
        exposed: None,
    }
}

#[tokio::test]
async fn a_pin_reaches_the_key_that_asked_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let (key, conversation) = scripted();
    let asked = kept.keeper.converse(Action::Open, || conversation);
    assert_eq!(kept.keeper.view().key, KeyView::begun());
    // It works, and does not ask yet.
    let early = kept.keeper.answer_pin(pin());
    assert_eq!(kept.ended().await, (early, Action::AnswerPin, "notAsked"));

    let given = key.asks_for_its_pin();
    let view = kept.shows(|view| view.key.stage == "pin").await;
    assert_eq!(view.key.calls_itself, "Made-up");
    let answered = kept.keeper.answer_pin(pin());
    assert_eq!(kept.ended().await, (answered, Action::AnswerPin, ""));
    assert!(given.await.is_ok());
    let again = kept.keeper.answer_pin(pin());
    assert_eq!(kept.ended().await, (again, Action::AnswerPin, "notAsked"));

    // The key gave up waiting at the same moment.
    drop(key.asks_for_its_pin());
    kept.shows(|view| view.key.stage == "pin").await;
    let late = kept.keeper.answer_pin(pin());
    assert_eq!(kept.ended().await, (late, Action::AnswerPin, "notAsked"));

    key.ends(Ok(Came::default()));
    assert_eq!(kept.ended().await, (asked, Action::Open, ""));
    let numbers = BTreeSet::from([asked, early, answered, again, late]);
    assert_eq!(numbers.len(), 5, "each has its own");
    assert!(numbers.iter().all(|number| *number > 0));
}

/// The step stays on the screen no longer than the conversation, and QML hears that it is gone.
#[tokio::test]
async fn nothing_says_touch_your_key_when_it_is_over() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let (key, conversation) = scripted();
    let asked = kept.keeper.converse(Action::AddKey, || conversation);
    key.says(Heard::Step(KeyView::step(&KeyStep::TouchToAdd)));
    kept.shows(|view| view.key.stage == "touchToAdd").await;
    key.ends(Err(SecurityKeyError::NotTouched.into()));
    let mut stages = Vec::new();
    let problem = loop {
        match kept.news.recv().await.unwrap() {
            News::View(view) => stages.push(view.key.stage),
            News::Finished {
                request, problem, ..
            } => {
                assert_eq!(request, asked);
                break problem.unwrap();
            }
        }
    };
    assert_eq!(problem.kind, "keyNotTouched");
    assert_eq!(stages.last(), Some(&""), "told before the end: {stages:?}");
    let view = kept.keeper.view();
    assert_eq!((view.key, view.running), (KeyView::default(), 0));
}

#[tokio::test]
async fn a_conversation_that_is_given_up_ends_as_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    // Without one there is nothing to end, and nothing is told.
    kept.keeper.cancel_key();
    let (key, conversation) = scripted();
    let asked = kept.keeper.converse(Action::Open, || conversation);
    kept.keeper.cancel_key();
    tokio::time::timeout(PROMPTLY, key.cancelled)
        .await
        .unwrap()
        .unwrap();
    key.says
        .send(Heard::Done(Err(OwnVaultError::Cancelled)))
        .ok()
        .unwrap();
    assert_eq!(kept.ended().await, (asked, Action::Open, "cancelled"));
}

/// The vault ends the older one with the same error as Cancel.
#[tokio::test]
async fn a_conversation_that_another_one_replaced_says_so_and_changes_nothing_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let (old, conversation) = scripted();
    let first = kept.keeper.converse(Action::Open, || conversation);
    let (new, conversation) = scripted();
    let second = kept.keeper.converse(Action::AddKey, || conversation);
    new.says(Heard::Step(KeyView::step(&KeyStep::TouchToAdd)));
    kept.shows(|view| view.key.stage == "touchToAdd").await;

    old.says(Heard::Step(KeyView::step(&KeyStep::PutIn)));
    old.ends(Err(OwnVaultError::Cancelled));
    assert_eq!(kept.ended().await, (first, Action::Open, "replaced"));
    let view = kept.keeper.view();
    assert_eq!((view.key.stage, view.running), ("touchToAdd", 1));

    // Still there to be answered.
    let given = new.asks_for_its_pin();
    kept.shows(|view| view.key.stage == "pin").await;
    kept.keeper.answer_pin(pin());
    assert_eq!(kept.ended().await.2, "");
    assert!(given.await.is_ok());
    new.ends(Ok(Came::default()));
    assert_eq!(kept.ended().await, (second, Action::AddKey, ""));
}

/// The password was typed while the key blinked.
#[tokio::test]
async fn a_key_that_was_not_needed_any_more_did_not_fail() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let (key, conversation) = scripted();
    let asked = kept.keeper.converse(Action::Open, || conversation);
    key.ends(Err(OwnVaultError::Cancelled));
    assert_eq!(kept.ended().await, (asked, Action::Open, "openedOtherwise"));
}

#[tokio::test]
async fn a_conversation_leaves_its_notices_and_what_the_old_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let (key, conversation) = scripted();
    let asked = kept.keeper.converse(Action::ResetPassword, || conversation);
    let older = vec![PathBuf::from("vault.asyc.kept-1")];
    key.ends(Ok(Came {
        notices: vec!["Made up.".to_owned()],
        still_open: Some(older.clone()),
        ..Came::default()
    }));
    assert_eq!(kept.ended().await, (asked, Action::ResetPassword, ""));
    let view = kept.keeper.view();
    assert_eq!(view.notices, ["Made up."]);
    assert_eq!(view.still_open, older);
    kept.keeper.keep_copies();
    assert!(kept.keeper.view().still_open.is_empty());
}

/// Nothing took the changes: neither the vault's file nor one beside it.
#[tokio::test]
async fn lost_changes_are_told_at_every_start_until_they_were_read() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("data");
    let mut first = keep(folder.clone());
    // What was there before is read first.
    first.shows(|view| view.state == VaultState::Missing).await;
    first.hears(locked(Some(full()), None)).await;
    let loss = first.keeper.view().loss.unwrap();
    assert_eq!(loss.lost, Lost::Certain);
    assert!(loss.words().contains("no space left"));
    assert_eq!(*lock(&first.told), [loss]);
    first.marks(Some(Lost::Certain)).await;

    for _ in 0..2 {
        let mut later = keep(folder.clone());
        let view = later.shows(|view| view.loss.is_some()).await;
        assert_eq!(view.loss.unwrap().lost, Lost::Certain);
        assert_eq!(lock(&later.told).len(), 1);
    }

    let mut read = keep(folder.clone());
    read.shows(|view| view.loss.is_some()).await;
    read.keeper.loss_read();
    read.shows(|view| view.loss.is_none()).await;
    read.marks(None).await;
    assert!(!folder.join(LOSS_FILE).exists());
}

#[tokio::test]
async fn a_lock_that_waits_for_a_change_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    kept.shows(|view| view.state == VaultState::Missing).await;
    kept.hears(OwnVaultEvent::Locking {
        reason: LockReason::Idle,
    })
    .await;
    // Looking at the file, which says nothing of it, does not end it.
    kept.keeper.clone().look().await;
    assert_eq!(kept.keeper.view().state, VaultState::Locking);
    kept.hears(OwnVaultEvent::Locked {
        reason: LockReason::Idle,
        unsaved: None,
        copy: None,
        ways_in_differ: false,
        kept_backup: None,
        old_copies: OldCopies::default(),
        keyring_lost: true,
    })
    .await;
    let view = kept.keeper.view();
    assert_eq!(view.locked, Some(LockReason::Idle));
    assert_eq!(view.notices, [KEYRING_LOST]);
    assert_eq!(view.loss, None);
    assert!(lock(&kept.told).is_empty());
}

/// Nobody saw how it ended, so nobody says that it went well, and nobody that it did not.
#[tokio::test]
async fn a_vault_that_did_not_close_in_time_is_marked_as_not_known() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    kept.shows(|view| view.state == VaultState::Missing).await;
    let end = tokio::time::Instant::now() + PROMPTLY;
    assert_eq!(kept.keeper.closed_too_late(end).await, None);
    assert_eq!(
        kept.keeper.view().loss.map(|loss| loss.lost),
        Some(Lost::NotKnown)
    );
    kept.marks(Some(Lost::NotKnown)).await;
}

/// Whoever is still there has to say it now.
#[tokio::test]
async fn what_cannot_be_written_down_is_returned() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("data");
    std::fs::write(&folder, b"a file where the folder would be").unwrap();
    let kept = keep(folder);
    let end = tokio::time::Instant::now() + PROMPTLY;
    let untold = kept.keeper.closed_too_late(end).await.unwrap();
    assert_eq!(untold.lost, Lost::NotKnown);

    // The same for a lock that came in time.
    kept.hears(locked(Some(full()), None)).await;
    let untold = kept.keeper.close(PROMPTLY).await.unwrap();
    assert_eq!(untold.lost, Lost::Certain);
}

/// Nobody was there to read it: it is told again until somebody did.
#[tokio::test]
async fn a_backup_that_was_moved_aside_while_closing_is_told_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("data");
    std::fs::create_dir(&folder).unwrap();
    let path = folder.join("vault.asyc.kept-1");
    std::fs::write(&path, b"made up").unwrap();
    let mut first = keep(folder.clone());
    first.shows(|view| view.state == VaultState::Missing).await;
    first
        .hears(OwnVaultEvent::Locked {
            reason: LockReason::Closing,
            unsaved: None,
            copy: None,
            ways_in_differ: false,
            kept_backup: Some(backup(path.clone())),
            old_copies: OldCopies::default(),
            keyring_lost: false,
        })
        .await;
    assert_eq!(first.keeper.view().loss, None);

    for _ in 0..2 {
        let mut later = keep(folder.clone());
        let view = later.shows(|view| !view.notices.is_empty()).await;
        assert_eq!(view.notices, [backup_of_last_time(&path)]);
        // Nothing was lost.
        assert_eq!(view.loss, None);
        assert!(lock(&later.told).is_empty());
    }

    let mut read = keep(folder.clone());
    read.shows(|view| !view.notices.is_empty()).await;
    read.keeper.dismiss_notices();
    let gone = async {
        while folder.join(LOSS_FILE).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(PROMPTLY, gone).await.unwrap();
}

/// The same file that was kept before, or one that came with a failure.
#[tokio::test]
async fn a_backup_is_remembered_once_and_only_when_it_is_new() {
    let dir = tempfile::tempdir().unwrap();
    let kept = keep(dir.path().join("data"));
    let path = PathBuf::from("vault.asyc.kept-1");
    let old = KeptBackup {
        is_new: false,
        ..backup(path.clone())
    };
    kept.hears(OwnVaultEvent::KeptBackup(old)).await;
    assert!(lock(&kept.keeper.0.shown).aside.is_empty());
    for _ in 0..2 {
        kept.hears(OwnVaultEvent::KeptBackup(backup(path.clone())))
            .await;
    }
    assert_eq!(lock(&kept.keeper.0.shown).aside, [path]);
}

#[tokio::test]
async fn a_lock_tells_which_older_versions_there_are_and_what_opens_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    kept.shows(|view| view.state == VaultState::Missing).await;
    let copy = OldCopy {
        path: PathBuf::from("vault.asyc.kept-9"),
        size: 7,
    };
    kept.hears(OwnVaultEvent::Locked {
        reason: LockReason::Asked,
        unsaved: Some(full()),
        copy: Some(copy.clone()),
        ways_in_differ: true,
        kept_backup: None,
        old_copies: OldCopies {
            kept: vec![OldVersion {
                copy: copy.clone(),
                opens_with: None,
            }],
            damaged: Vec::new(),
        },
        keyring_lost: false,
    })
    .await;
    let view = kept.shows(|view| !view.older.is_empty()).await;
    assert_eq!(view.older[0].path, copy.path);
    assert_eq!(view.older[0].since, Some(9));
    let loss = view.loss.unwrap();
    assert!(loss.words().contains("the password the vault had then"));
}

/// Nothing of an open vault, and nothing that was begun with it, is there when it is locked.
#[tokio::test]
async fn a_lock_takes_away_what_was_shown_of_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    kept.shows(|view| view.state == VaultState::Missing).await;
    let put = || {
        kept.keeper.alter(|shown| {
            shown.key = Some(SecretBytes::copy_from(b"made up"));
            shown.view.new_key = Some("id_made_up".to_owned());
            shown.view.removed = Some("web".to_owned());
            shown.view.replaced = 2;
            shown.view.export_to = Some(PathBuf::from("made-up"));
            shown.view.import_from = Some(PathBuf::from("made-up"));
        });
    };
    let empty = || {
        let shown = lock(&kept.keeper.0.shown);
        let view = &shown.view;
        shown.key.is_none()
            && view.new_key.is_none()
            && view.removed.is_none()
            && view.replaced == 0
            && view.export_to.is_none()
            && view.import_from.is_none()
    };
    put();
    assert!(!empty());
    kept.hears(OwnVaultEvent::Locking {
        reason: LockReason::Idle,
    })
    .await;
    assert!(empty());
    put();
    kept.hears(locked(None, None)).await;
    assert!(empty());
}

/// Who asks for something with a locked vault hears it before a dialog opens.
#[tokio::test]
async fn nothing_is_chosen_for_a_vault_that_is_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    kept.shows(|view| view.state == VaultState::Missing).await;
    let keeper = kept.keeper.clone();
    for (asked, action, kind) in [
        (
            keeper.choose_export_file(None, None),
            Action::ChooseExport,
            "locked",
        ),
        (
            keeper.choose_import_file(None, None),
            Action::ChooseImport,
            "locked",
        ),
        (
            keeper.choose_key_file(None, None),
            Action::TakeKey,
            "locked",
        ),
        (keeper.paste_key(&pin()), Action::TakeKey, "locked"),
        (keeper.read_export(pin()), Action::ReadExport, "noFile"),
        (keeper.import_credentials(), Action::Import, "noFile"),
        (
            keeper.export_credentials(pin(), pin(), None),
            Action::Export,
            "noFile",
        ),
        (
            keeper.export_credentials(pin(), pin(), Some(&[])),
            Action::Export,
            "nothingChosen",
        ),
        (
            keeper.export_credentials(pin(), pin(), Some(&["made up".to_owned()])),
            Action::Export,
            "noCredential",
        ),
        (
            keeper.remove_older(&[]),
            Action::RemoveCopies,
            "nothingChosen",
        ),
    ] {
        assert_eq!(kept.ended().await, (asked, action, kind));
    }
    assert!(!keeper.answer_import(0, "leave", ""));
}

/// Out of one vault and into it again, where one has changed meanwhile. The file is where the user chose it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_go_into_a_file_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut kept = keep(dir.path().join("data"));
    let keeper = kept.keeper.clone();
    let password = || SecretString::from("correct horse");
    let files = || SecretString::from("the file's own");
    keeper.create(password());
    assert_eq!(kept.ended().await.2, "");
    for name in ["db", "web"] {
        let secret = SecretString::from("made up");
        keeper.add_credential("password", name.to_owned(), "", String::new(), &secret, "");
        assert_eq!(kept.ended().await.2, "");
    }

    let to = dir.path().join("export");
    let chosen = || {
        keeper.while_open(|shown| {
            shown.view.export_to = Some(to.clone());
            shown.view.import_from = Some(to.clone());
        });
    };
    chosen();
    keeper.export_credentials(files(), files(), None);
    assert_eq!(kept.ended().await.2, "wrongPassword");
    // The file is still chosen for another try.
    assert!(keeper.view().export_to.is_some() && !to.exists());
    keeper.export_credentials(password(), files(), None);
    assert_eq!(kept.ended().await.2, "");
    let view = keeper.view();
    assert_eq!(view.export_to, None);
    assert!(
        view.notices
            .iter()
            .any(|words| words.starts_with("2 credentials exported"))
    );
    assert!(to.exists());

    // One is changed, the other deleted.
    let other = SecretString::from("another");
    keeper.replace_credential("web".to_owned(), "password", "operator", &other, "");
    assert_eq!(kept.ended().await.2, "");
    keeper.remove_credential("db".to_owned());
    assert_eq!(kept.ended().await.2, "");

    keeper.read_export(password());
    assert_eq!(kept.ended().await.2, "wrongExportPassword");
    keeper.read_export(files());
    assert_eq!(kept.ended().await.2, "");
    let rows = keeper.view().import.unwrap().rows();
    let told: Vec<_> = rows
        .iter()
        .map(|row| (row.name.as_str(), row.taken, row.take))
        .collect();
    assert_eq!(told, [("db", "no", "add"), ("web", "other", "add")]);

    assert!(keeper.answer_import(1, "replace", ""));
    keeper.import_credentials();
    assert_eq!(kept.ended().await.2, "");
    let view = keeper.view();
    assert_eq!(
        (view.import, view.import_from, view.replaced),
        (None, None, 1)
    );
    let users: Vec<_> = view
        .credentials
        .iter()
        .map(|info| (info.name.as_str(), info.user.as_deref()))
        .collect();
    assert_eq!(users, [("db", None), ("web", None)]);

    keeper.undo_import();
    assert_eq!(kept.ended().await.2, "");
    let view = keeper.view();
    assert_eq!(view.replaced, 0);
    assert_eq!(view.credentials[1].user.as_deref(), Some("operator"));
    assert_eq!(view.credentials.len(), 2, "what was added stays");
    keeper.undo_import();
    assert_eq!(kept.ended().await.2, "nothingToUndo");
}
