//! The user's settings (`asya_connect_settings`) in the running Asya Connect: read in the background at
//! the start, looked at again every few seconds and when the window comes to the front, and given to
//! whoever follows them. Nothing here runs on Qt's thread, as it waits for the disk.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use asya_connect_core::LockPolicy;
use asya_connect_fs::Folders;
use asya_connect_settings::{
    Loaded, MAX_PROBLEMS, SETTINGS_FILE, Settings, SettingsError, SettingsStore, Unusable,
};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};

use crate::view::message::isolate;

/// How often a change by an editor or another Asya Connect is looked for.
pub const LOOK_EVERY: Duration = Duration::from_secs(3);

/// The settings of this process. Clones are the same.
#[derive(Clone)]
pub struct Preferences(Arc<Inner>);

struct Inner {
    store: OnceLock<Arc<SettingsStore>>,
    /// What was read last; `None` until the first read, and when there is no place for settings.
    loaded: watch::Sender<Option<Loaded>>,
    look: Notify,
}

impl Preferences {
    /// Reads the settings in `folders`, and follows them every `every` until `runtime` ends.
    #[must_use]
    pub fn start(folders: Option<Folders>, every: Duration, runtime: &Handle) -> Self {
        let preferences = Self::unread();
        if let Some(folders) = folders {
            let looks = move |known| look(known, &folders);
            runtime.spawn(follow(preferences.clone(), looks, every));
        } else {
            tracing::warn!("there is no folder for settings; the defaults hold");
        }
        preferences
    }

    fn unread() -> Self {
        Self(Arc::new(Inner {
            store: OnceLock::new(),
            loaded: watch::Sender::new(None),
            look: Notify::new(),
        }))
    }

    /// The settings as they are from now on, each time anything is different. `None` while they were not
    /// read: what is careful by default then holds. While they cannot be looked at any more, they are those
    /// known before and [`Loaded::unusable`] says why, as for a file that cannot be used.
    #[must_use]
    pub fn changes(&self) -> watch::Receiver<Option<Loaded>> {
        self.0.loaded.subscribe()
    }

    /// The store, to change a setting on a blocking thread; `None` while it is not open.
    /// [`look_again`](Self::look_again) after a change tells everybody of it at once.
    #[must_use]
    pub fn store(&self) -> Option<Arc<SettingsStore>> {
        self.0.store.get().cloned()
    }

    /// The window came to the front, or something was changed: look now. Returns at once.
    pub fn look_again(&self) {
        self.0.look.notify_one();
    }
}

/// What a look gives: the store, and the settings as they are.
type Looked = Result<(Arc<SettingsStore>, Loaded), SettingsError>;

async fn follow<L>(preferences: Preferences, looks: L, every: Duration)
where
    L: Fn(Option<Arc<SettingsStore>>) -> Looked + Clone + Send + 'static,
{
    let inner = preferences.0;
    loop {
        let (known, looks) = (inner.store.get().cloned(), looks.clone());
        let why = match tokio::task::spawn_blocking(move || looks(known)).await {
            Ok(Ok((store, loaded))) => {
                let _ = inner.store.set(store);
                tell(&inner.loaded, loaded);
                None
            }
            Ok(Err(error)) => Some(error.to_string()),
            // The runtime ends.
            Err(error) if error.is_cancelled() => return,
            // A mistake of ours in one look does not end the following: the next one may go.
            Err(_) => Some("a look at them failed inside Asya Connect".to_owned()),
        };
        if let Some(why) = why {
            let loaded = not_readable(inner.loaded.borrow().clone(), why);
            // Once for each time it begins: this comes again every few seconds.
            if tell(&inner.loaded, loaded) {
                tracing::warn!("the settings can't be looked at; what is careful holds");
            }
        }
        tokio::select! {
            () = inner.look.notified() => {}
            () = tokio::time::sleep(every) => {}
        }
    }
}

/// Gives `loaded` to everybody if it is different; whether it was.
fn tell(now: &watch::Sender<Option<Loaded>>, loaded: Loaded) -> bool {
    now.send_if_modified(|now| {
        let different = now.as_ref().is_none_or(|now| is_other(now, &loaded));
        if different {
            *now = Some(loaded);
        }
        different
    })
}

/// What holds while the settings cannot be looked at: what was known, as after a file that cannot be used.
fn not_readable(known: Option<Loaded>, why: String) -> Loaded {
    let known = known.unwrap_or_default();
    Loaded {
        settings: Arc::new(Settings {
            credentials_unknown: true,
            ..Settings::clone(&known.settings)
        }),
        unusable: Some(Unusable::Unreadable(why)),
        ..known
    }
}

/// Opens the store the first time, and looks again the others.
fn look(known: Option<Arc<SettingsStore>>, folders: &Folders) -> Looked {
    let store = match known {
        Some(store) => {
            store.look_again()?;
            store
        }
        None => Arc::new(SettingsStore::open(folders)?),
    };
    let loaded = store.current();
    Ok((store, loaded))
}

fn is_other(one: &Loaded, other: &Loaded) -> bool {
    one.settings != other.settings
        || one.problems != other.problems
        || one.unusable != other.unusable
}

/// When the vault locks by itself. While the file cannot be used, what it says is not known: then the
/// careful default holds, or what was read before where that is more careful still.
#[must_use]
pub fn lock_policy(loaded: Option<&Loaded>) -> LockPolicy {
    let careful = LockPolicy::default();
    let Some(loaded) = loaded else {
        return careful;
    };
    let security = &loaded.settings.security;
    let said = LockPolicy {
        after: security.lock_after.duration(),
        with_session: security.lock_with_screen,
    };
    if loaded.unusable.is_none() {
        return said;
    }
    LockPolicy {
        after: match (said.after, careful.after) {
            (Some(said), Some(careful)) => Some(said.min(careful)),
            (said, careful) => said.or(careful),
        },
        with_session: true,
    }
}

/// The settings file in `folders`, as the user is told of it.
#[must_use]
pub fn file(folders: &Folders) -> PathBuf {
    folders.settings.join(SETTINGS_FILE)
}

/// What is wrong with the settings, told once each time it is something else.
#[derive(Debug)]
pub struct Troubles {
    file: PathBuf,
    /// Why the whole file is not used, in words.
    unusable: Option<String>,
    /// Which settings are not used and why. Not their lines: a line that is added above changes those.
    problems: BTreeSet<(String, String)>,
}

impl Troubles {
    /// Nothing was told of `file` yet.
    #[must_use]
    pub fn new(file: PathBuf) -> Self {
        Self {
            file,
            unusable: None,
            problems: BTreeSet::new(),
        }
    }

    /// What to tell the user now that the settings are `loaded`, if anything. Single settings are logged
    /// too, by name and without what they were set to.
    pub fn news(&mut self, loaded: &Loaded) -> Option<String> {
        let unusable = unusable_words(loaded);
        let is_new = unusable.is_some() && unusable != self.unusable;
        self.unusable = unusable;
        if self.unusable.is_some() {
            // Its single settings are those of the file before; they are looked at when it is mended.
            return self.unusable.clone().filter(|_| is_new);
        }
        let problems: BTreeSet<_> = loaded
            .problems
            .iter()
            .map(|problem| (problem.key.clone(), problem.kind.to_string()))
            .collect();
        if problems == self.problems {
            return None;
        }
        self.problems = problems;
        for problem in loaded.problems.iter() {
            tracing::warn!("a setting is not used: {problem}");
        }
        problem_words(loaded.problems.len(), &self.file)
    }
}

/// What the user is told of `count` single settings in `file`. The list ends at [`MAX_PROBLEMS`], and then
/// there can be more.
fn problem_words(count: usize, file: &Path) -> Option<String> {
    let what = match count {
        0 => return None,
        1 => "1 setting can't be read and isn't used".to_owned(),
        many if many >= MAX_PROBLEMS => {
            format!("At least {many} settings can't be read and aren't used")
        }
        many => format!("{many} settings can't be read and aren't used"),
    };
    let file = isolate(&file.display().to_string());
    Some(format!("{what}. Look at {file}."))
}

/// What the user is told when the whole file cannot be used.
fn unusable_words(loaded: &Loaded) -> Option<String> {
    loaded.unusable.as_ref().map(|why| {
        format!(
            "{why} Until the file is mended, Asya Connect goes on with the settings it knew, or with \
             its defaults, and changes none."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROMPTLY: Duration = Duration::from_secs(10);

    fn minutes(minutes: u64) -> Option<Duration> {
        Some(Duration::from_secs(minutes * 60))
    }

    /// Reads `text` as the settings of a user who has only these.
    fn read(text: &str) -> Loaded {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        std::fs::create_dir_all(&folders.settings).unwrap();
        std::fs::write(folders.settings.join(SETTINGS_FILE), text).unwrap();
        SettingsStore::open(&folders).unwrap().current()
    }

    #[test]
    fn the_vault_locks_as_the_user_set_it() {
        assert_eq!(lock_policy(None), LockPolicy::default());
        let set =
            read("format = 1\n[security]\nlock_after = \"never\"\nlock_with_screen = false\n");
        assert!(set.unusable.is_none());
        assert_eq!(
            lock_policy(Some(&set)),
            LockPolicy {
                after: None,
                with_session: false
            }
        );
    }

    /// The defaults here and those of the vault are the same.
    #[test]
    fn a_file_without_settings_is_the_default() {
        assert_eq!(
            lock_policy(Some(&read("format = 1\n"))),
            LockPolicy::default()
        );
    }

    #[test]
    fn a_damaged_file_never_makes_the_vault_stay_open_longer() {
        let damaged = read("format = 1\n[security\nlock_after = \"never\"\n");
        assert!(damaged.unusable.is_some());
        assert_eq!(lock_policy(Some(&damaged)), LockPolicy::default());
        assert!(unusable_words(&damaged).is_some());

        // Damaged while it was in use: what was read before stays only where it is more careful.
        for (before, after) in [
            ("\"never\"", minutes(15)),
            ("60", minutes(15)),
            ("5", minutes(5)),
        ] {
            let text = format!("[security]\nlock_after = {before}\nlock_with_screen = false\n");
            let loaded = Loaded {
                unusable: damaged.unusable.clone(),
                ..read(&text)
            };
            let policy = lock_policy(Some(&loaded));
            assert_eq!(policy.after, after, "{before}");
            assert!(policy.with_session);
        }
    }

    #[test]
    fn settings_that_are_not_used_are_told_once_until_they_are_others() {
        let mut troubles = Troubles::new(PathBuf::from("/settings.toml"));
        assert_eq!(troubles.news(&read("")), None);

        let one = "[security]\nlock_after = \"made up\"\n";
        let words = troubles.news(&read(one)).unwrap();
        assert!(words.starts_with("1 setting can't be read and isn't used."));
        assert!(words.contains("/settings.toml"), "{words}");
        assert!(!words.contains("made up"), "{words}");
        // On another line, and with another wrong value of the same kind.
        for same in [
            one.to_owned(),
            format!("# mine\n{one}").replace("made up", "other"),
        ] {
            assert_eq!(troubles.news(&read(&same)), None, "{same}");
        }

        let two = format!("{one}lock_with_screen = 7\n");
        let words = troubles.news(&read(&two)).unwrap();
        assert!(words.starts_with("2 settings can't be read and aren't used."));

        // Nothing of the single ones is known while the whole file is not used.
        let damaged = read("[security\n");
        assert!(troubles.news(&damaged).is_some());
        assert_eq!(troubles.news(&damaged), None);
        assert_eq!(troubles.news(&read(&two)), None);

        // Mended, and broken again.
        assert_eq!(troubles.news(&read("")), None);
        assert!(troubles.news(&read(&two)).is_some());
    }

    #[test]
    fn a_full_list_of_problems_says_that_there_can_be_more() {
        let words = |count| problem_words(count, Path::new("/settings.toml")).unwrap();
        assert!(words(MAX_PROBLEMS - 1).starts_with("63 settings can't"));
        assert!(words(MAX_PROBLEMS).starts_with("At least 64 settings can't be read"));
    }

    /// Settings that can't be read any more while the program runs are as good as damaged ones; so is a
    /// mistake of ours in reading them, and neither ends the following.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn settings_that_stop_being_readable_make_the_vault_careful() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Disk {
            Gone,
            Well,
            Mistake,
        }
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        std::fs::create_dir_all(&folders.settings).unwrap();
        let text = "[security]\nlock_after = \"never\"\nlock_with_screen = false\n";
        std::fs::write(folders.settings.join(SETTINGS_FILE), text).unwrap();
        let disk = Arc::new(std::sync::Mutex::new(Disk::Gone));
        let looks = {
            let disk = Arc::clone(&disk);
            move |known| {
                let disk = *disk.lock().unwrap();
                match disk {
                    Disk::Gone => Err(SettingsError::NoLocation),
                    Disk::Well => look(known, &folders),
                    Disk::Mistake => panic!("made up"),
                }
            }
        };
        let preferences = Preferences::unread();
        let mut changes = preferences.changes();
        let hour = Duration::from_secs(3600);
        let following = tokio::spawn(follow(preferences.clone(), looks, hour));
        let mut troubles = Troubles::new(PathBuf::from("/settings.toml"));
        for (now, told) in [
            // Also when they could not be read once.
            (Disk::Gone, true),
            (Disk::Well, false),
            (Disk::Gone, true),
            (Disk::Well, false),
            (Disk::Mistake, true),
            (Disk::Well, false),
        ] {
            *disk.lock().unwrap() = now;
            preferences.look_again();
            let wanted = |loaded: &Option<Loaded>| {
                loaded
                    .as_ref()
                    .is_some_and(|loaded| loaded.unusable.is_none() == (now == Disk::Well))
            };
            let found = tokio::time::timeout(PROMPTLY, changes.wait_for(wanted)).await;
            let loaded = found.expect("in time").unwrap().clone().unwrap();
            let policy = lock_policy(Some(&loaded));
            if now == Disk::Well {
                assert_eq!((policy.after, policy.with_session), (None, false));
            } else {
                assert_eq!(policy, LockPolicy::default(), "{now:?}");
                assert!(loaded.settings.credentials_unknown);
            }
            assert_eq!(troubles.news(&loaded).is_some(), told, "{now:?}");
            // The same again is no news.
            assert_eq!(troubles.news(&loaded), None);
        }
        following.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_change_by_an_editor_is_noticed() {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        // Only when asked, so that the test does not rest on the time.
        let hour = Duration::from_secs(3600);
        let preferences = Preferences::start(Some(folders.clone()), hour, &Handle::current());
        let mut changes = preferences.changes();
        let mut policy_is = async |after: Option<Duration>| {
            let wanted = |loaded: &Option<Loaded>| {
                loaded.is_some() && lock_policy(loaded.as_ref()).after == after
            };
            let found = tokio::time::timeout(PROMPTLY, changes.wait_for(wanted)).await;
            assert!(found.is_ok_and(|found| found.is_ok()), "{after:?}");
        };
        policy_is(minutes(15)).await;
        assert!(preferences.store().is_some());
        let file = folders.settings.join(SETTINGS_FILE);
        std::fs::write(&file, "[security]\nlock_after = 5\n").unwrap();
        preferences.look_again();
        policy_is(minutes(5)).await;
    }
}
