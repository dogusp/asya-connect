//! `settings.toml` on the disk: read, looked at again, and written one change at a time.
//!
//! - **Several writers.** A lock file keeps two Asya Connects apart. Under it the file is read again,
//!   the change is made to what it says *then*, and only the keys that differ are written. An editor
//!   knows nothing of the lock: the file is looked at once more just before it is replaced, and the
//!   change made anew when it is another one. What an editor saves in the moment between that look and
//!   the replacement is lost; no system offers a replacement that would notice.
//! - **A file that cannot be used** (not TOML, not text, a newer format, a link) is left as it is and
//!   nothing is written. What was read before goes on, or the defaults do. The user is told
//!   ([`Loaded::unusable`]), mends it or says [`SettingsStore::start_afresh`], which keeps it under
//!   another name. Meanwhile nobody knows where the names of credentials lead that it was not read for
//!   ([`Settings::credentials_unknown`]).
//! - **A file that is being saved.** Some editors empty the file before they write it, or remove it. So
//!   one that is gone, empty or shorter than it was is read again a moment later before it is believed,
//!   and one that was changed less than two seconds before it was read is read again at the next look,
//!   as its time may not tell two changes apart.
//! - **Two locks in here**, so that reading the settings never waits for the disk: one for whoever reads
//!   or writes the file, held for as long as that takes, and one for what was read, held only to take it
//!   out or to put it in.
//! - **Whose file it is.** The folder is the user's alone and is made so when it is opened.
//!
//! The folder may be a link (dotfiles); the file may not, as replacing it would replace the link.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asya_connect_fs::{FileName, Folder, Folders, FsError, LockFile, Replace, Signature, Written};
use asya_connect_model::CredentialName;

use crate::error::{Problem, SettingsError, Unusable};
use crate::format::{MAX_FILE_BYTES, Settings, parse, render};
use crate::places::{CredentialPlace, names_in_damaged};

/// The file's name in the folder for settings.
pub const SETTINGS_FILE: &str = "settings.toml";
const LOCK_FILE: &str = "settings.lock";
/// How long a change waits for another Asya Connect to finish its own.
const LOCK_WAIT: Duration = Duration::from_secs(2);
const LOCK_STEP: Duration = Duration::from_millis(20);
/// How often a change is made anew because the file was saved meanwhile.
const TRIES: usize = 5;
/// How long a file that lost something is given to get it back, and how often.
const SETTLE: Duration = Duration::from_millis(300);
const SETTLE_LOOKS: usize = 5;
/// A file changed less than this before it was read can change again without another time.
const CLOCK_STEP: Duration = Duration::from_secs(2);
/// The most damaged files kept for one second's name.
const MAX_ASIDE: u32 = 100;

/// The settings as they are now.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// The settings.
    pub settings: Arc<Settings>,
    /// The values of the file that are not used, [`crate::MAX_PROBLEMS`] at most.
    pub problems: Arc<[Problem]>,
    /// Why the file is not used; the settings are then those read before, or the defaults, and
    /// cannot be changed.
    pub unusable: Option<Unusable>,
}

/// The settings of the user, open. One per process, shared.
pub struct SettingsStore {
    folder: Folder,
    file: FileName,
    /// Held while the file is read or written, so that one thread does so at a time. Taken before
    /// `loaded`.
    disk: Mutex<Disk>,
    /// What [`SettingsStore::current`] gives. Never held while anything waits.
    loaded: Mutex<Loaded>,
}

/// What is known of the file.
#[derive(Default)]
struct Disk {
    /// The one that was read last; `None` when there was none.
    seen: Option<Signature>,
    /// Whether another time of the file would show a change since then.
    sure: bool,
    /// What the damaged file is called since [`SettingsStore::start_afresh`] could neither finish nor
    /// give it its name back. While no file has the settings' name, that none is there says nothing: it
    /// was not the user who took it away.
    left_aside: Option<FileName>,
    /// `None` on a disk that cannot lock: two Asya Connects are then kept apart only by the look just
    /// before a file is replaced.
    lock: Option<Arc<LockFile>>,
}

/// What a read found: the bytes, none at all without a file, or why it is not one to read.
struct Found {
    bytes: Result<Vec<u8>, Unusable>,
    signature: Option<Signature>,
    /// As [`Disk::sure`].
    sure: bool,
}

/// What [`SettingsStore::start_afresh`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Afresh {
    /// What the damaged file is called now.
    pub aside: FileName,
    /// The credentials the damaged file said something about that the new settings say nothing of, by
    /// name. Each leads to the own vault now, if there is an entry of that name, so the user is shown
    /// them.
    pub dropped: Vec<CredentialName>,
    /// Whether there can be others: the file could not be read well enough to know.
    pub perhaps_more: bool,
}

impl SettingsStore {
    /// Opens the settings in `folders.settings` and reads them. The folder is made if it is missing;
    /// the file is not, until something is set.
    ///
    /// # Errors
    /// Only when the folder cannot be used. A file that cannot be is in [`Loaded::unusable`].
    pub fn open(folders: &Folders) -> Result<Self, SettingsError> {
        let folder = Folder::claim(&folders.settings)?;
        let lock = open_lock(&folder)?;
        let store = Self {
            folder,
            file: FileName::new(SETTINGS_FILE)?,
            disk: Mutex::new(Disk {
                lock,
                ..Disk::default()
            }),
            loaded: Mutex::default(),
        };
        if let Err(error) = store.look_again() {
            tracing::warn!("the settings could not be read: {error}");
            store.put(Err(Unusable::Unreadable(error.to_string())));
        }
        Ok(store)
    }

    /// [`SettingsStore::open`] in the folders of the user who runs this.
    pub fn open_users() -> Result<Self, SettingsError> {
        Self::open(&Folders::of_user().ok_or(SettingsError::NoLocation)?)
    }

    // What is in either is replaced whole, so a panic elsewhere left nothing half done.

    fn disk(&self) -> MutexGuard<'_, Disk> {
        self.disk.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn loaded(&self) -> MutexGuard<'_, Loaded> {
        self.loaded.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The settings as they were last read. It never waits for the disk or for another process, also
    /// not while a change is made.
    pub fn current(&self) -> Loaded {
        self.loaded().clone()
    }

    /// Takes what the file says as the settings; says whether anything is different.
    fn put(&self, parsed: Result<(Settings, Vec<Problem>), Unusable>) -> bool {
        let mut loaded = self.loaded();
        let new = match parsed {
            Ok((settings, problems)) => Loaded {
                settings: Arc::new(settings),
                problems: problems.into(),
                unusable: None,
            },
            // What was read before goes on, but for where the names lead that are not in it: the file
            // may say it.
            Err(why) => Loaded {
                settings: Arc::new(Settings {
                    credentials_unknown: true,
                    ..Settings::clone(&loaded.settings)
                }),
                problems: Arc::clone(&loaded.problems),
                unusable: Some(why),
            },
        };
        let different = new.settings != loaded.settings
            || new.problems != loaded.problems
            || new.unusable != loaded.unusable;
        *loaded = new;
        different
    }

    /// [`SettingsStore::put`] for what was read.
    fn take_in(&self, disk: &mut Disk, found: &Found) -> bool {
        (disk.seen, disk.sure) = (found.signature, found.sure);
        disk.left_aside = None;
        self.put(match &found.bytes {
            Ok(bytes) => parse(bytes),
            Err(why) => Err(why.clone()),
        })
    }

    /// Reads the file again if it is another one than was read, and says whether anything is
    /// different now. Called when the window comes to the front and every few seconds while it is
    /// there, this is how a change by an editor or another Asya Connect is noticed; it costs a look at
    /// the file's entry. It waits for a change that is being made, and up to two seconds when the file
    /// lost something.
    ///
    /// # Errors
    /// The disk's. What was read before stays.
    pub fn look_again(&self) -> Result<bool, SettingsError> {
        let mut disk = self.disk();
        let unreadable = matches!(self.loaded().unusable, Some(Unusable::Unreadable(_)));
        if disk.sure && !unreadable && self.signature()? == disk.seen {
            return Ok(false);
        }
        let found = self.read_settled(&disk)?;
        if was_left_aside(&disk, &found) {
            return Ok(false);
        }
        Ok(self.take_in(&mut disk, &found))
    }

    /// Reads the file, and again a moment later while it has less in it than what was read last.
    fn read_settled(&self, disk: &Disk) -> Result<Found, SettingsError> {
        let mut found = self.read()?;
        let had = disk.seen.map_or(0, |seen| seen.len());
        let lost = |found: &Found| match (&found.bytes, found.signature) {
            (Err(_), _) => false,
            (Ok(_), None) => had > 0,
            (Ok(_), Some(now)) => now.is_empty() || now.len() < had,
        };
        if disk.seen == found.signature {
            return Ok(found);
        }
        for _ in 0..SETTLE_LOOKS {
            if !lost(&found) {
                break;
            }
            thread::sleep(SETTLE);
            let again = self.read()?;
            let same = again.signature == found.signature && again.bytes == found.bytes;
            found = again;
            if same {
                break;
            }
        }
        Ok(found)
    }

    fn read(&self) -> Result<Found, SettingsError> {
        let sure = |signature: Option<Signature>| {
            signature.is_none_or(|signature| {
                let age = signature
                    .modified()
                    .and_then(|then| SystemTime::now().duration_since(then).ok());
                age.is_some_and(|age| age >= CLOCK_STEP)
            })
        };
        let why = match self.folder.read(&self.file, MAX_FILE_BYTES) {
            Ok(found) => {
                let (bytes, signature) = found.unzip();
                return Ok(Found {
                    bytes: Ok(bytes.unwrap_or_default()),
                    signature,
                    sure: sure(signature),
                });
            }
            Err(FsError::TooLarge { .. }) => Unusable::TooLarge,
            Err(FsError::Link | FsError::NotAFile) => Unusable::NotAFile,
            Err(error) => return Err(error.into()),
        };
        let signature = self.signature()?;
        Ok(Found {
            bytes: Err(why),
            signature,
            sure: sure(signature),
        })
    }

    /// Which file is there now.
    fn signature(&self) -> Result<Option<Signature>, SettingsError> {
        Ok(self.folder.look(&self.file)?.map(|entry| entry.signature))
    }

    /// Makes a change and writes it. `change` gets the settings as the file says them now, and only
    /// what it makes different is written; it can be called more than once, so it does nothing but
    /// change them. Returns the settings as they are then.
    ///
    /// Blocks: for the disk, and up to two seconds for another Asya Connect.
    ///
    /// # Errors
    /// [`SettingsError::Unusable`] when the file has to be mended first, and the others. Nothing was
    /// changed then.
    pub fn change(&self, change: impl FnMut(&mut Settings)) -> Result<Loaded, SettingsError> {
        self.set(&[], change)
    }

    /// [`SettingsStore::change`] by a control of the Settings window, for the settings `touched`
    /// (`terminal.font_size`). Each of them is written also when it is as it was before: a value that
    /// could not be read counts as its default, and choosing that default has to take the bad one out.
    ///
    /// # Errors
    /// As [`SettingsStore::change`].
    pub fn set(
        &self,
        touched: &[&str],
        mut change: impl FnMut(&mut Settings),
    ) -> Result<Loaded, SettingsError> {
        let mut disk = self.disk();
        let _held = self.take_lock(&mut disk)?;
        for _ in 0..TRIES {
            let found = self.read_settled(&disk)?;
            if !was_left_aside(&disk, &found) {
                self.take_in(&mut disk, &found);
            }
            let loaded = self.current();
            if let Some(why) = &loaded.unusable {
                return Err(SettingsError::Unusable(why.clone()));
            }
            let bytes = found.bytes.as_deref();
            let bytes = bytes.map_err(|why| SettingsError::Unusable(why.clone()))?;
            let text = std::str::from_utf8(bytes)
                .map_err(|_| SettingsError::Unusable(Unusable::NotText))?;
            let was = &loaded.settings;
            let mut now = Settings::clone(was);
            change(&mut now);
            let Some(new) = render(text, was, &now, touched)? else {
                return Ok(loaded);
            };
            readable(&new)?;
            // By its bytes too: its time may not tell two changes apart.
            let there = self.read()?;
            if there.signature != found.signature || there.bytes != found.bytes {
                continue;
            }
            let replace = match found.signature {
                Some(_) => Replace::Existing,
                None => Replace::New,
            };
            match self.folder.write(&self.file, new.as_bytes(), replace) {
                Ok(written) => {
                    let found = Found {
                        bytes: Ok(new.into_bytes()),
                        signature: Some(written.signature),
                        sure: false,
                    };
                    self.take_in(&mut disk, &found);
                    return Ok(self.current());
                }
                // Somebody made one meanwhile.
                Err(FsError::AlreadyExists) if replace == Replace::New => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(SettingsError::Busy)
    }

    /// Puts a file that cannot be used aside, as `settings.toml.damaged-<seconds>`, and goes on with
    /// the settings as they are now, which are written if they are not the defaults. Called when the
    /// user said so. `None` when the file is usable (again): nothing was done then, and it was read.
    ///
    /// # Errors
    /// The disk's. The file has its name then and the settings are as before, or, when it could not be
    /// given back, [`SettingsError::LeftAside`] says what it is called. The settings stay as they are
    /// then, and cannot be changed, until a file is there again or this is called once more.
    pub fn start_afresh(&self) -> Result<Option<Afresh>, SettingsError> {
        self.start_afresh_with(Folder::write)
    }

    fn start_afresh_with(
        &self,
        write: impl FnOnce(&Folder, &FileName, &[u8], Replace) -> Result<Written, FsError>,
    ) -> Result<Option<Afresh>, SettingsError> {
        let mut disk = self.disk();
        let _held = self.take_lock(&mut disk)?;
        let found = self.read_settled(&disk)?;
        // Moved already, by a call before this one.
        let moved = was_left_aside(&disk, &found)
            .then(|| disk.left_aside.clone())
            .flatten();
        if moved.is_none() {
            self.take_in(&mut disk, &found);
        }
        let before = self.current();
        if before.unusable.is_none() {
            return Ok(None);
        }
        let keep = before.settings.writable();
        // All that can be found out before the file is moved is.
        let new = render("", &Settings::default(), &keep, &[])?;
        if let Some(new) = &new {
            readable(new)?;
        }
        let damaged = match &moved {
            Some(aside) => match self.folder.read(aside, MAX_FILE_BYTES) {
                Ok(found) => found.map(|(bytes, _)| bytes),
                Err(error) => {
                    tracing::warn!("the damaged settings could not be read: {error}");
                    None
                }
            },
            None => found.bytes.ok(),
        };
        let (mut dropped, perhaps_more) = match damaged {
            Some(bytes) => names_in_damaged(&String::from_utf8_lossy(&bytes)),
            None => (Vec::new(), true),
        };
        let lost = before.settings.credentials.iter();
        dropped.extend(
            lost.filter(|(_, place)| **place == CredentialPlace::NotUnderstood)
                .map(|(name, _)| name.clone()),
        );
        dropped.retain(|name| !keep.credentials.contains_key(name));
        dropped.sort_unstable();
        dropped.dedup();

        let aside = match moved {
            Some(aside) => aside,
            None => self.put_aside()?,
        };
        // Whatever happens now, the file is looked at anew the next time.
        (disk.seen, disk.sure) = (None, false);
        disk.left_aside = None;
        if let Some(new) = new
            && let Err(error) = write(&self.folder, &self.file, new.as_bytes(), Replace::New)
        {
            // What is in memory was not touched.
            return match self.folder.rename_new(&aside, &self.folder, &self.file) {
                Ok(()) => Err(error.into()),
                Err(why) => {
                    tracing::warn!("the damaged settings keep their new name: {why}");
                    disk.left_aside = Some(aside.clone());
                    Err(SettingsError::LeftAside { aside, error })
                }
            };
        }
        self.put(Ok((keep, Vec::new())));
        Ok(Some(Afresh {
            aside,
            dropped,
            perhaps_more,
        }))
    }

    fn put_aside(&self) -> Result<FileName, SettingsError> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        for n in 1..=MAX_ASIDE {
            let name = match n {
                1 => format!("{SETTINGS_FILE}.damaged-{seconds}"),
                n => format!("{SETTINGS_FILE}.damaged-{seconds}-{n}"),
            };
            let name = FileName::new(name)?;
            match self.folder.rename_new(&self.file, &self.folder, &name) {
                Ok(()) => return Ok(name),
                Err(FsError::AlreadyExists) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(SettingsError::Busy)
    }

    /// Takes the lock for a change, which is made with `disk` held: two threads never both have it.
    fn take_lock(&self, disk: &mut Disk) -> Result<Option<Held>, SettingsError> {
        let until = Instant::now() + LOCK_WAIT;
        loop {
            let Some(lock) = disk.lock.clone() else {
                return Ok(None);
            };
            match lock.try_exclusive() {
                Ok(true) => return Ok(Some(Held(lock))),
                Ok(false) => {}
                Err(FsError::NoLocks(_)) => return Ok(None),
                // Somebody removed or replaced the lock file: the one there now is the lock. This
                // one is closed first, as a process has a lock file open once.
                Err(FsError::NotFound) => {
                    drop(lock);
                    disk.lock = None;
                    disk.lock = open_lock(&self.folder)?;
                }
                Err(error) => return Err(error.into()),
            }
            if Instant::now() >= until {
                return Err(SettingsError::Busy);
            }
            thread::sleep(LOCK_STEP);
        }
    }
}

/// Whether no file is there only because the damaged one could not be given its name back.
fn was_left_aside(disk: &Disk, found: &Found) -> bool {
    disk.left_aside.is_some() && found.signature.is_none()
}

fn open_lock(folder: &Folder) -> Result<Option<Arc<LockFile>>, SettingsError> {
    match folder.lock(&FileName::new(LOCK_FILE)?) {
        Ok(lock) => Ok(Some(Arc::new(lock))),
        Err(FsError::NoLocks(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Nothing is written that could not be read again.
fn readable(new: &str) -> Result<(), SettingsError> {
    match parse(new.as_bytes()) {
        Ok(_) => Ok(()),
        Err(Unusable::TooLarge) => Err(SettingsError::TooLarge),
        Err(other) => Err(SettingsError::Unusable(other)),
    }
}

/// The lock file, held until this is dropped.
struct Held(Arc<LockFile>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Err(error) = self.0.release() {
            tracing::warn!("the lock of the settings could not be let go: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::{ConnectTimeout, Theme};

    fn store(text: Option<&str>) -> (tempfile::TempDir, SettingsStore) {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        let store = SettingsStore::open(&folders).unwrap();
        if let Some(text) = text {
            let file = folders.settings.join(SETTINGS_FILE);
            std::fs::write(file, text).unwrap();
            store.look_again().unwrap();
        }
        (root, store)
    }

    fn read(store: &SettingsStore) -> Vec<u8> {
        store.read().unwrap().bytes.unwrap()
    }

    #[test]
    fn a_disk_without_locks_still_gets_its_changes() {
        let (_root, store) = store(None);
        store.disk().lock = None;
        let now = store
            .change(|settings| settings.appearance.theme = Theme::Dark)
            .unwrap();
        assert_eq!(now.settings.appearance.theme, Theme::Dark);
        assert!(!read(&store).is_empty());
    }

    /// The disk is full, just after the damaged file was moved.
    #[test]
    fn a_new_file_that_cannot_be_written_leaves_everything_as_it_was() {
        let (_root, store) = store(Some("[sessions]\nconnect_timeout = 30\n"));
        let damaged = b"[sessions]\nconnect_timeout = 30\nreconnect =\n# and more\n";
        std::fs::write(store.folder.path().join(SETTINGS_FILE), damaged).unwrap();
        store.look_again().unwrap();
        let before = store.current();
        assert!(before.unusable.is_some());

        let result = store.start_afresh_with(|_, _, _, _| Err(FsError::NotFound));
        assert!(matches!(
            result,
            Err(SettingsError::Disk(FsError::NotFound))
        ));
        assert_eq!(read(&store), damaged);
        let now = store.current();
        assert_eq!(now.settings, before.settings);
        assert_eq!(now.unusable, before.unusable);

        // Somebody made a file meanwhile: theirs stays, and the user is told where the damaged one is.
        let result = store.start_afresh_with(|folder, file, _, _| {
            std::fs::write(folder.path().join(file.as_os_str()), "# theirs\n").unwrap();
            Err(FsError::AlreadyExists)
        });
        let Err(SettingsError::LeftAside { aside, .. }) = result else {
            panic!("the name was taken");
        };
        assert_eq!(read(&store), b"# theirs\n");
        let aside = store.folder.path().join(aside.as_os_str());
        assert_eq!(std::fs::read(aside).unwrap(), damaged);
        assert_eq!(store.current().settings, before.settings);
        // Which is used from the next look on.
        assert!(store.look_again().unwrap());
        assert_eq!(store.current().unusable, None);
    }

    /// The damaged file was moved, the new one could not be written, and the old name could not be given
    /// back either: that no file is there then does not mean that the user wants the defaults.
    #[test]
    fn a_file_left_aside_is_not_taken_for_none() {
        let (_root, store) = store(Some("[sessions]\nconnect_timeout = 30\n"));
        let path = store.folder.path().join(SETTINGS_FILE);
        let damaged = "[sessions]\nreconnect =\n[credentials.team]\nplace = \"ask\"\n";
        std::fs::write(&path, damaged).unwrap();
        store.look_again().unwrap();
        let before = store.current();
        assert!(before.unusable.is_some());
        // A folder of that name while it is to be given back, and gone again afterwards.
        let fail = |folder: &Folder, file: &FileName, _: &[u8], _: Replace| {
            std::fs::create_dir(folder.path().join(file.as_os_str())).unwrap();
            Err(FsError::NotFound)
        };
        let result = store.start_afresh_with(fail);
        let Err(SettingsError::LeftAside { aside, .. }) = result else {
            panic!("the name was taken");
        };
        std::fs::remove_dir(&path).unwrap();

        for _ in 0..2 {
            assert!(!store.look_again().unwrap());
            let now = store.current();
            assert_eq!(now.settings, before.settings);
            assert_eq!(now.unusable, before.unusable);
        }
        let result = store.change(|settings| settings.appearance.theme = Theme::Dark);
        assert!(matches!(result, Err(SettingsError::Unusable(_))));
        assert!(!path.exists(), "nothing was written");

        // Started afresh once more, the file that is aside already is the damaged one.
        let done = store.start_afresh().unwrap().unwrap();
        assert_eq!(done.aside, aside);
        let team = CredentialName::new("team").unwrap();
        assert!(done.dropped.contains(&team));
        let now = store.current();
        assert_eq!(now.unusable, None);
        let seconds = now.settings.sessions.connect_timeout;
        assert_eq!(seconds, ConnectTimeout::new(30).unwrap());
        assert!(path.exists());
        let aside = store.folder.path().join(aside.as_os_str());
        assert_eq!(std::fs::read(aside).unwrap(), damaged.as_bytes());
        assert!(store.disk().left_aside.is_none());
    }

    /// The user puts a file there in place of the one that was left aside.
    #[test]
    fn a_file_put_in_place_of_one_left_aside_is_used() {
        let (_root, store) = store(Some("[sessions]\nconnect_timeout = 30\n"));
        let path = store.folder.path().join(SETTINGS_FILE);
        std::fs::write(&path, "reconnect =\n").unwrap();
        store.look_again().unwrap();
        store.disk().left_aside = Some(FileName::new("settings.toml.damaged-1").unwrap());
        std::fs::remove_file(&path).unwrap();
        assert!(!store.look_again().unwrap());
        assert!(store.current().unusable.is_some());

        std::fs::write(&path, "[sessions]\nconnect_timeout = 40\n").unwrap();
        assert!(store.look_again().unwrap());
        let now = store.current();
        assert_eq!(now.unusable, None);
        let seconds = now.settings.sessions.connect_timeout;
        assert_eq!(seconds, ConnectTimeout::new(40).unwrap());
        // From then on a file that is gone is one the user took away.
        std::fs::remove_file(&path).unwrap();
        assert!(store.look_again().unwrap());
        assert_eq!(*store.current().settings, Settings::default());
    }

    /// Reading the settings waits neither for the disk nor for another process.
    #[test]
    fn the_settings_are_there_while_a_change_waits() {
        let (_root, store) = store(Some("[sessions]\nconnect_timeout = 30\n"));
        let _busy = store.disk();
        let seconds = store.current().settings.sessions.connect_timeout;
        assert_eq!(seconds, ConnectTimeout::new(30).unwrap());
    }

    #[test]
    fn a_file_that_was_just_changed_is_read_again() {
        let (_root, store) = store(Some("[sessions]\nconnect_timeout = 30\n"));
        assert!(!store.disk().sure, "it was written a moment ago");
        let path = store.folder.path().join(SETTINGS_FILE);
        let old = SystemTime::now() - Duration::from_secs(60);
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        store.look_again().unwrap();
        assert!(store.disk().sure);

        // As on a disk whose clock stood still between two changes of the same length.
        std::fs::write(
            store.folder.path().join(SETTINGS_FILE),
            "[sessions]\nconnect_timeout = 40\n",
        )
        .unwrap();
        let now = store.signature().unwrap();
        {
            let mut disk = store.disk();
            (disk.seen, disk.sure) = (now, false);
        }
        assert!(store.look_again().unwrap());
        let seconds = store.current().settings.sessions.connect_timeout;
        assert_eq!(seconds, ConnectTimeout::new(40).unwrap());
    }
}
