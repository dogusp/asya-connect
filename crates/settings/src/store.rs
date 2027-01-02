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
//!   another name.
//! - **Whose file it is.** The folder is the user's alone and is made so when it is opened.
//!
//! The folder may be a link (dotfiles); the file may not, as replacing it would replace the link.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asya_connect_fs::{FileName, Folder, Folders, FsError, LockFile, Replace, Signature};

use crate::error::{Problem, SettingsError, Unusable};
use crate::format::{MAX_FILE_BYTES, Settings, parse, render};

/// The file's name in the folder for settings.
pub const SETTINGS_FILE: &str = "settings.toml";
const LOCK_FILE: &str = "settings.lock";
/// How long a change waits for another Asya Connect to finish its own.
const LOCK_WAIT: Duration = Duration::from_secs(2);
const LOCK_STEP: Duration = Duration::from_millis(20);
/// How often a change is made anew because the file was saved meanwhile.
const TRIES: usize = 5;
/// The most damaged files kept for one second's name.
const MAX_ASIDE: u32 = 100;

/// The settings as they are now.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// The settings.
    pub settings: Arc<Settings>,
    /// The values of the file that are not used.
    pub problems: Arc<[Problem]>,
    /// Why the file is not used; the settings are then those read before, or the defaults, and
    /// cannot be changed.
    pub unusable: Option<Unusable>,
}

/// The settings of the user, open. One per process, shared.
pub struct SettingsStore {
    folder: Folder,
    file: FileName,
    /// Held during a change too, so that one process makes one at a time.
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    loaded: Loaded,
    /// The file that was read last; `None` when there was none.
    seen: Option<Signature>,
    /// `None` on a disk that cannot lock: two Asya Connects are then kept apart only by the look just
    /// before a file is replaced.
    lock: Option<Arc<LockFile>>,
}

/// What a read found: the bytes, none at all without a file, or why it is not one to read.
struct Found {
    bytes: Result<Vec<u8>, Unusable>,
    signature: Option<Signature>,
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
            inner: Mutex::new(Inner {
                lock,
                ..Inner::default()
            }),
        };
        if let Err(error) = store.look_again() {
            tracing::warn!("the settings could not be read: {error}");
            store.inner().loaded.unusable = Some(Unusable::Unreadable(error.to_string()));
        }
        Ok(store)
    }

    /// [`SettingsStore::open`] in the folders of the user who runs this.
    pub fn open_users() -> Result<Self, SettingsError> {
        Self::open(&Folders::of_user().ok_or(SettingsError::NoLocation)?)
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        // What is inside is replaced whole, so a panic elsewhere left nothing half done.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The settings as they were last read. It waits only while a change is being written.
    pub fn current(&self) -> Loaded {
        self.inner().loaded.clone()
    }

    /// Reads the file again if it is another one than was read, and says whether anything is
    /// different now. Called when the window comes to the front and every few seconds while it is
    /// there, this is how a change by an editor or another Asya Connect is noticed; it costs a look at
    /// the file's entry.
    ///
    /// # Errors
    /// The disk's. What was read before stays.
    pub fn look_again(&self) -> Result<bool, SettingsError> {
        let mut inner = self.inner();
        let now = self.signature()?;
        if now == inner.seen && !matches!(inner.loaded.unusable, Some(Unusable::Unreadable(_))) {
            return Ok(false);
        }
        let found = self.read()?;
        Ok(inner.take_in(&found))
    }

    fn read(&self) -> Result<Found, SettingsError> {
        let why = match self.folder.read(&self.file, MAX_FILE_BYTES) {
            Ok(found) => {
                let (bytes, signature) = found.unzip();
                return Ok(Found {
                    bytes: Ok(bytes.unwrap_or_default()),
                    signature,
                });
            }
            Err(FsError::TooLarge { .. }) => Unusable::TooLarge,
            Err(FsError::Link | FsError::NotAFile) => Unusable::NotAFile,
            Err(error) => return Err(error.into()),
        };
        Ok(Found {
            bytes: Err(why),
            signature: self.signature()?,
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
        let mut inner = self.inner();
        let _held = self.take_lock(&mut inner)?;
        self.change_locked(&mut inner, change)
    }

    fn change_locked(
        &self,
        inner: &mut Inner,
        mut change: impl FnMut(&mut Settings),
    ) -> Result<Loaded, SettingsError> {
        for _ in 0..TRIES {
            let found = self.read()?;
            inner.take_in(&found);
            if let Some(why) = &inner.loaded.unusable {
                return Err(SettingsError::Unusable(why.clone()));
            }
            let bytes = found.bytes.map_err(SettingsError::Unusable)?;
            let text =
                String::from_utf8(bytes).map_err(|_| SettingsError::Unusable(Unusable::NotText))?;
            let was = Arc::clone(&inner.loaded.settings);
            let mut now = Settings::clone(&was);
            change(&mut now);
            let Some(new) = render(&text, &was, &now)? else {
                return Ok(inner.loaded.clone());
            };
            // Nothing is written that could not be read again.
            parse(new.as_bytes()).map_err(|why| match why {
                Unusable::TooLarge => SettingsError::TooLarge,
                other => SettingsError::Unusable(other),
            })?;
            if self.signature()? != found.signature {
                continue;
            }
            let replace = match found.signature {
                Some(_) => Replace::Existing,
                None => Replace::New,
            };
            match self.folder.write(&self.file, new.as_bytes(), replace) {
                Ok(written) => {
                    inner.take_in(&Found {
                        bytes: Ok(new.into_bytes()),
                        signature: Some(written.signature),
                    });
                    return Ok(inner.loaded.clone());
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
    /// The disk's. The file is under one of its two names.
    pub fn start_afresh(&self) -> Result<Option<FileName>, SettingsError> {
        let mut inner = self.inner();
        let _held = self.take_lock(&mut inner)?;
        inner.take_in(&self.read()?);
        if inner.loaded.unusable.is_none() {
            return Ok(None);
        }
        let keep = inner.loaded.settings.writable();
        let aside = self.put_aside()?;
        self.change_locked(&mut inner, |settings| settings.clone_from(&keep))?;
        Ok(Some(aside))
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

    /// Takes the lock for a change, which is made with `inner` held: two threads never both have it.
    fn take_lock(&self, inner: &mut Inner) -> Result<Option<Held>, SettingsError> {
        let until = Instant::now() + LOCK_WAIT;
        loop {
            let Some(lock) = inner.lock.clone() else {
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
                    inner.lock = None;
                    inner.lock = open_lock(&self.folder)?;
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

fn open_lock(folder: &Folder) -> Result<Option<Arc<LockFile>>, SettingsError> {
    match folder.lock(&FileName::new(LOCK_FILE)?) {
        Ok(lock) => Ok(Some(Arc::new(lock))),
        Err(FsError::NoLocks(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

impl Inner {
    /// Takes what was read as what there is; says whether anything is different.
    fn take_in(&mut self, found: &Found) -> bool {
        self.seen = found.signature;
        let parsed = match &found.bytes {
            Ok(bytes) => parse(bytes),
            Err(why) => Err(why.clone()),
        };
        let new = match parsed {
            Ok((settings, problems)) => Loaded {
                settings: Arc::new(settings),
                problems: problems.into(),
                unusable: None,
            },
            // What was read before goes on.
            Err(why) => Loaded {
                unusable: Some(why),
                ..self.loaded.clone()
            },
        };
        let different = new.settings != self.loaded.settings
            || new.problems != self.loaded.problems
            || new.unusable != self.loaded.unusable;
        self.loaded = new;
        different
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
