//! The known-hosts store: Asya Connect's own file, read and written, and the user's and the
//! system's OpenSSH files, read only (ARCHITECTURE section 3). The decision follows OpenSSH
//! 10.6p1's `check_host_key` (`sshconnect.c`) and `check_hostkeys_by_key_or_type` (`hostfile.c`).

use std::fmt;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use asya_connect_fs::{
    EntryKind, FileName, Folder, Folders, FsError, Others, Place, Privacy, Replace, Synced, Unsafe,
    UnsafeWhy, place_of, read_file,
};

use self::lock::{Failure, LOCK_TIMEOUT, Queue, WritersLock};

use crate::address::canonical_host_name;
use crate::cert::{CertificateProblem, DEFAULT_CA_SIGNATURE_ALGORITHMS, check_host_certificate};
use crate::error::{KnownHostsError, source_of};
use crate::key::{HostCertificate, HostKey, PublicKey};
use crate::known_hosts::{Line, LineProblem, MAX_FILE_SIZE, MAX_LINE_LENGTH, Marker, lines};
use crate::krl::{MAX_REVOKED_KEYS_FILE, Revocations};
use crate::pattern::{ListMatch, match_hostname};
use crate::system;
use crate::time::{ADDED_PREFIX, added_at, format_rfc3339};

mod lock;

/// The SSH port; a host on it is written without a port (`put_host_port`).
const DEFAULT_PORT: u16 = 22;
/// The longest host name or alias accepted, in bytes (DNS names are at most 253).
const MAX_HOST_NAME: usize = 1024;
/// At most this many skipped lines of our own file are reported per check, and as many of the others
/// together, so that theirs never hide that ours is damaged.
const MAX_REPORTED_SKIPPED: usize = 32;
/// Characters OpenSSH refuses to record in a host name (`check_host_key`), plus the ones that
/// would change the meaning of the field (a comma splits names, `!` negates).
const UNSAVABLE: &[char] = &['@', '?', '*', '#', '[', ']', '|', '\'', '"', '\\', ',', '!'];

/// Where an entry was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// Asya Connect's own file, which Asya Connect writes.
    AsyaConnect,
    /// The user's OpenSSH files (`~/.ssh/known_hosts`, `known_hosts2`): read, never written.
    User,
    /// The system's files (`ssh_known_hosts` and `ssh_known_hosts2` in `/etc/ssh`, on Windows in
    /// `%ProgramData%\ssh`): read only.
    System,
    /// A `RevokedHostKeys` file (`ssh_config(5)`): a key revocation list, whose entries have
    /// no line (0), or a list of keys. Read only.
    RevokedKeys,
}

/// The place of an entry: file and 1-based line.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryRef {
    /// Which kind of file.
    pub source: Source,
    /// The file.
    pub path: PathBuf,
    /// The line, from 1; 0 for an entry of a key revocation list, which has no lines.
    pub line: usize,
}

impl fmt::Debug for EntryRef {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryRef")
            .field("source", &self.source)
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
}

/// A line that was skipped while checking, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedLine {
    /// Where.
    pub entry: EntryRef,
    /// Why.
    pub problem: LineProblem,
}

/// A file that exists but could not be read. Only the user's and the system's files end up
/// here; when Asya Connect's own file cannot be read, nothing is decided at all.
#[derive(Clone, PartialEq, Eq)]
pub struct UnreadFile {
    /// Which kind of file.
    pub source: Source,
    /// The file.
    pub path: PathBuf,
    /// What went wrong, for Show log.
    pub reason: String,
}

impl fmt::Debug for UnreadFile {
    /// Without the path, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnreadFile")
            .field("source", &self.source)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// The host being connected to, as known_hosts names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    host: String,
    port: u16,
    alias: Option<String>,
}

impl Target {
    /// The host (the resolved `HostName`, before any address lookup) and port.
    ///
    /// The name is normalised as `ssh` does ([`crate::canonical_host_name`]): a name
    /// lower-cased, an address in its canonical text.
    ///
    /// # Errors
    /// [`KnownHostsError::InvalidHostName`] for an empty name, one longer than 1,024 bytes, or
    /// one holding whitespace, control characters or brackets.
    pub fn new(host: &str, port: u16) -> Result<Self, KnownHostsError> {
        Ok(Self {
            host: normalise(host)?,
            port,
            alias: None,
        })
    }

    /// Sets `HostKeyAlias`: the name keys are looked up and saved under instead of the host
    /// and port, and the name a certificate must list.
    ///
    /// # Errors
    /// As [`Target::new`].
    pub fn with_alias(mut self, alias: &str) -> Result<Self, KnownHostsError> {
        self.alias = Some(normalise(alias)?);
        Ok(self)
    }

    /// The name looked up and written: the alias, or `host`, or `[host]:port` when the port is
    /// not 22 (`get_hostfile_hostname_ipaddr`, `put_host_port`).
    #[must_use]
    pub fn lookup_name(&self) -> String {
        match &self.alias {
            Some(alias) => alias.clone(),
            None if self.port == DEFAULT_PORT || self.port == 0 => self.host.clone(),
            None => format!("[{}]:{}", self.host, self.port),
        }
    }

    /// For a port other than 22 without an alias, the bare host name, which OpenSSH also
    /// accepts a key under ("checking without port identifier").
    fn portless_name(&self) -> Option<String> {
        (self.alias.is_none() && self.port != DEFAULT_PORT && self.port != 0)
            .then(|| self.host.clone())
    }

    /// The name a host certificate must list.
    fn certificate_name(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.host)
    }

    /// The name written when the key is saved, refused when OpenSSH would refuse it.
    fn savable_name(&self) -> Result<String, KnownHostsError> {
        let bare = self.alias.as_deref().unwrap_or(&self.host);
        if bare.contains(UNSAVABLE) {
            return Err(KnownHostsError::UnsavableHostName);
        }
        Ok(self.lookup_name())
    }
}

fn normalise(name: &str) -> Result<String, KnownHostsError> {
    // Brackets belong to the `[host]:port` form this crate writes; a name holding them would
    // look up another host's entries.
    if name.is_empty()
        || name.len() > MAX_HOST_NAME
        || name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '[' || c == ']')
    {
        return Err(KnownHostsError::InvalidHostName);
    }
    Ok(canonical_host_name(name))
}

/// How a key was found trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedBy {
    /// The key itself is saved for the host.
    Key(EntryRef),
    /// It is a host certificate signed by a CA trusted for the host (`@cert-authority`), valid
    /// now and naming the host.
    CertificateAuthority(EntryRef),
}

/// What is revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedKey {
    /// The host key itself.
    HostKey,
    /// The CA that signed the host's certificate.
    CertificateAuthority,
}

/// A key saved for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedKey {
    /// The key.
    pub key: PublicKey,
    /// Where it is saved.
    pub entry: EntryRef,
    /// When Asya Connect saved it (seconds since the Unix epoch), for keys Asya Connect wrote.
    pub added: Option<u64>,
}

/// The decision about an offered host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Trusted: connect.
    Known(TrustedBy),
    /// Nothing is saved for this host: ask the user, showing the fingerprint
    /// (`host-key-new` screen).
    Unknown,
    /// Keys are saved for this host and the offered one is none of them: stop, and replace
    /// only after the user typed the host's name (`host-key-changed` screen). A key of another
    /// type counts as changed, as in OpenSSH 10.6.
    Changed {
        /// The keys saved for this name.
        saved: Vec<SavedKey>,
    },
    /// The key or its CA is marked `@revoked`: stop; nothing in Asya Connect overrides this.
    Revoked {
        /// Which key.
        what: RevokedKey,
        /// The revocation line.
        entry: EntryRef,
    },
    /// No line that can be read names this host, but Asya Connect's **own** file has lines that cannot
    /// be read, and one of them may have been this host's key or its revocation: stop, and say which
    /// lines. It is not [`Verdict::Unknown`], as a changed key would then look like a new one.
    /// [`KnownHosts::trust`] refuses; the user mends the file, or types the host's name to save the key
    /// with [`KnownHosts::replace`]. Damaged lines of the other files are only reported
    /// ([`Check::skipped`]), as OpenSSH skips them.
    OwnFileDamaged {
        /// The lines (at most 32).
        lines: Vec<SkippedLine>,
    },
}

/// What happened to a certificate the server offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateOutcome {
    /// It was accepted ([`TrustedBy::CertificateAuthority`]).
    Accepted,
    /// No CA trusted for this host signed it; its plain key was checked instead.
    NoTrustedAuthority,
    /// A trusted CA signed it, but it is not valid for this host now; its plain key was
    /// checked instead, as OpenSSH does.
    Invalid(CertificateProblem),
}

/// The result of [`Snapshot::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// The decision.
    pub verdict: Verdict,
    /// For a certificate, what became of it; `None` when a plain key was offered, and when the
    /// certificate's key or CA is revoked (the verdict says which).
    pub certificate: Option<CertificateOutcome>,
    /// Lines skipped in the files read (at most 32 of Asya Connect's own file and 32 of the others).
    pub skipped: Vec<SkippedLine>,
    /// Files that could not be read: when the verdict is [`Verdict::Unknown`], the key may be
    /// saved there, and the interface should say so.
    pub unread: Vec<UnreadFile>,
}

/// The known-hosts files.
#[derive(Clone)]
pub struct KnownHosts {
    own: PathBuf,
    user: Vec<PathBuf>,
    system: Vec<PathBuf>,
    revoked: Vec<PathBuf>,
}

impl fmt::Debug for KnownHosts {
    /// Without the paths, which can hold the user's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KnownHosts").finish_non_exhaustive()
    }
}

/// How sure it is that a change of Asya Connect's own file outlives a power cut in the seconds after
/// it. The file is a complete version either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// The system says the new version is on the disk, or nothing had to be written.
    Confirmed,
    /// The new version is what every program reads, but the system could not say that its **name** is
    /// on the disk too: always so on Windows, and on some network and FUSE file systems. A power cut in
    /// the next seconds may bring the version before it back: then a host just trusted is asked about
    /// again, and a key just replaced or forgotten is **still trusted**. After replacing or forgetting a
    /// key the interface says so.
    Unconfirmed,
}

/// What [`KnownHosts::replace`] and [`KnownHosts::forget`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// How many lines named the host and no longer do.
    pub removed: usize,
    /// How sure it is that this lasts.
    pub saved: Saved,
}

impl KnownHosts {
    /// Asya Connect's own file (written), and the user's and the system's files (read only), in the
    /// order they are read.
    #[must_use]
    pub fn new(own: PathBuf, user: Vec<PathBuf>, system: Vec<PathBuf>) -> Self {
        Self {
            own,
            user,
            system,
            revoked: Vec::new(),
        }
    }

    /// Adds `RevokedHostKeys` files (`ssh_config(5)`): key revocation lists or key lists. As
    /// in OpenSSH, a file named here that cannot be read or is not valid stops every check
    /// ([`KnownHostsError::RevokedKeysFile`]), a missing one included.
    #[must_use]
    pub fn with_revoked_host_keys(mut self, files: Vec<PathBuf>) -> Self {
        self.revoked = files;
        self
    }

    /// The standard places (ARCHITECTURE section 3): `known_hosts` in Asya Connect's data folder,
    /// `<home>/.ssh/known_hosts` and `known_hosts2`, and `ssh_known_hosts` and `ssh_known_hosts2`
    /// in `/etc/ssh`, on Windows in `%ProgramData%\ssh` (OpenSSH's `UserKnownHostsFile` and
    /// `GlobalKnownHostsFile` defaults on each system).
    #[must_use]
    pub fn standard(folders: &Folders, home: &Path) -> Self {
        let ssh = home.join(".ssh");
        Self::new(
            folders.data.join("known_hosts"),
            vec![ssh.join("known_hosts"), ssh.join("known_hosts2")],
            system::files(),
        )
    }

    /// Asya Connect's own file.
    #[must_use]
    pub fn own_path(&self) -> &Path {
        &self.own
    }

    /// Reads every file now. A missing known_hosts file has no entries.
    ///
    /// # Errors
    /// When Asya Connect's own file exists but cannot be read or is too large, or a symbolic link to
    /// nothing is on the way to it: deciding without it could show a changed key as new. When somebody
    /// else could change it ([`KnownHostsError::UnsafeFolder`], [`KnownHostsError::UnsafeFile`],
    /// [`KnownHostsError::NoPrivateDisk`]): deciding with it could trust a key of theirs. When a
    /// revoked-keys file cannot be used ([`KnownHosts::with_revoked_host_keys`]). The other files'
    /// problems are reported in the snapshot instead ([`Check::unread`]), as OpenSSH skips
    /// known_hosts files it cannot open.
    pub fn snapshot(&self) -> Result<Snapshot, KnownHostsError> {
        self.snapshot_with(OwnFile::find(&self.own)?.as_ref())
    }

    /// [`KnownHosts::snapshot`] with our own file already found; `None` when its folder is missing.
    fn snapshot_with(&self, own: Option<&OwnFile>) -> Result<Snapshot, KnownHostsError> {
        let mut snapshot = Snapshot::default();
        if let Some(contents) = own.map(OwnFile::read).transpose()?.flatten() {
            snapshot.files.push(File_ {
                source: Source::AsyaConnect,
                path: self.own.clone(),
                contents,
            });
        }
        let others = self
            .user
            .iter()
            .map(|path| (Source::User, path))
            .chain(self.system.iter().map(|path| (Source::System, path)));
        for (source, path) in others {
            let read = match source {
                Source::System => system::read(path, MAX_FILE_SIZE),
                _ => read_file(path, MAX_FILE_SIZE),
            };
            match read.map_err(not_read(path)) {
                Ok(Some(contents)) => snapshot.files.push(File_ {
                    source,
                    path: path.clone(),
                    contents,
                }),
                Ok(None) => {}
                Err(error) => snapshot.unread.push(UnreadFile {
                    source,
                    path: path.clone(),
                    reason: error_reason(&error),
                }),
            }
        }
        for path in &self.revoked {
            let unusable = |reason: String| KnownHostsError::RevokedKeysFile {
                path: path.clone(),
                reason,
            };
            let contents = match read_file(path, MAX_REVOKED_KEYS_FILE).map_err(not_read(path)) {
                Ok(Some(contents)) => contents,
                Ok(None) => return Err(unusable("it does not exist".to_owned())),
                Err(error) => return Err(unusable(error_reason(&error))),
            };
            snapshot = snapshot.with_revoked_keys(path.clone(), contents)?;
        }
        Ok(snapshot)
    }

    /// Reads the files and checks `offered` for `target` at `now`
    /// ([`Snapshot::check`]).
    ///
    /// # Errors
    /// As [`KnownHosts::snapshot`].
    pub fn check(
        &self,
        target: &Target,
        offered: &HostKey,
        now: SystemTime,
    ) -> Result<Check, KnownHostsError> {
        Ok(self.snapshot()?.check(target, offered, now))
    }

    /// "Trust and connect": saves `key` for the target in Asya Connect's own file, with the time,
    /// in OpenSSH's format with the name in clear (`HashKnownHosts no`, OpenSSH's and Fedora's
    /// default; the connections in Asya Connect's sources name the same hosts in clear, so hashing
    /// would hide nothing and would stop the user from reviewing the file).
    ///
    /// The decision is taken again on the files as they are now, under the writers' lock: a
    /// key already trusted changes nothing; a key that is still unknown is saved; if another
    /// key was saved for the host in the meantime, or the key is revoked, nothing is written.
    /// Only [`KnownHosts::replace`] supersedes a saved key. Returns whether the key is known to outlive
    /// a power cut.
    ///
    /// # Errors
    /// [`KnownHostsError::KeyChangedMeanwhile`] and [`KnownHostsError::KeyRevoked`] as above;
    /// [`KnownHostsError::OwnFileDamaged`] for [`Verdict::OwnFileDamaged`];
    /// [`KnownHostsError::UnsavableHostName`] for names OpenSSH would not record (the key can
    /// still be trusted once); [`KnownHostsError::Busy`] when another writer holds the lock
    /// too long; read or write failures. On failure the file is unchanged, except after
    /// [`KnownHostsError::SaveUnknown`]: then it is the old or the new version.
    pub fn trust(
        &self,
        target: &Target,
        key: &PublicKey,
        now: SystemTime,
    ) -> Result<Saved, KnownHostsError> {
        let name = target.savable_name()?;
        self.locked(|own| {
            let offered = HostKey::Plain(key.clone());
            match self
                .snapshot_with(Some(own))?
                .check(target, &offered, now)
                .verdict
            {
                Verdict::Known(_) => Ok(Saved::Confirmed),
                Verdict::Changed { .. } => Err(KnownHostsError::KeyChangedMeanwhile),
                Verdict::Revoked { .. } => Err(KnownHostsError::KeyRevoked),
                Verdict::OwnFileDamaged { .. } => Err(KnownHostsError::OwnFileDamaged),
                Verdict::Unknown => {
                    let mut updated = own.read()?.unwrap_or_default();
                    append_line(&mut updated, &name, key, now)?;
                    own.write(&updated)
                }
            }
        })
    }

    /// "Replace key and connect", after the user typed the host's name: removes the keys Asya
    /// Connect's own file holds for the target and saves `key` instead, in one atomic write under
    /// the writers' lock. Keys in the user's or the system's files are not touched (they are never
    /// written); the new key wins over them, since a matching key anywhere makes the host known. A line that names other hosts too
    /// keeps them: only this one is taken out of it.
    ///
    /// # Errors
    /// [`KnownHostsError::KeyRevoked`] when the key is revoked for the host (saving it would
    /// change nothing); otherwise as [`KnownHosts::trust`].
    pub fn replace(
        &self,
        target: &Target,
        key: &PublicKey,
        now: SystemTime,
    ) -> Result<Written, KnownHostsError> {
        let name = target.savable_name()?;
        self.locked(|own| {
            let offered = HostKey::Plain(key.clone());
            if matches!(
                self.snapshot_with(Some(own))?
                    .check(target, &offered, now)
                    .verdict,
                Verdict::Revoked { .. }
            ) {
                return Err(KnownHostsError::KeyRevoked);
            }
            let contents = own.read()?.unwrap_or_default();
            let (mut kept, removed) = without_entries_for(&contents, &name);
            append_line(&mut kept, &name, key, now)?;
            let saved = own.write(&kept)?;
            Ok(Written { removed, saved })
        })
    }

    /// "Forget": removes the keys Asya Connect's own file holds for the target, like
    /// `ssh-keygen -R` (`@cert-authority` and `@revoked` lines kept), but a line that names other hosts
    /// too keeps them. Nothing is written when no line names the host.
    ///
    /// # Errors
    /// [`KnownHostsError::Busy`], and read or write failures; on failure the file is
    /// unchanged, except after [`KnownHostsError::SaveUnknown`]: then it is the old or the new version.
    pub fn forget(&self, target: &Target) -> Result<Written, KnownHostsError> {
        let name = target.lookup_name();
        self.locked(|own| {
            let contents = own.read()?.unwrap_or_default();
            let (kept, removed) = without_entries_for(&contents, &name);
            let saved = if removed > 0 {
                own.write(&kept)?
            } else {
                Saved::Confirmed
            };
            Ok(Written { removed, saved })
        })
    }

    /// Runs a read-modify-write of Asya Connect's own file while holding the writers' lock
    /// ([`lock`]): a fair turn among the threads of this process and two lock files beside it for
    /// other processes, all within one deadline of [`LOCK_TIMEOUT`]. Temporary files a crashed
    /// writer left behind are removed first.
    ///
    /// One queue serves every [`KnownHosts`] in the process, whatever file it names (the app
    /// has one store): writers of two different files wait for each other too, which costs
    /// nothing in practice and keeps the rule simple (one thread at a time has lock files open).
    fn locked<T>(
        &self,
        action: impl FnOnce(&OwnFile) -> Result<T, KnownHostsError>,
    ) -> Result<T, KnownHostsError> {
        static WRITERS: Queue = Queue::new();
        let deadline = Instant::now() + LOCK_TIMEOUT;
        let own = OwnFile::make(&self.own)?;
        let beside = |suffix| {
            own.name
                .with(".", suffix)
                .map_err(|problem| own.not_written(problem.into()))
        };
        let (gate, lock) = (beside(".gate")?, beside(".lock")?);
        let held = match WritersLock::acquire(&WRITERS, &own.folder, &gate, &lock, deadline) {
            Ok(held) => held,
            Err(Failure::Busy) => return Err(KnownHostsError::Busy),
            Err(Failure::Io(error)) => return Err(own.not_written(FsError::Io(error))),
        };
        own.remove_leftovers()
            .map_err(|error| own.not_written(error))?;
        let result = action(&own);
        // Released after the action, the file closed before the turn passes on.
        drop(held);
        result
    }
}

/// Asya Connect's own file: its folder, open and checked, and its name there. Everything read and
/// written of it goes through that folder.
struct OwnFile {
    folder: Folder,
    name: FileName,
    /// For the values of errors.
    path: PathBuf,
}

impl OwnFile {
    /// Finds the file to read it; `None` when its folder is missing.
    fn find(own: &Path) -> Result<Option<Self>, KnownHostsError> {
        let place = own_place(own)?;
        match Folder::open(&place.folder, Privacy::Private) {
            Ok(folder) => Ok(Some(Self::in_folder(folder, place.name))),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(not_opened(own, error, |path, source| {
                KnownHostsError::Read { path, source }
            })),
        }
    }

    /// Finds the file to write it, and makes its folder, for the user alone, if it is missing.
    fn make(own: &Path) -> Result<Self, KnownHostsError> {
        let place = own_place(own)?;
        match Folder::create(&place.folder, Privacy::Private) {
            Ok(folder) => Ok(Self::in_folder(folder, place.name)),
            Err(error) => Err(not_opened(own, error, |path, source| {
                KnownHostsError::Write { path, source }
            })),
        }
    }

    fn in_folder(folder: Folder, name: FileName) -> Self {
        let path = folder.path().join(&name);
        Self { folder, name, path }
    }

    /// Reads the file, unless somebody else could have written what is in it. Their rights are not
    /// taken away, as the user has to look at the file first: a key that was put in or taken out stays
    /// so.
    fn read(&self) -> Result<Option<Vec<u8>>, KnownHostsError> {
        match self.folder.others(&self.name) {
            Ok(Some(Others::Write)) => {
                return Err(KnownHostsError::UnsafeFile(Unsafe {
                    path: self.path.clone(),
                    why: UnsafeWhy::OthersMayWrite,
                }));
            }
            Err(FsError::Unsafe(found)) => return Err(KnownHostsError::UnsafeFile(found)),
            Ok(None | Some(Others::Nothing | Others::Read)) => {}
            Err(error) => return Err(not_read(&self.path)(error)),
        }
        let read = self.folder.read(&self.name, MAX_FILE_SIZE);
        Ok(read
            .map_err(not_read(&self.path))?
            .map(|(contents, _)| contents))
    }

    /// Replaces the file in one step; a crash leaves the old or the new version, and two writers
    /// never share a temporary file. Returns whether the disk confirmed it.
    fn write(&self, contents: &[u8]) -> Result<Saved, KnownHostsError> {
        match self.folder.write(&self.name, contents, Replace::Existing) {
            Ok(written) => Ok(match written.folder {
                Synced::Done => Saved::Confirmed,
                Synced::NotOffered | Synced::Failed => Saved::Unconfirmed,
            }),
            Err(error) => self.after_error(error, contents),
        }
    }

    /// An error from replacing the file is not believed: the file says whether it was done. Where that
    /// cannot be seen, or a server that lost the answer may still do it, nothing is promised.
    fn after_error(&self, error: FsError, contents: &[u8]) -> Result<Saved, KnownHostsError> {
        let now = self.folder.read(&self.name, MAX_FILE_SIZE);
        if let Ok(Some((now, _))) = now
            && now == contents
        {
            return Ok(Saved::Unconfirmed);
        }
        Err(match error {
            FsError::Unreachable(source) | FsError::TwoNames(source) => {
                KnownHostsError::SaveUnknown {
                    path: self.path.clone(),
                    source,
                }
            }
            error => self.not_written(error),
        })
    }

    fn not_written(&self, error: FsError) -> KnownHostsError {
        KnownHostsError::Write {
            path: self.path.clone(),
            source: source_of(error),
        }
    }

    /// Removes the temporary files a writer that crashed between creating and renaming one left
    /// beside the file, and returns how many. Only names made exactly as [`Folder::write`] makes
    /// them for this file ([`FileName::is_temporary_of`]), and only ordinary files: a link or a
    /// folder of that name is left alone, and nothing is followed. Called under the writers' lock,
    /// when no writer can be between creating and renaming one.
    fn remove_leftovers(&self) -> Result<usize, FsError> {
        let mut named = Vec::new();
        self.folder.names(|name| {
            if let Ok(name) = name.to_file_name()
                && name.is_temporary_of(&self.name)
            {
                named.push(name);
            }
            ControlFlow::Continue(())
        })?;
        let mut removed = 0;
        for name in named {
            let found = self.folder.look(&name)?;
            if found.is_some_and(|entry| entry.kind == EntryKind::File)
                && self.folder.remove_file(&name)?
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Where Asya Connect's own known_hosts really is: links in its path and at its end (a user's
/// dotfiles) are followed, so the link is kept when the file is replaced. A link to nothing, at its end
/// or anywhere on the way, is an error, never "no keys saved": the disk it leads to may not be there
/// now.
fn own_place(own: &Path) -> Result<Place, KnownHostsError> {
    let place = place_of(own).map_err(not_read(own))?;
    if place.dangling {
        return Err(KnownHostsError::Read {
            path: own.to_path_buf(),
            source: io::Error::new(io::ErrorKind::NotFound, "a symbolic link to nothing"),
        });
    }
    Ok(place)
}

/// Why our own file's folder was not opened; `otherwise` for what is no matter of trust.
fn not_opened(
    own: &Path,
    error: FsError,
    otherwise: impl FnOnce(PathBuf, io::Error) -> KnownHostsError,
) -> KnownHostsError {
    match error {
        FsError::Unsafe(found) => KnownHostsError::UnsafeFolder(found),
        FsError::NoRights => KnownHostsError::NoPrivateDisk {
            path: own.to_path_buf(),
        },
        error => otherwise(own.to_path_buf(), source_of(error)),
    }
}

/// Why a file was not read.
fn not_read(path: &Path) -> impl FnOnce(FsError) -> KnownHostsError {
    let path = path.to_path_buf();
    move |error| match error {
        FsError::TooLarge { max } => KnownHostsError::FileTooLarge { path, max },
        error => KnownHostsError::Read {
            path,
            source: source_of(error),
        },
    }
}

/// The file contents read at one moment; every decision for one connection is taken on the
/// same snapshot.
#[derive(Clone, Default)]
pub struct Snapshot {
    files: Vec<File_>,
    unread: Vec<UnreadFile>,
    revocations: Vec<(PathBuf, Revocations)>,
}

impl fmt::Debug for Snapshot {
    /// Without the files' paths, which can hold the user's name, and their contents, which name the
    /// user's hosts.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("files", &self.files.len())
            .field("unread", &self.unread)
            .field("revocations", &self.revocations.len())
            .finish()
    }
}

#[derive(Clone)]
struct File_ {
    source: Source,
    path: PathBuf,
    contents: Vec<u8>,
}

/// An entry that names the host, decoded.
#[derive(Debug, Clone)]
struct Found {
    marker: Option<Marker>,
    key: PublicKey,
    comment: String,
    entry: EntryRef,
}

/// `HostStatus` of `hostfile.c`, without `HOST_REVOKED`, which is looked for first ([`revoked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// `HOST_OK`, with the index of the matching entry.
    Ok(usize),
    /// `HOST_NEW`.
    New,
    /// `HOST_CHANGED`.
    Changed,
}

impl Snapshot {
    /// A snapshot of known_hosts files already in memory: `(source, path, contents)`.
    /// Contents larger than [`MAX_FILE_SIZE`] are reported as unreadable, except Asya Connect's own
    /// file's, which fail: deciding without it could show a changed key as new.
    ///
    /// # Errors
    /// [`KnownHostsError::FileTooLarge`] for Asya Connect's own file;
    /// [`KnownHostsError::RevokedKeysFile`] for a [`Source::RevokedKeys`] file (use
    /// [`Snapshot::with_revoked_keys`] for those).
    pub fn from_contents(files: Vec<(Source, PathBuf, Vec<u8>)>) -> Result<Self, KnownHostsError> {
        let mut snapshot = Self::default();
        for (source, path, contents) in files {
            if source == Source::RevokedKeys {
                return Err(KnownHostsError::RevokedKeysFile {
                    path,
                    reason: "given as a known_hosts file".to_owned(),
                });
            }
            if u64::try_from(contents.len()).map_or(true, |len| len > MAX_FILE_SIZE) {
                if source == Source::AsyaConnect {
                    return Err(KnownHostsError::FileTooLarge {
                        path,
                        max: MAX_FILE_SIZE,
                    });
                }
                snapshot.unread.push(UnreadFile {
                    source,
                    path,
                    reason: format!("larger than {MAX_FILE_SIZE} bytes"),
                });
            } else {
                snapshot.files.push(File_ {
                    source,
                    path,
                    contents,
                });
            }
        }
        Ok(snapshot)
    }

    /// Adds a `RevokedHostKeys` file already in memory: a key revocation list
    /// (`PROTOCOL.krl`) or a list of public keys. Checks then refuse every key it revokes,
    /// before anything else (`verify_host_key` in `sshconnect.c`).
    ///
    /// # Errors
    /// [`KnownHostsError::RevokedKeysFile`] when it is larger than
    /// [`MAX_REVOKED_KEYS_FILE`] or not valid. Nothing may be accepted then.
    pub fn with_revoked_keys(
        mut self,
        path: PathBuf,
        contents: Vec<u8>,
    ) -> Result<Self, KnownHostsError> {
        if u64::try_from(contents.len()).map_or(true, |len| len > MAX_REVOKED_KEYS_FILE) {
            return Err(KnownHostsError::RevokedKeysFile {
                path,
                reason: format!("larger than {MAX_REVOKED_KEYS_FILE} bytes"),
            });
        }
        match Revocations::parse(contents) {
            Ok(revocations) => {
                self.revocations.push((path, revocations));
                Ok(self)
            }
            Err(problem) => Err(KnownHostsError::RevokedKeysFile {
                path,
                reason: problem.describe().to_owned(),
            }),
        }
    }

    /// The files that could not be read.
    #[must_use]
    pub fn unread(&self) -> &[UnreadFile] {
        &self.unread
    }

    /// Decides about `offered` for `target` at `now`, accepting CA signatures with OpenSSH's
    /// default algorithms ([`DEFAULT_CA_SIGNATURE_ALGORITHMS`]).
    #[must_use]
    pub fn check(&self, target: &Target, offered: &HostKey, now: SystemTime) -> Check {
        self.check_with(target, offered, now, DEFAULT_CA_SIGNATURE_ALGORITHMS)
    }

    /// As [`Snapshot::check`], with the CA signature algorithms allowed given as an OpenSSH
    /// pattern list (`CASignatureAlgorithms`).
    ///
    /// A revocation of the key, or of a certificate's CA, wins over everything. Then the order is
    /// OpenSSH's: a certificate is checked against `@cert-authority` lines first; one that
    /// no trusted CA signed, or that is not valid for the host now, is then checked as its
    /// plain key. For a port other than 22 without an alias, a key saved under the bare host
    /// name is accepted too. Two differences from OpenSSH, on the safe side: a revocation found
    /// under the bare host name also stops the connection, whatever is saved with the port (OpenSSH
    /// looks there only when nothing is, and asks then); and a host that nothing names is not new while
    /// our own file has lines that cannot be read ([`Verdict::OwnFileDamaged`]).
    #[must_use]
    pub fn check_with(
        &self,
        target: &Target,
        offered: &HostKey,
        now: SystemTime,
        allowed_ca_signatures: &str,
    ) -> Check {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        for (path, revocations) in &self.revocations {
            if let Some((what, line)) = revocations.check(offered) {
                return self.finish(
                    Verdict::Revoked {
                        what,
                        entry: EntryRef {
                            source: Source::RevokedKeys,
                            path: path.clone(),
                            line,
                        },
                    },
                    None,
                    Vec::new(),
                );
            }
        }
        let mut skipped = Vec::new();
        let primary_name = target.lookup_name();
        let primary = self.collect(&primary_name, &mut skipped);
        let portless = target
            .portless_name()
            .map(|name| self.collect(&name, &mut skipped));
        let names: Vec<&[Found]> = std::iter::once(primary.as_slice())
            .chain(portless.as_deref())
            .collect();

        let key = offered.public_key();
        let authority = match offered {
            HostKey::Certificate(certificate) => Some(certificate.ca()),
            HostKey::Plain(_) => None,
        };
        for found in &names {
            if let Some((index, what)) = revoked(found, key, authority) {
                return self.finish(
                    Verdict::Revoked {
                        what,
                        entry: found[index].entry.clone(),
                    },
                    None,
                    skipped,
                );
            }
        }

        let mut certificate_outcome = None;
        if let HostKey::Certificate(certificate) = offered {
            let mut outcome = CertificateOutcome::NoTrustedAuthority;
            for found in &names {
                match status_of_certificate(found, certificate) {
                    Status::Ok(index) => {
                        match check_host_certificate(
                            certificate,
                            target.certificate_name(),
                            now,
                            allowed_ca_signatures,
                        ) {
                            Ok(()) => {
                                return self.finish(
                                    Verdict::Known(TrustedBy::CertificateAuthority(
                                        found[index].entry.clone(),
                                    )),
                                    Some(CertificateOutcome::Accepted),
                                    skipped,
                                );
                            }
                            Err(problem) => {
                                outcome = CertificateOutcome::Invalid(problem);
                                break;
                            }
                        }
                    }
                    Status::New | Status::Changed => {}
                }
            }
            certificate_outcome = Some(outcome);
        }

        let verdict = match status_of_key(&primary, key) {
            Status::Ok(index) => Verdict::Known(TrustedBy::Key(primary[index].entry.clone())),
            Status::Changed => Verdict::Changed {
                saved: saved_keys(&primary),
            },
            Status::New => match portless
                .as_deref()
                .map(|found| (found, status_of_key(found, key)))
            {
                Some((found, Status::Ok(index))) => {
                    Verdict::Known(TrustedBy::Key(found[index].entry.clone()))
                }
                _ => Verdict::Unknown,
            },
        };
        self.finish(verdict, certificate_outcome, skipped)
    }

    fn finish(
        &self,
        verdict: Verdict,
        certificate: Option<CertificateOutcome>,
        skipped: Vec<SkippedLine>,
    ) -> Check {
        let ours: Vec<SkippedLine> = skipped
            .iter()
            .filter(|line| line.entry.source == Source::AsyaConnect)
            .cloned()
            .collect();
        let verdict = match verdict {
            Verdict::Unknown if !ours.is_empty() => Verdict::OwnFileDamaged { lines: ours },
            verdict => verdict,
        };
        Check {
            verdict,
            certificate,
            skipped,
            unread: self.unread.clone(),
        }
    }

    /// The keys saved for the target (for the connection editor's "saved host key" and its
    /// Forget), from every file, without `@cert-authority` and `@revoked` lines.
    #[must_use]
    pub fn saved_keys(&self, target: &Target) -> Vec<SavedKey> {
        let mut skipped = Vec::new();
        saved_keys(&self.collect(&target.lookup_name(), &mut skipped))
    }

    /// Puts first the host key algorithms of `configured` (in their order) whose key type is
    /// saved for the target, and every certificate algorithm when a CA is trusted for it, so
    /// the server is asked for a key that can be verified: OpenSSH's `order_hostkeyalgs`
    /// (`sshconnect2.c`). When the first algorithm's type is already saved, `configured` is
    /// returned as it is.
    #[must_use]
    pub fn order_host_key_algorithms(&self, target: &Target, configured: &[String]) -> Vec<String> {
        let mut skipped = Vec::new();
        let found = self.collect(&target.lookup_name(), &mut skipped);
        let has_ca = found
            .iter()
            .any(|f| f.marker == Some(Marker::CertAuthority));
        // `lookup_key_in_hostkeys_by_type`: the first saved key of that type, unless it is
        // revoked.
        let known_type = |kind: KeyKind| {
            found
                .iter()
                .find(|f| f.marker.is_none() && KeyKind::of(&f.key) == kind)
                .is_some_and(|f| revoked(&found, &f.key, None).is_none())
        };
        if let Some(best) = configured.first().and_then(|name| algorithm_kind(name))
            && known_type(best.0)
        {
            return configured.to_vec();
        }
        let (mut first, mut last) = (Vec::new(), Vec::new());
        for name in configured {
            let preferred = match algorithm_kind(name) {
                Some((_, true)) if has_ca => true,
                Some((kind, _)) => known_type(kind),
                None => false,
            };
            if preferred {
                first.push(name.clone());
            } else {
                last.push(name.clone());
            }
        }
        first.extend(last);
        first
    }

    /// The entries naming `name`, decoded, in file order; damaged lines go to `skipped`.
    fn collect(&self, name: &str, skipped: &mut Vec<SkippedLine>) -> Vec<Found> {
        let mut found = Vec::new();
        for file in &self.files {
            let place = |line| EntryRef {
                source: file.source,
                path: file.path.clone(),
                line,
            };
            let mut skip = |line, problem| {
                let entry = place(line);
                let is_ours = |source| source == Source::AsyaConnect;
                let reported = skipped
                    .iter()
                    .filter(|s| is_ours(s.entry.source) == is_ours(entry.source))
                    .count();
                if reported < MAX_REPORTED_SKIPPED
                    && !skipped.iter().any(|s: &SkippedLine| s.entry == entry)
                {
                    skipped.push(SkippedLine { entry, problem });
                }
            };
            for (number, line) in lines(&file.contents) {
                let entry = match line {
                    Line::Comment => continue,
                    Line::Skipped(problem) => {
                        skip(number, problem);
                        continue;
                    }
                    Line::Entry(entry) => entry,
                };
                match entry.matches(name) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(problem) => {
                        skip(number, problem);
                        continue;
                    }
                }
                match entry.key() {
                    Ok(key) => found.push(Found {
                        marker: entry.marker(),
                        key,
                        comment: entry.comment(),
                        entry: place(number),
                    }),
                    Err(problem) => skip(number, problem),
                }
            }
        }
        found
    }
}

/// `check_hostkeys_by_key_or_type` for a plain key.
fn status_of_key(found: &[Found], key: &PublicKey) -> Status {
    let mut status = Status::New;
    for (index, f) in found.iter().enumerate() {
        if f.marker.is_some() {
            continue;
        }
        if &f.key == key {
            status = Status::Ok(index);
            break;
        }
        status = Status::Changed;
    }
    status
}

/// `check_hostkeys_by_key_or_type` for a certificate: a matching `@cert-authority` line.
fn status_of_certificate(found: &[Found], certificate: &HostCertificate) -> Status {
    found
        .iter()
        .position(|f| f.marker == Some(Marker::CertAuthority) && &f.key == certificate.ca())
        .map_or(Status::New, Status::Ok)
}

/// `check_key_not_revoked`: the key, or for a certificate its CA, on a `@revoked` line. Returns which
/// entry it is and which key it names.
fn revoked(
    found: &[Found],
    key: &PublicKey,
    ca: Option<&PublicKey>,
) -> Option<(usize, RevokedKey)> {
    found.iter().enumerate().find_map(|(index, f)| {
        if f.marker != Some(Marker::Revoked) {
            None
        } else if &f.key == key {
            Some((index, RevokedKey::HostKey))
        } else if ca == Some(&f.key) {
            Some((index, RevokedKey::CertificateAuthority))
        } else {
            None
        }
    })
}

fn saved_keys(found: &[Found]) -> Vec<SavedKey> {
    found
        .iter()
        .filter(|f| f.marker.is_none())
        .map(|f| SavedKey {
            key: f.key.clone(),
            entry: f.entry.clone(),
            added: added_at(&f.comment),
        })
        .collect()
}

/// A key's type as host key algorithm names group them (`sshkey_type_plain` plus the ECDSA
/// curve).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Ed25519,
    Ecdsa(u16),
    Rsa,
    SkEd25519,
    SkEcdsa,
    MlDsa44Ed25519,
    Other,
}

impl KeyKind {
    fn of(key: &PublicKey) -> Self {
        match (key.key_type(), key.bits()) {
            ("ED25519", _) => Self::Ed25519,
            ("ECDSA", bits) => Self::Ecdsa(u16::try_from(bits).unwrap_or(0)),
            ("RSA", _) => Self::Rsa,
            ("ED25519-SK", _) => Self::SkEd25519,
            ("ECDSA-SK", _) => Self::SkEcdsa,
            ("MLDSA44-ED25519", _) => Self::MlDsa44Ed25519,
            _ => Self::Other,
        }
    }
}

/// The key type a host key algorithm name stands for, and whether it is a certificate
/// algorithm (`sshkey_type_from_name`).
fn algorithm_kind(name: &str) -> Option<(KeyKind, bool)> {
    const CERT: &str = "-cert-v01@openssh.com";
    let (plain, is_cert) = match name.strip_suffix(CERT) {
        Some(plain) => (plain, true),
        None => match name.strip_suffix("-cert") {
            Some(plain) if plain == "ssh-mldsa44-ed25519" => (plain, true),
            _ => (name, false),
        },
    };
    let kind = match plain {
        "ssh-ed25519" => KeyKind::Ed25519,
        "ecdsa-sha2-nistp256" => KeyKind::Ecdsa(256),
        "ecdsa-sha2-nistp384" => KeyKind::Ecdsa(384),
        "ecdsa-sha2-nistp521" => KeyKind::Ecdsa(521),
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => KeyKind::Rsa,
        "sk-ssh-ed25519@openssh.com" | "sk-ssh-ed25519" => KeyKind::SkEd25519,
        "sk-ecdsa-sha2-nistp256@openssh.com"
        | "sk-ecdsa-sha2-nistp256"
        | "webauthn-sk-ecdsa-sha2-nistp256@openssh.com"
        | "webauthn-sk-ecdsa-sha2-nistp256" => KeyKind::SkEcdsa,
        "ssh-mldsa44-ed25519" => KeyKind::MlDsa44Ed25519,
        _ => return None,
    };
    Some((kind, is_cert))
}

/// Takes `name` out of the entry lines (no marker) that name it; returns the contents without it and
/// how many lines those were. A line that names nobody else is removed.
fn without_entries_for(contents: &[u8], name: &str) -> (Vec<u8>, usize) {
    let mut kept = Vec::with_capacity(contents.len());
    let mut removed = 0;
    let mut rest = contents;
    for (_, line) in lines(contents) {
        let end = rest
            .iter()
            .position(|&b| b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let raw = &rest[..end];
        rest = &rest[end..];
        match line {
            Line::Entry(entry) if entry.marker().is_none() && entry.matches(name) == Ok(true) => {
                removed += 1;
                let hosts = entry.hosts_field();
                // Without a marker the names come first, after any blanks.
                let start = raw
                    .iter()
                    .take_while(|&&byte| byte == b' ' || byte == b'\t')
                    .count();
                if let Some(others) = without_name(hosts, name)
                    && raw.len() - hosts.len() + others.len() <= MAX_LINE_LENGTH
                {
                    kept.extend_from_slice(&raw[..start]);
                    kept.extend_from_slice(&others);
                    kept.extend_from_slice(&raw[start + hosts.len()..]);
                }
            }
            _ => kept.extend_from_slice(raw),
        }
    }
    (kept, removed)
}

/// A line's host names without `name`, which it names; `None` when nobody else is left. Where a pattern
/// (`*.example.org`) still names it, it is excluded (`!name`), as the pattern names others.
fn without_name(hosts: &[u8], name: &str) -> Option<Vec<u8>> {
    // A hashed line names one host. A name with these characters cannot be written as one, and such a
    // name is never saved by us.
    if hosts.first() == Some(&b'|') || name.contains([',', '*', '?', '!']) {
        return None;
    }
    let others: Vec<&[u8]> = hosts
        .split(|&byte| byte == b',')
        .filter(|item| !item.eq_ignore_ascii_case(name.as_bytes()))
        .collect();
    if !others
        .iter()
        .any(|item| !item.is_empty() && !item.starts_with(b"!"))
    {
        return None;
    }
    let mut others = others.join(&b',');
    if match_hostname(name, &others) == ListMatch::Positive {
        let mut excluded = format!("!{name},").into_bytes();
        excluded.append(&mut others);
        others = excluded;
    }
    Some(others)
}

fn append_line(
    contents: &mut Vec<u8>,
    name: &str,
    key: &PublicKey,
    now: SystemTime,
) -> Result<(), KnownHostsError> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    if !contents.is_empty() && !contents.ends_with(b"\n") {
        contents.push(b'\n');
    }
    let line = format!(
        "{name} {} {ADDED_PREFIX}{}\n",
        key.to_openssh()?,
        format_rfc3339(seconds)
    );
    contents.extend_from_slice(line.as_bytes());
    Ok(())
}

fn error_reason(error: &KnownHostsError) -> String {
    match error {
        KnownHostsError::Read { source, .. } => source.to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[cfg(unix)]
    mod unix;
    #[cfg(windows)]
    mod windows;

    /// Test keys generated with `ssh-keygen` for these tests only.
    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";
    const EC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPjRpiOKr8vQ48yH970TEqTJs4sJ6LgdW3OVTuLE/OCdwVIwG7oyMxYZHuaXMpdsssPdfdFV4p3QBio2GgNOQ68=";

    fn offered(line: &str) -> HostKey {
        HostKey::from_wire(&PublicKey::from_openssh(line).unwrap().to_wire().unwrap()).unwrap()
    }

    fn snapshot(files: &[(Source, &str)]) -> Snapshot {
        Snapshot::from_contents(
            files
                .iter()
                .enumerate()
                .map(|(i, (source, text))| {
                    (
                        *source,
                        PathBuf::from(format!("f{i}")),
                        text.as_bytes().to_vec(),
                    )
                })
                .collect(),
        )
        .unwrap()
    }

    fn verdict(files: &[(Source, &str)], host: &str, port: u16, key: &str) -> Verdict {
        let target = Target::new(host, port).unwrap();
        snapshot(files)
            .check(&target, &offered(key), SystemTime::now())
            .verdict
    }

    #[test]
    fn known_unknown_and_changed() {
        let text = format!("a.example.org {ED}\n");
        let files = [(Source::AsyaConnect, text.as_str())];
        assert!(matches!(
            verdict(&files, "A.Example.ORG", 22, ED),
            Verdict::Known(TrustedBy::Key(ref e)) if e.line == 1 && e.source == Source::AsyaConnect
        ));
        assert_eq!(verdict(&files, "b.example.org", 22, ED), Verdict::Unknown);
        // A key of another type counts as changed (OpenSSH 10.6, and the DESIGN screen).
        match verdict(&files, "a.example.org", 22, EC) {
            Verdict::Changed { saved } => {
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].key.key_type(), "ED25519");
                assert_eq!(saved[0].added, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_match_in_any_file_wins_and_changed_lists_every_saved_key() {
        let mine = format!("a.example.org {EC}\n");
        let theirs = format!("# x\na.example.org {ED} asya-connect-added:2026-12-02T09:32:44Z\n");
        let files = [
            (Source::AsyaConnect, mine.as_str()),
            (Source::User, theirs.as_str()),
        ];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Known(TrustedBy::Key(ref e)) if e.source == Source::User && e.line == 2
        ));
        let other_ed =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJY26AsHCMVL7VfLEUJcEDqZF/7x0ul9/KiPLKntKczS";
        let files_without_match = [
            (Source::User, theirs.as_str()),
            (Source::System, mine.as_str()),
        ];
        match verdict(&files_without_match, "a.example.org", 22, other_ed) {
            Verdict::Changed { saved } => {
                assert_eq!(saved.len(), 2);
                assert_eq!(saved[0].added, Some(1_796_203_964));
                assert_eq!(saved[1].entry.source, Source::System);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn revocation_wins_over_a_match() {
        let text = format!("a.example.org {ED}\n@revoked *.example.org {ED}\n");
        let files = [(Source::System, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Revoked { what: RevokedKey::HostKey, ref entry } if entry.line == 2
        ));
        // The revocation applies to names its pattern matches only.
        let text = format!("a.example.org {ED}\n@revoked *.example.net {ED}\n");
        let files = [(Source::System, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 22, ED),
            Verdict::Known(_)
        ));
    }

    #[test]
    fn certificate_authority_lines_never_trust_plain_keys() {
        let text = format!("@cert-authority * {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert_eq!(verdict(&files, "a.example.org", 22, ED), Verdict::Unknown);
        let target = Target::new("a.example.org", 22).unwrap();
        assert!(snapshot(&files).saved_keys(&target).is_empty());
    }

    #[test]
    fn a_port_falls_back_to_the_bare_name() {
        let text = format!("a.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Known(_)
        ));
        // Only a match counts there: a different key under the bare name is not "changed".
        assert_eq!(verdict(&files, "a.example.org", 2222, EC), Verdict::Unknown);
        // A key saved with the port takes precedence.
        let text = format!("[a.example.org]:2222 {EC}\na.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Changed { .. }
        ));
        // Revoked under the bare name stops the connection (stricter than OpenSSH).
        let text = format!("@revoked a.example.org {ED}\n");
        let files = [(Source::User, text.as_str())];
        assert!(matches!(
            verdict(&files, "a.example.org", 2222, ED),
            Verdict::Revoked { .. }
        ));
        // Whatever is saved with the port: the same key, or another one.
        for saved in [ED, EC] {
            let text = format!("[a.example.org]:2222 {saved}\n@revoked a.example.org {ED}\n");
            let files = [(Source::User, text.as_str())];
            assert!(
                matches!(
                    verdict(&files, "a.example.org", 2222, ED),
                    Verdict::Revoked { what: RevokedKey::HostKey, ref entry } if entry.line == 2
                ),
                "{saved}"
            );
        }
        // With an alias there is no fallback.
        let text = format!("a.example.org {ED}\n");
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let target = Target::new("a.example.org", 2222)
            .unwrap()
            .with_alias("other")
            .unwrap();
        assert_eq!(
            snapshot
                .check(&target, &offered(ED), SystemTime::now())
                .verdict,
            Verdict::Unknown
        );
    }

    #[test]
    fn names_are_normalised() {
        assert_eq!(
            Target::new("A.Example.ORG", 22).unwrap().lookup_name(),
            "a.example.org"
        );
        assert_eq!(
            Target::new("2001:DB8::0001", 2200).unwrap().lookup_name(),
            "[2001:db8::1]:2200"
        );
        assert_eq!(
            Target::new("192.0.2.1", 22).unwrap().lookup_name(),
            "192.0.2.1"
        );
        assert_eq!(
            Target::new("h", 2222)
                .unwrap()
                .with_alias("Alias")
                .unwrap()
                .lookup_name(),
            "alias"
        );
        assert!(Target::new(&"a".repeat(1025), 22).is_err());
        assert!(Target::new("a\u{7f}", 22).is_err());
    }

    #[test]
    fn damaged_lines_are_reported_and_skipped() {
        let text = format!(
            "garbage\na.example.org ssh-ed25519 AAAA\n|1|bad|bad {ED}\na.example.org {ED}\n"
        );
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let check = snapshot.check(
            &Target::new("a.example.org", 22).unwrap(),
            &offered(ED),
            SystemTime::now(),
        );
        assert!(matches!(check.verdict, Verdict::Known(_)));
        let lines: Vec<usize> = check.skipped.iter().map(|s| s.entry.line).collect();
        assert_eq!(lines, vec![1, 2, 3]);
    }

    #[test]
    fn known_key_types_are_asked_for_first() {
        let configured: Vec<String> = [
            "ssh-ed25519-cert-v01@openssh.com",
            "ssh-ed25519",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "rsa-sha2-512",
        ]
        .map(str::to_owned)
        .to_vec();
        let text = format!("a.example.org {EC}\n");
        let snapshot = snapshot(&[(Source::User, text.as_str())]);
        let target = Target::new("a.example.org", 22).unwrap();
        assert_eq!(
            snapshot.order_host_key_algorithms(&target, &configured),
            [
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256",
                "ssh-ed25519-cert-v01@openssh.com",
                "ssh-ed25519",
                "rsa-sha2-512",
            ]
        );
        // The best one already known: as configured.
        let text = format!("a.example.org {ED}\n");
        let snapshot2 = snapshot_of(&text);
        assert_eq!(
            snapshot2.order_host_key_algorithms(&target, &configured),
            configured
        );
        // A trusted CA: certificate algorithms first.
        let text = format!("@cert-authority *.example.org {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ssh-ed25519",
                "ecdsa-sha2-nistp256",
                "rsa-sha2-512",
            ]
        );
        // Nothing known: unchanged.
        assert_eq!(
            snapshot_of("").order_host_key_algorithms(&target, &configured),
            configured
        );
    }

    fn snapshot_of(text: &str) -> Snapshot {
        snapshot(&[(Source::User, text)])
    }

    #[test]
    fn forgetting_keeps_markers_and_other_hosts() {
        let text = format!(
            "a.example.org {ED}\n@revoked a.example.org {EC}\nb.example.org,a.example.org {EC}\nc.example.org {ED}"
        );
        let (kept, removed) = without_entries_for(text.as_bytes(), "a.example.org");
        assert_eq!(removed, 2);
        assert_eq!(
            String::from_utf8(kept).unwrap(),
            format!("@revoked a.example.org {EC}\nb.example.org {EC}\nc.example.org {ED}")
        );
    }

    /// Only the host meant is forgotten: the others on its line would become new ones, and a key of
    /// theirs that changed would be asked about instead of refused.
    #[test]
    fn a_line_of_several_hosts_keeps_the_others() {
        let name = "a.example.org";
        for (before, after) in [
            ("a.example.org,192.0.2.1", Some("192.0.2.1")),
            ("192.0.2.1,A.Example.Org,b", Some("192.0.2.1,b")),
            ("a.example.org,a.example.org", None),
            ("a.example.org,!c.example.org", None),
            ("a.example.org,", None),
            // A pattern names others too, so the host is excluded from it.
            ("*.example.org", Some("!a.example.org,*.example.org")),
            (
                "a.example.org,*.example.org,!b.example.org",
                Some("!a.example.org,*.example.org,!b.example.org"),
            ),
        ] {
            let line = |hosts: &str| format!(" \t{hosts} {ED} a comment\r\n");
            let (kept, removed) = without_entries_for(line(before).as_bytes(), name);
            assert_eq!(removed, 1);
            assert_eq!(
                String::from_utf8(kept).unwrap(),
                after.map(line).unwrap_or_default(),
                "{before}"
            );
        }
        // Nobody would be known by a line longer than one may be.
        let (pattern, key) = ("*.example.org,", format!(" {ED}"));
        let filler = "h,".repeat((MAX_LINE_LENGTH - pattern.len() - key.len()) / 2);
        let line = format!("{pattern}{filler}{key}\n");
        assert_eq!(without_entries_for(line.as_bytes(), name), (Vec::new(), 1));
        // A name that is itself a pattern cannot be excluded.
        let line = format!("a*,b {ED}\n");
        assert_eq!(without_entries_for(line.as_bytes(), "a*"), (Vec::new(), 1));
    }

    /// A damaged line of ours may have been the host's key, or said that the offered one is revoked.
    #[test]
    fn a_damaged_line_of_our_own_file_is_never_a_new_host() {
        for line in [
            "garbage".to_owned(),
            format!("@revoke a.example.org {ED}"),
            format!("|1|bad|bad {ED}"),
        ] {
            let text = format!("b.example.org {ED}\n{line}\n");
            let files = [(Source::AsyaConnect, text.as_str())];
            match verdict(&files, "a.example.org", 22, ED) {
                Verdict::OwnFileDamaged { lines } => {
                    assert_eq!(lines.len(), 1, "{line}");
                    assert_eq!(lines[0].entry.line, 2);
                }
                other => panic!("{line}: {other:?}"),
            }
            // A host that a sound line names is decided by it.
            assert!(matches!(
                verdict(&files, "b.example.org", 22, ED),
                Verdict::Known(_)
            ));
            assert!(matches!(
                verdict(&files, "b.example.org", 22, EC),
                Verdict::Changed { .. }
            ));
        }
        // The key of the host itself is cut short.
        let text = "a.example.org ssh-ed25519 AAAA\n";
        assert!(matches!(
            verdict(&[(Source::AsyaConnect, text)], "a.example.org", 22, ED),
            Verdict::OwnFileDamaged { .. }
        ));
        // In another file it is only reported, as `ssh` skips it, and however many there are, they do
        // not hide one of ours.
        assert_eq!(
            verdict(&[(Source::User, text)], "a.example.org", 22, ED),
            Verdict::Unknown
        );
        let many = "garbage\n".repeat(2 * MAX_REPORTED_SKIPPED);
        match verdict(
            &[(Source::User, many.as_str()), (Source::AsyaConnect, text)],
            "a.example.org",
            22,
            ED,
        ) {
            Verdict::OwnFileDamaged { lines } => assert_eq!(lines.len(), 1),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_key_is_saved_beside_damaged_lines_only_by_replacing() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("known_hosts");
        fs::write(&own, "garbage\n").unwrap();
        let store = KnownHosts::new(own.clone(), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        let key = PublicKey::from_openssh(ED).unwrap();
        let now = SystemTime::now();
        assert!(matches!(
            store.trust(&target, &key, now),
            Err(KnownHostsError::OwnFileDamaged)
        ));
        assert_eq!(fs::read(&own).unwrap(), b"garbage\n");
        store.replace(&target, &key, now).unwrap();
        assert!(fs::read(&own).unwrap().starts_with(b"garbage\n"));
        assert!(matches!(
            store.check(&target, &offered(ED), now).unwrap().verdict,
            Verdict::Known(_)
        ));
    }

    /// An error from replacing the file says nothing about the file; the file does.
    #[test]
    fn after_an_error_the_file_says_whether_it_was_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let own = OwnFile::find(&path).unwrap().unwrap();
        let plain = || FsError::Io(io::Error::other("x"));
        let lost = || FsError::Unreachable(io::Error::other("x"));
        let two_names = || FsError::TwoNames(io::Error::other("x"));
        for error in [plain(), lost(), two_names()] {
            fs::write(&path, "new").unwrap();
            assert_eq!(own.after_error(error, b"new").unwrap(), Saved::Unconfirmed);
        }
        for before in [Some("old"), None] {
            let _ = fs::remove_file(&path);
            if let Some(before) = before {
                fs::write(&path, before).unwrap();
            }
            assert!(matches!(
                own.after_error(plain(), b"new"),
                Err(KnownHostsError::Write { .. })
            ));
            // The server may still do it: "unchanged" would be a promise nobody can keep.
            for error in [lost(), two_names()] {
                assert!(matches!(
                    own.after_error(error, b"new"),
                    Err(KnownHostsError::SaveUnknown { .. })
                ));
            }
        }
    }

    #[test]
    fn a_change_says_whether_the_disk_confirmed_it() {
        let wanted = if cfg!(windows) {
            Saved::Unconfirmed
        } else {
            Saved::Confirmed
        };
        let dir = tempfile::tempdir().unwrap();
        let store = KnownHosts::new(dir.path().join("known_hosts"), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        let (ed, ec) = (
            PublicKey::from_openssh(ED).unwrap(),
            PublicKey::from_openssh(EC).unwrap(),
        );
        let now = SystemTime::now();
        assert_eq!(store.trust(&target, &ed, now).unwrap(), wanted);
        // Nothing to write, nothing to lose.
        assert_eq!(store.trust(&target, &ed, now).unwrap(), Saved::Confirmed);
        let replaced = store.replace(&target, &ec, now).unwrap();
        assert_eq!((replaced.removed, replaced.saved), (1, wanted));
        let forgotten = store.forget(&target).unwrap();
        assert_eq!((forgotten.removed, forgotten.saved), (1, wanted));
        let nothing = store.forget(&target).unwrap();
        assert_eq!((nothing.removed, nothing.saved), (0, Saved::Confirmed));
    }

    /// Paths can hold the user's name, and the files name the user's hosts.
    #[test]
    fn what_is_written_for_logs_names_no_path_and_no_host() {
        let dir = tempfile::Builder::new()
            .prefix("somebody")
            .tempdir()
            .unwrap();
        let own = dir.path().join("known_hosts");
        fs::write(&own, format!("a.example.org {ED}\n")).unwrap();
        let folder = dir.path().to_path_buf();
        let store = KnownHosts::new(own, vec![folder], vec![]);
        let snapshot = store.snapshot().unwrap();
        assert_eq!(snapshot.unread().len(), 1);
        let target = Target::new("a.example.org", 22).unwrap();
        let check = snapshot.check(&target, &offered(ED), SystemTime::now());
        let text = format!("{store:?} {snapshot:?} {check:?}");
        assert!(!text.contains("somebody"), "{text}");
        assert!(!text.contains("example.org"), "{text}");
    }

    #[test]
    fn non_regular_files_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        fs::create_dir(&folder).unwrap();
        let own = dir.path().join("own");
        for (user, system) in [
            (vec![folder.clone()], vec![]),
            (vec![], vec![folder.clone()]),
        ] {
            let wanted = if system.is_empty() {
                Source::User
            } else {
                Source::System
            };
            let snapshot = KnownHosts::new(own.clone(), user, system)
                .snapshot()
                .unwrap();
            assert_eq!(snapshot.unread().len(), 1);
            assert_eq!(snapshot.unread()[0].source, wanted);
        }
        // Missing ones are no problem.
        let missing = vec![
            dir.path().join("missing"),
            dir.path().join("no").join("such"),
        ];
        let store = KnownHosts::new(own, missing.clone(), missing);
        assert!(store.snapshot().unwrap().unread().is_empty());
        // Our own file unreadable: no verdict at all.
        let store = KnownHosts::new(folder, vec![], vec![]);
        assert!(matches!(
            store.snapshot(),
            Err(KnownHostsError::Read { .. })
        ));
    }

    #[test]
    fn files_too_large_are_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big");
        let file = fs::File::create(&big).unwrap();
        file.set_len(MAX_FILE_SIZE + 1).unwrap();
        drop(file);
        let own = dir.path().join("own");
        let store = KnownHosts::new(own, vec![big.clone()], vec![]);
        assert_eq!(store.snapshot().unwrap().unread().len(), 1);
        let store = KnownHosts::new(big, vec![], vec![]);
        assert!(matches!(
            store.snapshot(),
            Err(KnownHostsError::FileTooLarge { .. })
        ));
    }

    #[test]
    fn the_standard_places() {
        let root = tempfile::tempdir().unwrap();
        let folders = Folders::below(root.path());
        let store = KnownHosts::standard(&folders, root.path());
        assert_eq!(store.own_path(), folders.data.join("known_hosts"));
        let ssh = root.path().join(".ssh");
        assert_eq!(
            store.user,
            [ssh.join("known_hosts"), ssh.join("known_hosts2")]
        );
        assert_eq!(store.system.len(), 2);
        assert!(store.system.iter().all(|path| path.is_absolute()));
        // Looking makes nothing.
        assert!(store.snapshot().is_ok());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn trust_never_adds_a_second_key_for_a_host() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("asya-connect").join("known_hosts");
        let store = KnownHosts::new(own.clone(), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        let ed = PublicKey::from_openssh(ED).unwrap();
        let ec = PublicKey::from_openssh(EC).unwrap();
        store.trust(&target, &ed, SystemTime::now()).unwrap();
        let before = fs::read(&own).unwrap();
        // Another window saved a key first: "trust" must not add a second one.
        assert!(matches!(
            store.trust(&target, &ec, SystemTime::now()),
            Err(KnownHostsError::KeyChangedMeanwhile)
        ));
        assert_eq!(fs::read(&own).unwrap(), before);
        // Trusting the saved key again changes nothing.
        store.trust(&target, &ed, SystemTime::now()).unwrap();
        assert_eq!(fs::read(&own).unwrap(), before);
        // Only replace() supersedes.
        assert_eq!(
            store
                .replace(&target, &ec, SystemTime::now())
                .unwrap()
                .removed,
            1
        );
        assert!(matches!(
            store
                .check(&target, &offered(EC), SystemTime::now())
                .unwrap()
                .verdict,
            Verdict::Known(_)
        ));
        // A revoked key is neither trusted nor saved by replace().
        let mut text = fs::read_to_string(&own).unwrap();
        text.push_str(&format!("@revoked * {ED}\n"));
        fs::write(&own, &text).unwrap();
        let other = Target::new("b.example.org", 22).unwrap();
        assert!(matches!(
            store.trust(&other, &ed, SystemTime::now()),
            Err(KnownHostsError::KeyRevoked)
        ));
        assert!(matches!(
            store.replace(&other, &ed, SystemTime::now()),
            Err(KnownHostsError::KeyRevoked)
        ));
        assert_eq!(fs::read_to_string(&own).unwrap(), text);
    }

    #[test]
    fn leftover_temporary_files_are_removed_under_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let own_dir = dir.path().join("asya-connect");
        fs::create_dir(&own_dir).unwrap();
        let own = own_dir.join("known_hosts");
        // Left by a writer that crashed between creating and renaming: one name as it is really
        // made, and one written down.
        let name = FileName::new("known_hosts").unwrap();
        let made = name.temporary().unwrap().to_str().unwrap().to_owned();
        let leftovers = [made.as_str(), ".known_hosts.0123456789abcdef.tmp"];
        for name in leftovers {
            fs::write(own_dir.join(name), "partial").unwrap();
        }
        // Not ours: other lengths, characters, prefixes or suffixes.
        let others = [
            ".known_hosts.0123456789abcde.tmp",
            ".known_hosts.0123456789abcdef0.tmp",
            ".known_hosts.0123456789abcdeg.tmp",
            ".known_hosts.0123456789ABCDEF.tmp",
            ".known_hosts.0123456789abcdef.tmp~",
            "known_hosts.0123456789abcdef.tmp",
            ".other_file.0123456789abcdef.tmp",
            ".known_hosts.lock.tmp",
        ];
        for (n, name) in others.iter().enumerate() {
            // Two differ only in case, which Windows and macOS do not tell apart.
            if n != 3 || cfg!(target_os = "linux") {
                fs::write(own_dir.join(name), "keep").unwrap();
            }
        }
        // Our name, but a folder: left alone.
        let folder = own_dir.join(".known_hosts.00000000000000ff.tmp");
        fs::create_dir(&folder).unwrap();

        let store = KnownHosts::new(own.clone(), vec![], vec![]);
        let target = Target::new("a.example.org", 22).unwrap();
        // Even an operation that writes nothing cleans up.
        assert_eq!(store.forget(&target).unwrap().removed, 0);
        for name in leftovers {
            assert!(!own_dir.join(name).exists(), "{name}");
        }
        for (n, name) in others.iter().enumerate() {
            if n != 3 || cfg!(target_os = "linux") {
                assert_eq!(fs::read_to_string(own_dir.join(name)).unwrap(), "keep");
            }
        }
        assert!(folder.is_dir());
        // Nothing left to remove the second time.
        let own = OwnFile::find(&own).unwrap().unwrap();
        assert_eq!(own.remove_leftovers().unwrap(), 0);
    }

    #[test]
    fn an_oversized_file_of_ours_fails_closed() {
        let big = vec![b'#'; usize::try_from(MAX_FILE_SIZE).unwrap() + 1];
        assert!(matches!(
            Snapshot::from_contents(vec![(
                Source::AsyaConnect,
                PathBuf::from("own"),
                big.clone()
            )]),
            Err(KnownHostsError::FileTooLarge { .. })
        ));
        let snapshot =
            Snapshot::from_contents(vec![(Source::User, PathBuf::from("user"), big)]).unwrap();
        assert_eq!(snapshot.unread().len(), 1);
    }

    #[test]
    fn revoked_types_are_not_preferred() {
        let configured: Vec<String> = ["ssh-ed25519", "ecdsa-sha2-nistp256"]
            .map(str::to_owned)
            .to_vec();
        let target = Target::new("a.example.org", 22).unwrap();
        // The saved ECDSA key is revoked: nothing is known, the list stays as configured.
        let text = format!("a.example.org {EC}\n@revoked * {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            configured
        );
        let text = format!("a.example.org {EC}\n");
        assert_eq!(
            snapshot_of(&text).order_host_key_algorithms(&target, &configured),
            ["ecdsa-sha2-nistp256", "ssh-ed25519"]
        );
    }

    #[test]
    fn revoked_keys_files_come_first() {
        let list = format!("# revoked\n{ED}\n");
        let text = format!("a.example.org {ED}\n");
        let snapshot = snapshot_of(&text)
            .with_revoked_keys(PathBuf::from("revoked"), list.into_bytes())
            .unwrap();
        let target = Target::new("a.example.org", 22).unwrap();
        match snapshot
            .check(&target, &offered(ED), SystemTime::now())
            .verdict
        {
            Verdict::Revoked { what, entry } => {
                assert_eq!(what, RevokedKey::HostKey);
                assert_eq!(entry.source, Source::RevokedKeys);
                assert_eq!(entry.line, 2);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            snapshot
                .check(&target, &offered(EC), SystemTime::now())
                .verdict,
            Verdict::Changed { .. }
        ));
        // Unusable or missing: no check at all.
        assert!(matches!(
            snapshot_of("").with_revoked_keys(PathBuf::from("r"), b"not a key\n".to_vec()),
            Err(KnownHostsError::RevokedKeysFile { .. })
        ));
        let dir = tempfile::tempdir().unwrap();
        let store = KnownHosts::new(dir.path().join("own"), vec![], vec![])
            .with_revoked_host_keys(vec![dir.path().join("missing")]);
        assert!(matches!(
            store.snapshot(),
            Err(KnownHostsError::RevokedKeysFile { .. })
        ));
    }

    #[test]
    fn brackets_are_refused_in_names() {
        for name in ["[a.example.org]:22", "[::1]", "a]", "["] {
            assert!(Target::new(name, 22).is_err(), "{name}");
        }
    }

    proptest::proptest! {
        /// Removing a host's entries takes exactly that host out of the lines naming it without a
        /// marker, keeps every other byte in order, and removes nothing the second time.
        #[test]
        fn removing_entries_keeps_everything_else(
            picks in proptest::collection::vec(0usize..8, 0..24),
            name in proptest::sample::select(vec!["a.example.org", "b.example.org", "[a.example.org]:2222"]),
            trailing_newline in proptest::bool::ANY,
        ) {
            let pieces = [
                format!("a.example.org {ED}"),
                format!("b.example.org,a.example.org {EC}"),
                format!("@revoked a.example.org {EC}"),
                format!("[a.example.org]:2222 {ED} c"),
                "# comment".to_owned(),
                "garbage".to_owned(),
                format!("*.example.org,!b.example.org {ED}\r"),
                String::new(),
            ];
            // What becomes of a piece that names the host: another line, or none.
            let changed = |pick: usize| match (pick, name) {
                (0, "a.example.org") | (3, "[a.example.org]:2222") => Some(None),
                (1, "a.example.org") => Some(Some(format!("b.example.org {EC}"))),
                (1, "b.example.org") => Some(Some(format!("a.example.org {EC}"))),
                (6, "a.example.org") => Some(Some(format!(
                    "!a.example.org,*.example.org,!b.example.org {ED}\r"
                ))),
                _ => None,
            };
            let (mut text, mut expected, mut count) = (String::new(), String::new(), 0);
            for (n, &pick) in picks.iter().enumerate() {
                let end = if trailing_newline || n + 1 < picks.len() { "\n" } else { "" };
                text.push_str(&format!("{}{end}", pieces[pick]));
                match changed(pick) {
                    None => expected.push_str(&format!("{}{end}", pieces[pick])),
                    Some(line) => {
                        count += 1;
                        if let Some(line) = line {
                            expected.push_str(&format!("{line}{end}"));
                        }
                    }
                }
            }
            let (kept, removed) = without_entries_for(text.as_bytes(), name);
            let kept = String::from_utf8(kept).unwrap();
            proptest::prop_assert_eq!(&kept, &expected);
            proptest::prop_assert_eq!(removed, count);
            proptest::prop_assert_eq!(without_entries_for(kept.as_bytes(), name).1, 0);
        }
    }
}
