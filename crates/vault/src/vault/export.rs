//! Credentials in an encrypted file of their own, to take them elsewhere (docs/VAULT-FORMAT.md, section
//! 14): written from an open vault, read and taken over into one.
//!
//! It is not a vault and cannot be taken for one: another magic, one password of its own, no other way
//! in, and nothing in it about the vault it came from. There is no function here that writes a secret in the
//! clear.
//!
//! A file that is read may be anybody's, who then knows its password too. So everything in it is bounded
//! and checked as something typed is, no entry keeps the id the file gives it, and nothing in the vault is
//! replaced unless the caller says which.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::Path;

use asya_connect_fs::{FileName, Folder, FsError, Privacy, Replace, Synced, place_of, read_file};
use secrecy::SecretString;

use crate::contents::{
    self, Contents, Entry, EntryId, MAX_ENTRIES, MAX_NAME_CHARS, SecretBuf, SecretKind,
    validate_name,
};
use crate::crypto::{self, CHECKSUM_LEN, NONCE_LEN, TAG_LEN};
use crate::error::{Damage, EntryError, VaultError};
use crate::format::{self, MAX_FILE_BYTES, Reader};
use crate::kdf::{self, ARGON2_VERSION, KdfParams, Policy, SALT_LEN};
use crate::store::{self, Saved};
use crate::strength::check_new_password;
use crate::text::Rule;

use super::{Vault, fits, now, password_bytes};

/// The first 8 bytes of every export.
pub const EXPORT_MAGIC: [u8; 8] = *b"ASYCEXP\0";
/// The version of the export format that is written and read.
pub const EXPORT_FORMAT_VERSION: u16 = 1;

/// Everything before the body: magic, version, flags, Argon2's version and costs, salt, nonce, length.
const HEADER_LEN: usize = 8 + 2 + 2 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN + 4;

/// Why credentials could not be exported, or an export not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ExportError {
    /// The file is something else.
    #[error("this file is not an export of Asya Connect")]
    NotAnExport,
    /// It is an export, and damaged.
    #[error("the export is damaged ({0})")]
    Damaged(Damage),
    /// A newer Asya Connect wrote it.
    #[error(
        "the export was written by a newer Asya Connect (format {found}; this version reads format {})",
        EXPORT_FORMAT_VERSION
    )]
    UnsupportedVersion {
        /// The version in the file.
        found: u16,
    },
    /// The password is not the export's, or the file was changed on purpose.
    #[error("the password is not the one of this export")]
    WrongPassword,
    /// Nothing was chosen.
    #[error("no credential was chosen")]
    Nothing,
    /// The file would take the place of the vault, or of one of the files beside it.
    #[error("this is the vault's own place; choose another name or another folder")]
    VaultsPlace,
    /// The file could not be written or read. The system's error is the source.
    #[error("the file could not be {}", if *writing { "written" } else { "read" })]
    File {
        /// It was being written.
        writing: bool,
        /// The system's error.
        #[source]
        source: io::Error,
    },
    /// The vault refused or failed: above all its own password, which an export asks for.
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl From<EntryError> for ExportError {
    fn from(error: EntryError) -> Self {
        Self::Vault(error.into())
    }
}

/// An export that was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "says whether the file is safe on the disk yet"]
pub struct Exported {
    /// How many credentials are in it.
    pub entries: usize,
    /// Whether it is known to outlive a power cut, or a memory stick that is pulled out.
    pub saved: Saved,
}

/// How the password's key is derived, and the nonce of the body. The costs are bounded as a vault's are.
pub(crate) struct ExportHeader {
    pub(crate) params: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    pub(crate) nonce: [u8; NONCE_LEN],
}

/// The parts of an export.
pub(crate) struct ParsedExport<'a> {
    header: ExportHeader,
    aad: &'a [u8],
    body: &'a [u8],
    tag: [u8; TAG_LEN],
}

/// Writes an export: `plaintext` is encrypted in place under the password's key.
pub(crate) fn encode(
    password: &[u8],
    header: &ExportHeader,
    plaintext: &mut SecretBuf,
) -> Result<Vec<u8>, VaultError> {
    let body_len = plaintext.as_slice().len() + TAG_LEN;
    let total = HEADER_LEN + body_len + CHECKSUM_LEN;
    if total > MAX_FILE_BYTES {
        return Err(VaultError::TooLarge);
    }
    let body_len = u32::try_from(body_len).map_err(|_| VaultError::TooLarge)?;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| VaultError::OutOfMemory)?;
    out.extend_from_slice(&EXPORT_MAGIC);
    out.extend_from_slice(&EXPORT_FORMAT_VERSION.to_be_bytes());
    // Flags: none.
    out.extend_from_slice(&[0, 0]);
    out.push(ARGON2_VERSION);
    out.extend_from_slice(&header.params.memory_kib().to_be_bytes());
    out.extend_from_slice(&header.params.passes().to_be_bytes());
    out.extend_from_slice(&header.params.lanes().to_be_bytes());
    out.extend_from_slice(&header.salt);
    out.extend_from_slice(&header.nonce);
    out.extend_from_slice(&body_len.to_be_bytes());
    let key = kdf::derive_kek(password, &header.salt, &header.params)?;
    let tag = crypto::seal(&key, &header.nonce, &out, plaintext.as_mut_slice())?;
    out.extend_from_slice(plaintext.as_slice());
    out.extend_from_slice(&tag);
    let checksum = crypto::checksum(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

/// The error of a reader that is shared with the vault, for an export.
fn of_export(error: VaultError) -> ExportError {
    match error {
        VaultError::Damaged { damage, .. } => ExportError::Damaged(damage),
        error => ExportError::Vault(error),
    }
}

/// Reads an export's structure. The checks come in the vault's order.
pub(crate) fn read_header(bytes: &[u8], policy: Policy) -> Result<ParsedExport<'_>, ExportError> {
    let malformed = |rule| ExportError::Damaged(Damage::Malformed(rule));
    let covered = format::covered(bytes, &EXPORT_MAGIC).map_err(|error| match error {
        VaultError::Damaged {
            damage: Damage::NotAVault,
            ..
        } => ExportError::NotAnExport,
        error => of_export(error),
    })?;
    let mut reader = Reader::after(covered, EXPORT_MAGIC.len());
    let mut read = || -> Result<_, VaultError> {
        let version = reader.u16()?;
        if version != EXPORT_FORMAT_VERSION {
            return Ok(Err(version));
        }
        let (flags, argon2) = (reader.u16()?, reader.u8()?);
        let params = KdfParams::unchecked(reader.u32()?, reader.u32()?, reader.u32()?);
        let header = ExportHeader {
            params,
            salt: reader.array()?,
            nonce: reader.array()?,
        };
        let body_len = reader.u32()?;
        Ok(Ok((flags, argon2, header, body_len)))
    };
    let (flags, argon2, header, body_len) = match read().map_err(of_export)? {
        Ok(read) => read,
        Err(0) => return Err(malformed("format version 0")),
        Err(found) => return Err(ExportError::UnsupportedVersion { found }),
    };
    if flags != 0 {
        return Err(malformed("unknown flags"));
    }
    if argon2 != ARGON2_VERSION {
        return Err(malformed("Argon2 version is not 0x13"));
    }
    let (aad, rest) = covered
        .split_at_checked(HEADER_LEN)
        .ok_or(ExportError::Damaged(Damage::Truncated))?;
    if usize::try_from(body_len) != Ok(rest.len()) {
        return Err(malformed("the body is not as long as it says"));
    }
    let (body, tag) = rest
        .split_last_chunk::<TAG_LEN>()
        .ok_or(malformed("body shorter than its tag"))?;
    header.params.check(policy)?;
    Ok(ParsedExport {
        header,
        aad,
        body,
        tag: *tag,
    })
}

/// Reads what is encrypted in an export.
pub(crate) fn read_contents(plaintext: &[u8]) -> Result<Vec<Entry>, ExportError> {
    let contents = contents::decode(plaintext).map_err(ExportError::Damaged)?;
    if !contents.security_keys.is_empty() {
        return Err(ExportError::Damaged(Damage::InvalidContents(
            "security keys in an export",
        )));
    }
    Ok(contents.entries)
}

/// The entries of an export's bytes.
pub(crate) fn open(
    bytes: &[u8],
    password: &SecretString,
    policy: Policy,
) -> Result<Vec<Entry>, ExportError> {
    let parsed = read_header(bytes, policy)?;
    let header = &parsed.header;
    let key = kdf::derive_kek(password_bytes(password)?, &header.salt, &header.params)?;
    let mut plaintext = SecretBuf::with_capacity(parsed.body.len())?;
    plaintext.extend(parsed.body)?;
    crypto::open(
        &key,
        &header.nonce,
        parsed.aad,
        plaintext.as_mut_slice(),
        &parsed.tag,
    )
    .map_err(|_| ExportError::WrongPassword)?;
    read_contents(plaintext.as_slice())
}

/// An export that was read: its decrypted entries, in wiped types. Dropped, it is gone.
pub struct Import {
    entries: Vec<Entry>,
}

impl fmt::Debug for Import {
    /// Without names: they say whom the user connects to.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Import")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Whether the vault has a credential of the same name as one in an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// No.
    No,
    /// Yes, with the same secret and the same notes: there is nothing to take over.
    Same,
    /// Yes, and it is another.
    Other,
}

/// A credential in an export, without its secret.
#[derive(Clone, PartialEq, Eq)]
pub struct ImportItem {
    /// Its name in the export.
    pub name: String,
    /// What kind of secret it has.
    pub kind: SecretKind,
    /// The user name that belongs to it.
    pub user: Option<String>,
    /// Whether the vault has one of this name.
    pub taken: Taken,
    /// A name that is free in the vault and in the export; the same one unless it is taken.
    pub free_name: String,
    /// Why it cannot be taken over at all, as a text in it that could not have been typed.
    pub problem: Option<EntryError>,
}

impl fmt::Debug for ImportItem {
    /// Without names.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportItem")
            .field("kind", &self.kind)
            .field("taken", &self.taken)
            .field("problem", &self.problem)
            .finish_non_exhaustive()
    }
}

/// What becomes of one credential of an export.
#[derive(Clone, PartialEq, Eq)]
pub enum Take {
    /// Nothing.
    Leave,
    /// It is added under this name, which must be free.
    As(String),
    /// Its secret and its notes take the place of those of the vault's credential with its name, which
    /// keeps its id.
    Replace,
}

impl fmt::Debug for Take {
    /// Without the name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Leave => "Leave",
            Self::As(_) => "As(..)",
            Self::Replace => "Replace",
        })
    }
}

/// What an import changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Imported {
    /// So many were added.
    pub added: usize,
    /// So many were replaced.
    pub replaced: usize,
}

impl Import {
    /// Reads the export at `path`, which the user chose: links in it are followed. This derives a key from
    /// the password: call it off the interface thread.
    ///
    /// # Errors
    /// [`ExportError`].
    pub fn open(path: &Path, password: &SecretString) -> Result<Self, ExportError> {
        Self::open_impl(path, password, Policy::Production)
    }

    pub(crate) fn open_impl(
        path: &Path,
        password: &SecretString,
        policy: Policy,
    ) -> Result<Self, ExportError> {
        let bytes = match read_file(path, MAX_FILE_BYTES as u64) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return Err(file(false)(FsError::NotFound)),
            Err(FsError::TooLarge { .. }) => return Err(ExportError::Damaged(Damage::TooLarge)),
            Err(error) => return Err(file(false)(error)),
        };
        open(&bytes, password, policy).map(|entries| Self { entries })
    }

    /// What is in it, by name, and how it goes with `vault` as that is now.
    #[must_use]
    pub fn items(&self, vault: &Vault) -> Vec<ImportItem> {
        let mut names: BTreeSet<String> = vault
            .entries()
            .chain(&self.entries)
            .map(|entry| entry.name.clone())
            .collect();
        self.entries
            .iter()
            .map(|entry| {
                let taken = match vault.entry(&entry.name) {
                    None => Taken::No,
                    Some(own)
                        if own.notes == entry.notes
                            && contents::is_same_secret(&own.secret, &entry.secret) =>
                    {
                        Taken::Same
                    }
                    Some(_) => Taken::Other,
                };
                let free_name = match taken {
                    Taken::No => entry.name.clone(),
                    _ => free_name(&entry.name, &names),
                };
                names.insert(free_name.clone());
                ImportItem {
                    name: entry.name.clone(),
                    kind: entry.kind(),
                    user: entry.secret.user().map(str::to_owned),
                    taken,
                    free_name,
                    problem: entry.check(Rule::Write).err(),
                }
            })
            .collect()
    }
}

/// `name (2)`, or the next that is not in `names`.
fn free_name(name: &str, names: &BTreeSet<String>) -> String {
    let mut number = 2_usize;
    loop {
        let end = format!(" ({number})");
        let room = MAX_NAME_CHARS.saturating_sub(end.chars().count());
        let start: String = name.chars().take(room).collect();
        let free = format!("{}{end}", start.trim_end());
        // There are fewer names than numbers.
        if !names.contains(&free) {
            return free;
        }
        number += 1;
    }
}

fn file(writing: bool) -> impl FnOnce(FsError) -> ExportError {
    move |error| ExportError::File {
        writing,
        source: error.into(),
    }
}

impl Vault {
    /// Writes credentials to a new export at `to`, which the user chose, encrypted under `export_password`;
    /// a file that is there is replaced. `only` are the ids of those that go in it; without it, all do.
    ///
    /// An export takes every secret away at once, so the vault's own `password` is asked for it, though the
    /// vault is open. Nothing in the vault changes. Two key derivations: call it off the interface
    /// thread. `params` as for [`Vault::create`].
    ///
    /// # Errors
    /// [`ExportError`]: [`VaultError::WrongPassword`] inside it is the vault's password,
    /// [`VaultError::EmptyPassword`] either, and [`VaultError::PasswordTooShort`] the export's. No file is
    /// left then, and one that was there is as it was.
    pub fn export(
        &self,
        password: &SecretString,
        only: Option<&BTreeSet<EntryId>>,
        export_password: &SecretString,
        params: KdfParams,
        to: &Path,
    ) -> Result<Exported, ExportError> {
        params.check(self.policy)?;
        check_new_password(export_password)?;
        let export_password = password_bytes(export_password)?;
        let entries: Vec<&Entry> = self
            .entries()
            .filter(|entry| only.is_none_or(|only| only.contains(&entry.id)))
            .collect();
        if entries.is_empty() {
            return Err(ExportError::Nothing);
        }
        if only.is_some_and(|only| only.len() != entries.len()) {
            return Err(EntryError::NotFound.into());
        }
        // Before the seconds of the key derivations.
        let (folder, name) = self.place_for_export(to)?;
        self.check_password(password)?;
        let header = ExportHeader {
            params,
            salt: crypto::random()?,
            nonce: crypto::random()?,
        };
        let mut plaintext = contents::encode_entries(&entries)?;
        let bytes = encode(export_password, &header, &mut plaintext)?;
        let written = folder
            .write(&name, &bytes, Replace::Existing)
            .map_err(file(true))?;
        Ok(Exported {
            entries: entries.len(),
            saved: match written.folder {
                Synced::Done => Saved::Confirmed,
                Synced::NotOffered | Synced::Failed => Saved::Unconfirmed,
            },
        })
    }

    /// Opens the folder an export goes to. Where the folder allows it, nobody else can read the file; a
    /// memory stick, or a folder others may write to, does not, and what protects the export there is its
    /// password.
    fn place_for_export(&self, to: &Path) -> Result<(Folder, FileName), ExportError> {
        let place = place_of(to).map_err(file(true))?;
        let folder = match Folder::open(&place.folder, Privacy::Private) {
            Err(FsError::NoRights | FsError::Unsafe(_)) => {
                Folder::open(&place.folder, Privacy::AsTheFolder)
            }
            opened => opened,
        }
        .map_err(file(true))?;
        if store::is_own_place(&self.paths, &folder, &place.name) {
            return Err(ExportError::VaultsPlace);
        }
        Ok((folder, place.name))
    }

    /// Takes credentials over from an export, all that `takes` says or, on an error, none: `takes` has one
    /// answer for each of [`Import::items`], in their order. Those that are added get ids of their own, and
    /// keep their times. `import` is empty after it, unless this fails.
    ///
    /// # Errors
    /// [`EntryError::NotFound`] when `takes` does not fit, or nothing is there to replace;
    /// [`EntryError::DuplicateName`], [`EntryError::InvalidName`] and the other checks of what is taken;
    /// [`EntryError::TooManyEntries`]; [`VaultError::TooLarge`], [`VaultError::Random`].
    pub fn import(&mut self, import: &mut Import, takes: &[Take]) -> Result<Imported, VaultError> {
        if takes.len() != import.entries.len() {
            return Err(EntryError::NotFound.into());
        }
        // Everything that can fail comes first.
        let mut names = BTreeSet::new();
        let mut ids = Vec::new();
        let (mut count, mut len) = (self.contents.entries.len(), self.entries_len);
        for (entry, take) in import.entries.iter().zip(takes) {
            let name = match take {
                Take::Leave => continue,
                Take::As(name) => {
                    if self.contents.position(name).is_ok() || !names.insert(name.as_str()) {
                        return Err(EntryError::DuplicateName.into());
                    }
                    ids.push(EntryId::random()?);
                    count += 1;
                    name
                }
                Take::Replace => {
                    let own = self.entry(&entry.name).ok_or(EntryError::NotFound)?;
                    len = len.saturating_sub(contents::entry_len(own)?);
                    &entry.name
                }
            };
            validate_name(name)?;
            entry.check_but_name(Rule::Write)?;
            // With the longest times there are, as they are not known yet.
            len = len.saturating_add(contents::entry_len_as(entry, name, u64::MAX)?);
        }
        if count > MAX_ENTRIES {
            return Err(EntryError::TooManyEntries { max: MAX_ENTRIES }.into());
        }
        fits(len, count)?;

        let (mut imported, mut ids) = (Imported::default(), ids.into_iter());
        for (entry, take) in std::mem::take(&mut import.entries).into_iter().zip(takes) {
            match take {
                Take::Leave => {}
                Take::As(name) => {
                    if let (Some(id), Err(at)) = (ids.next(), self.contents.position(name)) {
                        let name = name.clone();
                        self.contents
                            .entries
                            .insert(at, Entry { id, name, ..entry });
                        imported.added += 1;
                    }
                }
                Take::Replace => {
                    let at = self.contents.position(&entry.name).ok();
                    if let Some(own) = at.and_then(|at| self.contents.entries.get_mut(at)) {
                        own.secret = entry.secret;
                        own.notes = entry.notes;
                        own.modified = now();
                        imported.replaced += 1;
                    }
                }
            }
        }
        if imported != Imported::default() {
            // Each was counted above, so none fails.
            let lens = self.contents.entries.iter().map(contents::entry_len);
            self.entries_len = lens.filter_map(Result::ok).sum();
            self.dirty = true;
        }
        Ok(imported)
    }
}

#[cfg(test)]
mod tests;
