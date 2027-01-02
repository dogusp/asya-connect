//! Access lists. Windows copies them to us as bytes (`raw::security_of`), and they are read here
//! without unsafe code (Microsoft, `[MS-DTYP]` 2.4).

use std::fmt::Write as _;
use std::fs::File;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::{INHERIT_ONLY_ACE, INHERITED_ACE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA,
    READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::{Role, Say, say};
use crate::entry::{Entry, EntryKind, Others, Rights};
use crate::error::{FsError, Unsafe, UnsafeWhy};
use crate::file::{Dir, from_io, open_to_look};
use crate::name::FileName;
use crate::raw::{self, Descriptor, Security};
use crate::volume;

/// What lets somebody do more than add files of their own: remove and rename what is there, or give
/// themselves every right.
///
/// Not among them: `FILE_WRITE_ATTRIBUTES` and `FILE_WRITE_EA`, which `C:\ProgramData` gives every
/// user. They change the folder's times and marks. The first (and `FILE_ADD_FILE` just as well) is
/// also all it takes to make a folder a junction, but only an **empty** one (`[MS-FSA]` 2.1.5.10.37,
/// `FSCTL_SET_REPARSE_POINT`). A folder above an open one of ours is not empty, and stays so, as only
/// these rights, here or on what is in it, could empty it; [`is_there`] sees that ours is really in it.
const TAKING_OVER: u32 =
    DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
/// What lets somebody change anything, for a folder that may well be empty and for a program. In a
/// file the two rights to add are those to write and to append.
const CHANGING: u32 =
    TAKING_OVER | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

/// The access list of a private file or folder: the user and the system itself, nobody else, and
/// nothing from the folder above (`P`). What is made in the folder gets the same (`OICI`).
pub(crate) fn private_list(kind: EntryKind) -> Result<Descriptor, FsError> {
    let me = Sid::me()?;
    Descriptor::from_text(&private_text(&me, kind)).map_err(from_io)
}

fn private_text(me: &Sid, kind: EntryKind) -> String {
    let inherit = if kind == EntryKind::Folder {
        "OICI"
    } else {
        ""
    };
    let me = me.to_text();
    format!("D:P(A;{inherit};FA;;;{me})(A;{inherit};FA;;;SY)")
}

/// Opens what is behind a handle again to read, or also write, its access list.
fn with_rights(
    handle: BorrowedHandle<'_>,
    access: u32,
) -> Result<std::os::windows::io::OwnedHandle, FsError> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    raw::reopen(handle, access | FILE_READ_ATTRIBUTES, flags).map_err(from_io)
}

fn security_of(handle: BorrowedHandle<'_>) -> Result<Security, FsError> {
    raw::security_of(with_rights(handle, READ_CONTROL)?.as_handle()).map_err(from_io)
}

/// Checks the private folder itself.
pub(super) fn check(dir: &Dir, path: &Path) -> Result<(), FsError> {
    check_handle(dir.handle(), path, Role::Private)
}

/// Whether the open folder really is at `path`, which has no links in it. An empty folder on the way
/// can have been made a junction to another folder of the user since the path was looked up; then the
/// folders above that are checked would not be those that lead to the open one.
pub(super) fn is_there(dir: &Dir, path: &Path) -> Result<(), FsError> {
    if raw::path_of(dir.handle()).map_err(from_io)? == path {
        Ok(())
    } else {
        Err(FsError::Link)
    }
}

/// Checks a folder above it, or a program or a folder above that.
pub(crate) fn check_path(path: &Path, role: Role) -> Result<(), FsError> {
    check_handle(open_to_look(path)?.as_handle(), path, role)
}

pub(crate) fn check_handle(
    handle: BorrowedHandle<'_>,
    path: &Path,
    role: Role,
) -> Result<(), FsError> {
    match judge(&security_of(handle)?, &Sid::me()?, role)? {
        None => Ok(()),
        Some(why) => Err(Unsafe::error(path, why)),
    }
}

/// Whether this process runs as Windows itself (`SYSTEM`, `S-1-5-18`), whatever that account is called
/// in the system's language.
pub(crate) fn runs_as_system() -> Result<bool, FsError> {
    Ok(Sid::me()?.is_system())
}

/// What is wrong with a file or folder with this owner and list, if anything.
fn judge(security: &Security, me: &Sid, role: Role) -> Result<Option<UnsafeWhy>, FsError> {
    let trusted = |sid: &Sid| sid == me || sid.administers();
    if !trusted(&Sid::from_bytes(&security.owner)?) {
        return Ok(Some(UnsafeWhy::OtherOwner));
    }
    let Some(list) = &security.list else {
        return Ok(Some(UnsafeWhy::NoAccessList));
    };
    let counted = match role {
        Role::Private | Role::Program => CHANGING,
        Role::Above => TAKING_OVER,
    };
    let others_write = entries(list)?.iter().any(|entry| {
        // One that is only for what is made in the folder says nothing about the folder. What we
        // make there has a list of its own.
        entry.allows && !entry.inherit_only && entry.rights & counted != 0 && !entry.is_for(trusted)
    });
    Ok(others_write.then_some(UnsafeWhy::OthersMayWrite))
}

/// Whether nobody but the user and who administers the computer has any right, now or to what is made
/// in the folder later.
fn is_private(security: &Security, me: &Sid) -> Result<bool, FsError> {
    let Some(list) = &security.list else {
        return Ok(false);
    };
    let trusted = |sid: &Sid| sid == me || sid.administers() || *sid == Sid::creator_owner();
    Ok(entries(list)?
        .iter()
        .all(|entry| !entry.allows || entry.rights == 0 || entry.is_for(trusted)))
}

/// Gives a file or folder the private list if it lets anybody else in. One that does not keeps its
/// own.
fn make_private(handle: BorrowedHandle<'_>, kind: EntryKind, path: &Path) -> Result<(), FsError> {
    let security = security_of(handle)?;
    let me = Sid::me()?;
    let owner = Sid::from_bytes(&security.owner)?;
    // What an administrator makes with full rights belongs to the group `Administrators`.
    if owner != me && !owner.administers() {
        return Err(Unsafe::error(path, UnsafeWhy::OtherOwner));
    }
    if is_private(&security, &me)? {
        return Ok(());
    }
    let handle = with_rights(handle, READ_CONTROL | WRITE_DAC)?;
    raw::set_private(handle.as_handle(), &private_list(kind)?).map_err(from_io)
}

/// Takes from a folder of the user, and from what takes its rights from it, what others may do.
pub(crate) fn tighten(dir: &Dir, path: &Path) -> Result<(), FsError> {
    match say(dir)? {
        Say::Checked => make_private(dir.handle(), EntryKind::Folder, path),
        Say::Nothing => Ok(()),
    }
}

/// What others can do with the file `name`, which was just seen to be one.
pub(crate) fn others(dir: &Dir, name: &FileName, path: &Path) -> Result<Others, FsError> {
    if say(dir)? == Say::Nothing {
        // The server's users are not this computer's.
        return Err(FsError::ServerDecides);
    }
    others_by_list(dir, name, path)
}

/// [`others`], believing the list whoever keeps it.
pub(crate) fn others_by_list(dir: &Dir, name: &FileName, path: &Path) -> Result<Others, FsError> {
    could(
        &security_of(dir.entry(name, 0)?.as_handle())?,
        &Sid::me()?,
        path,
    )
}

/// What a file's owner and access list let others do. Without a list, everybody does everything.
fn could(security: &Security, me: &Sid, path: &Path) -> Result<Others, FsError> {
    match judge(security, me, Role::Private)? {
        Some(UnsafeWhy::OtherOwner) => Err(Unsafe::error(path, UnsafeWhy::OtherOwner)),
        Some(_) => Ok(Others::Write),
        None if is_private(security, me)? => Ok(Others::Nothing),
        None => Ok(Others::Read),
    }
}

/// Makes the file `name`, which was just looked at, the user's alone, and sees that the user can read
/// and write it.
pub(crate) fn secure(
    dir: &Dir,
    name: &FileName,
    found: &Entry,
    path: &Path,
) -> Result<(), FsError> {
    if found.links > 1 {
        return Err(Unsafe::error(path, UnsafeWhy::SecondName));
    }
    if say(dir)? == Say::Checked {
        make_private(dir.entry(name, 0)?.as_handle(), EntryKind::File, path)?;
    }
    dir.entry(name, GENERIC_READ | GENERIC_WRITE).map(drop)
}

/// An open lock file becomes the user's alone: whoever can open it can keep the user waiting.
pub(super) fn own(file: &File, path: &Path) -> Result<(), FsError> {
    make_private(file.as_handle(), EntryKind::File, path)
}

/// Gives the file that will replace `name` the rights that were given to that file itself. What it
/// takes from the folder the new one takes from there too.
///
/// It needs the right to change rights, which a share can keep back: then the file cannot be saved,
/// rather than be open to more people than before.
pub(crate) fn keep(dir: &Dir, name: &FileName, new: &File) -> Result<(), FsError> {
    let old = match dir.entry(name, 0) {
        Ok(old) => old,
        Err(FsError::NotFound) => return Ok(()),
        Err(error) => return Err(error),
    };
    if volume::volume(dir)?.rights == Rights::NotKept {
        return Ok(());
    }
    let security = security_of(old.as_handle())?;
    let Some(list) = &security.list else {
        return Ok(());
    };
    let Some(own) = own_entries(list, security.protected)? else {
        return Ok(());
    };
    let new = with_rights(new.as_handle(), READ_CONTROL | WRITE_DAC)?;
    raw::set_list(new.as_handle(), &own, security.protected).map_err(from_io)
}

/// A new file whose access list may keep even its owner from removing it: an old file's list that
/// denies "delete", in a folder that does not let the user remove whatever is in it.
#[derive(Debug)]
pub(crate) struct Held;

impl Held {
    /// Always one: whether it can be removed shows when it is tried. The file is not kept open, as
    /// Windows settles its times when it is closed.
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same signature as on Linux and macOS, where few files are held"
    )]
    pub(crate) fn of(_file: &File) -> Option<Self> {
        Some(Self)
    }

    /// Gives the file, which is still called `name` in `dir`, the list of a private one. Its owner may
    /// always do that.
    pub(crate) fn let_go(self, dir: &Dir, name: &FileName) -> Result<(), FsError> {
        let file = dir.entry(name, READ_CONTROL | WRITE_DAC)?;
        raw::set_private(file.as_handle(), &private_list(EntryKind::File)?).map_err(from_io)
    }
}

/// A user or group (`SID`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sid(Vec<u8>);

impl Sid {
    /// Revision, number of parts, and 6 bytes of authority.
    const HEAD: usize = 8;

    /// Who this process runs as.
    fn me() -> Result<Self, FsError> {
        Self::from_bytes(&raw::my_sid().map_err(from_io)?)
    }

    /// Reads one from the beginning of `bytes`.
    fn from_bytes(bytes: &[u8]) -> Result<Self, FsError> {
        let parts = usize::from(*bytes.get(1).ok_or_else(damaged)?);
        bytes
            .get(..Self::HEAD + parts * 4)
            .filter(|sid| sid.first() == Some(&1))
            .map(|sid| Self(sid.to_vec()))
            .ok_or_else(damaged)
    }

    fn new(authority: u8, parts: &[u32]) -> Self {
        // At most 15 parts by definition, and five here.
        let count = u8::try_from(parts.len()).unwrap_or(u8::MAX);
        let mut sid = vec![1, count, 0, 0, 0, 0, 0, authority];
        sid.extend(parts.iter().flat_map(|part| part.to_le_bytes()));
        Self(sid)
    }

    /// `CREATOR OWNER`: whoever makes something in a folder; only in lists for what is made.
    fn creator_owner() -> Self {
        Self::new(3, &[0])
    }

    fn is_system(&self) -> bool {
        *self == Self::new(5, &[18])
    }

    /// Whether it is the system or those who administer the computer, who can do everything anyway:
    /// `SYSTEM`, `Administrators`, `TrustedInstaller` (the system's own files and `C:\` belong to it);
    /// or `OWNER RIGHTS`, which is the owner, who is checked.
    fn administers(&self) -> bool {
        const NT: u8 = 5;
        let trusted_installer = [
            80,
            956_008_885,
            3_418_522_649,
            1_831_038_044,
            1_853_292_631,
            2_271_478_464,
        ];
        self.is_system()
            || *self == Self::new(NT, &[32, 544])
            || *self == Self::new(NT, &trusted_installer)
            || *self == Self::new(3, &[4])
    }

    /// `S-1-5-21-…`
    fn to_text(&self) -> String {
        let authority = self
            .0
            .get(2..Self::HEAD)
            .unwrap_or_default()
            .iter()
            .fold(0_u64, |number, &byte| (number << 8) | u64::from(byte));
        let mut text = format!("S-1-{authority}");
        for part in self.0.get(Self::HEAD..).unwrap_or_default().chunks_exact(4) {
            let part = u32::from_le_bytes([part[0], part[1], part[2], part[3]]);
            // Writing to a `String` does not fail.
            let _ = write!(text, "-{part}");
        }
        text
    }
}

fn damaged() -> FsError {
    FsError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "the access list is damaged",
    ))
}

/// One entry of an access list.
struct ListEntry<'a> {
    bytes: &'a [u8],
    allows: bool,
    inherit_only: bool,
    inherited: bool,
    rights: u32,
    /// Who it is for; `None` for a kind of entry this does not know, which then is for anybody.
    who: Option<Sid>,
}

impl ListEntry<'_> {
    fn is_for(&self, trusted: impl Fn(&Sid) -> bool) -> bool {
        self.who.as_ref().is_some_and(trusted)
    }
}

/// The size of an access list's head: revision, size, number of entries.
const LIST_HEAD: usize = 8;

/// Reads the entries of an access list.
fn entries(list: &[u8]) -> Result<Vec<ListEntry<'_>>, FsError> {
    /// The kinds of entries: allowed, denied, and both with a condition.
    const ALLOWED: u8 = 0;
    const DENIED: u8 = 1;
    const ALLOWED_IF: u8 = 9;
    const DENIED_IF: u8 = 10;
    /// Kinds that only say what is written to a log, and labels.
    const NO_RIGHTS: [u8; 4] = [2, 13, 17, 18];
    let short = |at: usize, from: &[u8]| -> Result<u16, FsError> {
        let bytes = from.get(at..at + 2).ok_or_else(damaged)?;
        Ok(u16::from_le_bytes(bytes.try_into().map_err(|_| damaged())?))
    };
    let count = short(4, list)?;
    let mut rest = list.get(LIST_HEAD..).ok_or_else(damaged)?;
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let size = usize::from(short(2, rest)?);
        if size < 8 {
            return Err(damaged());
        }
        let (bytes, after) = rest.split_at_checked(size).ok_or_else(damaged)?;
        rest = after;
        let (kind, flags) = (bytes[0], u32::from(bytes[1]));
        let rights = bytes[4..8].try_into().map_err(|_| damaged())?;
        entries.push(ListEntry {
            bytes,
            allows: !matches!(kind, DENIED | DENIED_IF) && !NO_RIGHTS.contains(&kind),
            inherit_only: flags & INHERIT_ONLY_ACE != 0,
            inherited: flags & INHERITED_ACE != 0,
            rights: u32::from_le_bytes(rights),
            who: match kind {
                ALLOWED | DENIED | ALLOWED_IF | DENIED_IF => Some(Sid::from_bytes(&bytes[8..])?),
                _ => None,
            },
        });
    }
    Ok(entries)
}

/// The list without what came from the folder above; `None` when there is nothing else in it. A
/// protected list takes nothing from there, and is kept whole, an empty one too.
fn own_entries(list: &[u8], protected: bool) -> Result<Option<Vec<u8>>, FsError> {
    let entries = entries(list)?;
    let own: Vec<&ListEntry<'_>> = entries
        .iter()
        .filter(|entry| protected || !entry.inherited)
        .collect();
    if own.is_empty() && !protected {
        return Ok(None);
    }
    let size = LIST_HEAD + own.iter().map(|entry| entry.bytes.len()).sum::<usize>();
    let mut made = Vec::with_capacity(size);
    // The revision stays; the fields are those of `ACL`.
    made.extend([*list.first().ok_or_else(damaged)?, 0]);
    made.extend(u16::try_from(size).map_err(|_| damaged())?.to_le_bytes());
    made.extend(
        u16::try_from(own.len())
            .map_err(|_| damaged())?
            .to_le_bytes(),
    );
    made.extend([0, 0]);
    for entry in own {
        made.extend(entry.bytes);
    }
    Ok(Some(made))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Privacy;
    use crate::file::Links;

    const ALL: u32 = 0x001F_01FF;
    const READ: u32 = 0x0012_0089;
    /// "Modify", as the Explorer calls it.
    const MODIFY: u32 = 0x0013_01BF;

    fn me() -> Sid {
        Sid::new(5, &[21, 1, 2, 3, 1001])
    }

    fn users() -> Sid {
        Sid::new(5, &[32, 545])
    }

    fn system() -> Sid {
        Sid::new(5, &[18])
    }

    fn entry(kind: u8, flags: u32, rights: u32, who: &Sid) -> Vec<u8> {
        let size = u16::try_from(8 + who.0.len()).unwrap();
        let mut entry = vec![kind, u8::try_from(flags).unwrap()];
        entry.extend(size.to_le_bytes());
        entry.extend(rights.to_le_bytes());
        entry.extend(&who.0);
        entry
    }

    fn list(entries: &[Vec<u8>]) -> Vec<u8> {
        let size = 8 + entries.iter().map(Vec::len).sum::<usize>();
        let mut list = vec![2, 0];
        list.extend(u16::try_from(size).unwrap().to_le_bytes());
        list.extend(u16::try_from(entries.len()).unwrap().to_le_bytes());
        list.extend([0, 0]);
        list.extend(entries.concat());
        list
    }

    fn security(owner: &Sid, entries: &[Vec<u8>]) -> Security {
        Security {
            owner: owner.0.clone(),
            list: Some(list(entries)),
            protected: false,
        }
    }

    #[test]
    fn the_system_is_known_by_its_number() {
        assert!(system().is_system() && system().administers());
        for other in [
            me(),
            users(),
            Sid::new(5, &[32, 544]),
            Sid::new(5, &[18, 1]),
        ] {
            assert!(!other.is_system(), "{}", other.to_text());
        }
        // No test runs as Windows itself.
        assert!(!runs_as_system().unwrap());
    }

    #[test]
    fn identities_are_written_as_windows_writes_them() {
        assert_eq!(me().to_text(), "S-1-5-21-1-2-3-1001");
        assert_eq!(
            private_text(&me(), EntryKind::Folder),
            "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)"
        );
        assert_eq!(
            private_text(&me(), EntryKind::File),
            "D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
        assert!(Sid::from_bytes(&[]).is_err());
        assert!(Sid::from_bytes(&[1, 2, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn a_folder_others_can_change_is_not_private() {
        let judged = |security: &Security, role| judge(security, &me(), role).unwrap();
        let mine = [entry(0, 0, ALL, &me()), entry(0, 0, ALL, &system())];
        for role in [Role::Private, Role::Above, Role::Program] {
            assert_eq!(judged(&security(&me(), &mine), role), None);
            assert_eq!(judged(&security(&system(), &mine), role), None);
            assert_eq!(
                judged(&security(&users(), &mine), role),
                Some(UnsafeWhy::OtherOwner)
            );
            let open = security(&me(), &[entry(0, 0, MODIFY, &users())]);
            assert_eq!(judged(&open, role), Some(UnsafeWhy::OthersMayWrite));
            // Reading, forbidding, and what is only for things made later.
            let harmless = [
                entry(0, 0, READ, &users()),
                entry(1, 0, ALL, &users()),
                entry(0, INHERIT_ONLY_ACE, ALL, &users()),
            ];
            assert_eq!(judged(&security(&me(), &harmless), role), None);
            // A kind of entry that is not known is not taken for harmless.
            let unknown = security(&me(), &[entry(5, 0, ALL, &me())]);
            assert_eq!(judged(&unknown, role), Some(UnsafeWhy::OthersMayWrite));
            let none = Security {
                list: None,
                ..security(&me(), &[])
            };
            assert_eq!(judged(&none, role), Some(UnsafeWhy::NoAccessList));
        }
    }

    #[test]
    fn what_others_could_do_with_a_file() {
        let asked = |security: &Security| could(security, &me(), Path::new("file"));
        let mine = entry(0, 0, ALL, &me());
        for (theirs, wanted) in [
            (None, Others::Nothing),
            (Some(entry(1, 0, ALL, &users())), Others::Nothing),
            (Some(entry(0, 0, READ, &users())), Others::Read),
            (Some(entry(0, 0, MODIFY, &users())), Others::Write),
            // To append is to change; `WRITE_DAC` is every right.
            (
                Some(entry(0, 0, FILE_ADD_SUBDIRECTORY, &users())),
                Others::Write,
            ),
            (Some(entry(0, 0, WRITE_DAC, &users())), Others::Write),
        ] {
            let list: Vec<_> = std::iter::once(mine.clone()).chain(theirs).collect();
            assert_eq!(asked(&security(&me(), &list)).unwrap(), wanted);
            assert!(matches!(
                asked(&security(&users(), &list)),
                Err(FsError::Unsafe(_))
            ));
        }
        let none = Security {
            list: None,
            ..security(&me(), &[])
        };
        assert_eq!(asked(&none).unwrap(), Others::Write);
    }

    #[test]
    fn others_may_add_folders_above_but_nothing_to_a_program() {
        // `C:\` lets every user of the computer make folders.
        let adding = security(&system(), &[entry(0, 0, FILE_ADD_SUBDIRECTORY, &users())]);
        assert_eq!(judge(&adding, &me(), Role::Above).unwrap(), None);
        for role in [Role::Private, Role::Program] {
            assert_eq!(
                judge(&adding, &me(), role).unwrap(),
                Some(UnsafeWhy::OthersMayWrite)
            );
        }
    }

    /// The lists of `C:\` after an installation, as the security guides for Windows 11 (V-253274) and
    /// Windows Server 2022 (V-254252) give them (Microsoft's repository PowerStig).
    #[test]
    fn what_windows_lets_everybody_do_in_c_is_fine_above_and_not_beside_a_program() {
        const FULL: u32 = ALL;
        const READ_EXECUTE: u32 = 0x0012_00A9;
        let inherit_only = INHERIT_ONLY_ACE;
        let administrators = Sid::new(5, &[32, 544]);
        let authenticated = Sid::new(5, &[11]);
        let installer = Sid::new(
            5,
            &[
                80,
                956_008_885,
                3_418_522_649,
                1_831_038_044,
                1_853_292_631,
                2_271_478_464,
            ],
        );
        let common = [
            entry(0, 0, FULL, &administrators),
            entry(0, 0, FULL, &system()),
            entry(0, 0, READ_EXECUTE, &users()),
        ];
        let of_windows_11 = [
            entry(0, inherit_only, MODIFY, &authenticated),
            entry(0, 0, FILE_ADD_SUBDIRECTORY, &authenticated),
        ];
        let of_server_2022 = [
            entry(0, 0, FILE_ADD_SUBDIRECTORY, &users()),
            entry(0, inherit_only, FILE_ADD_FILE, &users()),
            entry(0, inherit_only, FULL, &Sid::creator_owner()),
        ];
        for own in [of_windows_11.to_vec(), of_server_2022.to_vec()] {
            let list = security(&installer, &[common.to_vec(), own].concat());
            assert_eq!(judge(&list, &me(), Role::Above).unwrap(), None);
            for role in [Role::Private, Role::Program] {
                assert_eq!(
                    judge(&list, &me(), role).unwrap(),
                    Some(UnsafeWhy::OthersMayWrite)
                );
            }
        }
    }

    /// `C:\ProgramData` lets every user add, and change marks (`icacls`: `(CI)(WD,AD,WEA,WA)`), and what
    /// is made in it takes that from there.
    #[test]
    fn what_windows_lets_everybody_do_in_program_data_is_fine_above_only() {
        const MARKS: u32 = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
        let list = |rights| {
            let entries = [
                entry(0, 0, ALL, &system()),
                entry(0, INHERIT_ONLY_ACE, ALL, &Sid::creator_owner()),
                entry(0, 0, READ, &users()),
                entry(0, 0, rights, &users()),
            ];
            security(&system(), &entries)
        };
        for rights in [MARKS, MARKS | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY] {
            assert_eq!(judge(&list(rights), &me(), Role::Above).unwrap(), None);
            // A folder of ours can be empty, and then be made a junction with the first of the two.
            for role in [Role::Private, Role::Program] {
                assert_eq!(
                    judge(&list(rights), &me(), role).unwrap(),
                    Some(UnsafeWhy::OthersMayWrite)
                );
            }
        }
        // What could empty the folder counts, also together with them.
        for rights in [DELETE, FILE_DELETE_CHILD, WRITE_DAC, WRITE_OWNER] {
            assert_eq!(
                judge(&list(MARKS | rights), &me(), Role::Above).unwrap(),
                Some(UnsafeWhy::OthersMayWrite)
            );
        }
    }

    /// A folder on the way that is a junction now leads to a folder that is private as well, and is not
    /// the one that was asked for.
    #[test]
    fn a_folder_reached_through_a_junction_is_not_there() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("real").join("private")).unwrap();
        let plain = |path: &Path| {
            path.to_str()
                .unwrap()
                .trim_start_matches(r"\\?\")
                .to_owned()
        };
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(plain(&root.join("way")))
            .arg(plain(&root.join("real")))
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let real = root.join("real").join("private");
        is_there(&Dir::open(&real, Links::Refused).unwrap(), &real).unwrap();
        let through = root.join("way").join("private");
        let dir = Dir::open(&through, Links::Refused).unwrap();
        assert!(matches!(is_there(&dir, &through), Err(FsError::Link)));
        assert!(matches!(
            crate::rights::check_private(&dir, &through, None),
            Err(FsError::Link)
        ));
    }

    /// An old file's list can forbid to remove the new one too.
    #[test]
    fn a_file_whose_list_forbids_it_can_be_let_go_and_removed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("folder");
        std::fs::create_dir(&path).unwrap();
        let dir = Dir::open(&path, Links::Followed).unwrap();
        let name = FileName::new("file").unwrap();
        let file = dir.create(&name, Privacy::AsTheFolder).unwrap();
        let set = |handle: BorrowedHandle<'_>, text: &str| {
            let handle = with_rights(handle, READ_CONTROL | WRITE_DAC).unwrap();
            raw::set_private(handle.as_handle(), &Descriptor::from_text(text).unwrap()).unwrap();
        };
        // Everybody may do everything but remove, in the folder and with the file.
        set(file.as_handle(), "D:P(D;;SD;;;WD)(A;;FA;;;WD)");
        set(dir.handle(), "D:P(D;;DC;;;WD)(A;;FA;;;WD)");
        drop(file);
        assert!(matches!(dir.unlink(&name), Err(FsError::Denied(_))));
        Held.let_go(&dir, &name).unwrap();
        dir.unlink(&name).unwrap();
    }

    #[test]
    fn private_means_nobody_else_at_all() {
        let private = |entries: &[Vec<u8>]| is_private(&security(&me(), entries), &me()).unwrap();
        assert!(private(&[
            entry(0, 0, ALL, &me()),
            entry(0, 0, ALL, &system())
        ]));
        assert!(private(&[entry(
            0,
            INHERIT_ONLY_ACE,
            ALL,
            &Sid::creator_owner()
        )]));
        assert!(private(&[]));
        assert!(!private(&[entry(0, 0, READ, &users())]));
        assert!(!private(&[entry(0, INHERIT_ONLY_ACE, READ, &users())]));
    }

    /// On a real disk: what the system made of our list, and what `tighten` does to an open folder.
    #[test]
    fn private_files_have_a_list_of_their_own_from_the_start() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let me = Sid::me().unwrap();
        let name = |name: &str| FileName::new(name).unwrap();

        let file = dir.create(&name("file"), Privacy::Private).unwrap();
        let found = security_of(file.as_handle()).unwrap();
        assert!(found.protected && is_private(&found, &me).unwrap());
        assert_eq!(entries(found.list.as_deref().unwrap()).unwrap().len(), 2);

        // A lock file is as private as that.
        let lock = dir.open_lock(&name("lock")).unwrap();
        let found = security_of(lock.as_handle()).unwrap();
        assert!(found.protected && is_private(&found, &me).unwrap());

        dir.make(&name("folder"), Privacy::Private).unwrap();
        let folder = dir.sub(&name("folder")).unwrap();
        let found = security_of(folder.handle()).unwrap();
        assert!(found.protected && is_private(&found, &me).unwrap());

        // What another library makes in it takes its rights from there.
        std::fs::write(root.path().join("folder").join("made"), b"").unwrap();
        let made = folder.entry(&name("made"), 0).unwrap();
        assert!(is_private(&security_of(made.as_handle()).unwrap(), &me).unwrap());
    }

    #[test]
    fn a_folder_open_to_everybody_is_refused_and_can_be_tightened() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("open");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"").unwrap();
        let dir = Dir::open(&path, Links::Refused).unwrap();
        let everybody = Descriptor::from_text("D:P(A;OICI;FA;;;WD)").unwrap();
        let handle = with_rights(dir.handle(), READ_CONTROL | WRITE_DAC).unwrap();
        raw::set_private(handle.as_handle(), &everybody).unwrap();
        assert!(matches!(
            check(&dir, &path),
            Err(FsError::Unsafe(Unsafe {
                why: UnsafeWhy::OthersMayWrite,
                ..
            }))
        ));
        tighten(&dir, &path).unwrap();
        check(&dir, &path).unwrap();
        // What took its rights from the folder lost them too.
        let inside = dir.entry(&FileName::new("inside").unwrap(), 0).unwrap();
        let found = security_of(inside.as_handle()).unwrap();
        assert!(is_private(&found, &Sid::me().unwrap()).unwrap());
    }

    #[test]
    fn a_replaced_file_keeps_the_entries_that_are_its_own() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open(root.path(), Links::Followed).unwrap();
        let (old, new) = (FileName::new("old").unwrap(), FileName::new("new").unwrap());
        let file = dir.create(&old, Privacy::AsTheFolder).unwrap();
        let readable = Descriptor::from_text("D:P(A;;FA;;;OW)(A;;FR;;;BU)").unwrap();
        let handle = with_rights(file.as_handle(), READ_CONTROL | WRITE_DAC).unwrap();
        raw::set_private(handle.as_handle(), &readable).unwrap();
        let file = dir.create(&new, Privacy::AsTheFolder).unwrap();
        keep(&dir, &old, &file).unwrap();
        let wanted = security_of(handle.as_handle()).unwrap();
        let found = security_of(file.as_handle()).unwrap();
        assert!(found.protected);
        let rights = |security: &Security| -> Vec<(u32, Option<Sid>)> {
            entries(security.list.as_deref().unwrap())
                .unwrap()
                .iter()
                .map(|entry| (entry.rights, entry.who.clone()))
                .collect()
        };
        assert_eq!(rights(&found), rights(&wanted));
    }

    #[test]
    fn a_damaged_list_is_an_error_not_a_pass() {
        let whole = list(&[entry(0, 0, READ, &users())]);
        for end in 0..whole.len() {
            assert!(entries(&whole[..end]).is_err(), "{end}");
        }
        let mut endless = whole;
        endless[10..12].copy_from_slice(&0_u16.to_le_bytes());
        assert!(entries(&endless).is_err());
    }

    #[test]
    fn only_a_files_own_rights_are_carried_over() {
        let inherited = entry(0, INHERITED_ACE, ALL, &me());
        let own = entry(0, 0, READ, &users());
        let both = list(&[own.clone(), inherited.clone()]);
        assert_eq!(own_entries(&both, false).unwrap(), Some(list(&[own])));
        assert_eq!(own_entries(&both, true).unwrap(), Some(both.clone()));
        assert_eq!(own_entries(&list(&[inherited]), false).unwrap(), None);
        let empty = list(&[]);
        assert_eq!(own_entries(&empty, true).unwrap(), Some(empty));
    }
}
