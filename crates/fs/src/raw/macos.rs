//! Access lists (`acl(3)`, `<sys/acl.h>`), which the `libc` crate does not declare, and the user's
//! home folder.

use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};

/// `ACL_TYPE_EXTENDED`, the only kind macOS has.
const ACL_TYPE_EXTENDED: c_int = 0x100;
/// `ACL_EXTENDED_ALLOW`.
const ACL_EXTENDED_ALLOW: c_int = 1;
/// The most entries a list can have (`ACL_MAX_ENTRIES`).
const ACL_MAX_ENTRIES: c_int = 128;
/// The largest buffer given to `getpwuid_r`.
const MAX_PASSWD: usize = 1 << 20;

// `acl_t` and `acl_entry_t` are pointers to structures the header does not show; `acl_type_t`,
// `acl_tag_t` are enumerations, which are `int` in size; `uuid_t` is 16 bytes.
unsafe extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_get_file(path: *const c_char, kind: c_int) -> *mut c_void;
    fn acl_init(count: c_int) -> *mut c_void;
    fn acl_set_fd_np(fd: c_int, acl: *mut c_void, kind: c_int) -> c_int;
    fn acl_set_link_np(path: *const c_char, kind: c_int, acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
    fn acl_get_qualifier(entry: *mut c_void) -> *mut c_void;
    fn acl_free(object: *mut c_void) -> c_int;
    fn mbr_uid_to_uuid(uid: libc::uid_t, uuid: *mut u8) -> c_int;
}

/// One entry of an access list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AclEntry {
    /// It allows; otherwise it forbids.
    pub(crate) allows: bool,
    /// The user or group it is for.
    pub(crate) who: [u8; 16],
    /// The rights, one bit each.
    pub(crate) rights: u64,
}

/// What `acl(3)` allocated, freed when dropped.
struct Allocated(NonNull<c_void>);

impl Allocated {
    /// The object, or the call's error for a null pointer.
    fn new(object: *mut c_void) -> io::Result<Self> {
        NonNull::new(object)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }
}

impl Drop for Allocated {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function of `acl(3)` whose result is freed by `acl_free`,
        // and is freed once, here.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

fn succeeded(result: c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The access list of an open file or folder; empty when it has none.
pub(crate) fn acl_of(fd: BorrowedFd<'_>) -> io::Result<Vec<AclEntry>> {
    // SAFETY: the descriptor is open for as long as it is borrowed; the call keeps nothing.
    entries(unsafe { acl_get_fd_np(fd.as_raw_fd(), ACL_TYPE_EXTENDED) })
}

/// The access list of the file or folder at a path; empty when it has none.
pub(crate) fn acl_of_path(path: &Path) -> io::Result<Vec<AclEntry>> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a string ended by a zero byte that lives through the call.
    entries(unsafe { acl_get_file(path.as_ptr(), ACL_TYPE_EXTENDED) })
}

/// Reads a list just returned by `acl_get_fd_np` or `acl_get_file`.
fn entries(list: *mut c_void) -> io::Result<Vec<AclEntry>> {
    let list = match Allocated::new(list) {
        Ok(list) => list,
        // No list (`filesec_get_property` in Apple's Libc), or a disk that has none.
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTSUP)) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut entries = Vec::new();
    for index in 0..ACL_MAX_ENTRIES {
        let mut entry = ptr::null_mut();
        // SAFETY: `list` is a valid list and `entry` a place for a pointer.
        let found = unsafe { acl_get_entry(list.0.as_ptr(), index, &raw mut entry) };
        match succeeded(found) {
            Ok(()) => {}
            Err(error) if is_end(&error) => break,
            Err(error) => return Err(error),
        }
        let mut tag: c_int = 0;
        let mut rights: u64 = 0;
        // SAFETY: `entry` is an entry of `list`, which is not changed or freed meanwhile; `tag`
        // and `rights` are places of the sizes the functions write.
        unsafe {
            succeeded(acl_get_tag_type(entry, &raw mut tag))?;
            succeeded(acl_get_permset_mask_np(entry, &raw mut rights))?;
        }
        // SAFETY: as above; the result is a copy of its own.
        let who = Allocated::new(unsafe { acl_get_qualifier(entry) })?;
        entries.push(AclEntry {
            allows: tag == ACL_EXTENDED_ALLOW,
            // SAFETY: for the entries macOS has, the qualifier is a `guid_t`: 16 bytes, of any
            // alignment here.
            who: unsafe { who.0.as_ptr().cast::<[u8; 16]>().read_unaligned() },
            rights,
        });
    }
    Ok(entries)
}

/// Whether an entry that could not be had is one past the last: `acl_get_entry` in Apple's Libc
/// says EINVAL then. After anything else the list is not known, and must not pass for a shorter one.
fn is_end(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EINVAL)
}

/// A list without entries, which takes the one a file has off.
fn no_acl() -> io::Result<Allocated> {
    // SAFETY: makes an empty list; nothing is passed but a number.
    Allocated::new(unsafe { acl_init(1) })
}

/// Takes the access list off the file at a path, without opening it. Refuses a link.
pub(crate) fn remove_acl_of_path(path: &Path) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let empty = no_acl()?;
    // SAFETY: `path` is a string ended by a zero byte and `empty` a valid list; both live through
    // the call, which keeps neither.
    succeeded(unsafe { acl_set_link_np(path.as_ptr(), ACL_TYPE_EXTENDED, empty.0.as_ptr()) })
}

/// Gives an open file the access list of another one, entry for entry.
pub(crate) fn copy_acl(from: BorrowedFd<'_>, to: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: the descriptor is open for as long as it is borrowed; the call keeps nothing.
    let list = Allocated::new(unsafe { acl_get_fd_np(from.as_raw_fd(), ACL_TYPE_EXTENDED) })?;
    // SAFETY: as in `remove_acl`, with a list just read.
    succeeded(unsafe { acl_set_fd_np(to.as_raw_fd(), list.0.as_ptr(), ACL_TYPE_EXTENDED) })
}

/// Takes the access list off an open file or folder.
pub(crate) fn remove_acl(fd: BorrowedFd<'_>) -> io::Result<()> {
    let empty = no_acl()?;
    // SAFETY: the descriptor is open while borrowed and `empty` is a valid list; the call keeps
    // neither.
    succeeded(unsafe { acl_set_fd_np(fd.as_raw_fd(), empty.0.as_ptr(), ACL_TYPE_EXTENDED) })
}

/// The identity access lists know the user by.
pub(crate) fn my_uuid() -> io::Result<[u8; 16]> {
    let mut uuid = [0_u8; 16];
    let uid = rustix::process::geteuid().as_raw();
    // SAFETY: `uuid` is the 16 bytes the call writes.
    match unsafe { mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) } {
        0 => Ok(uuid),
        // It returns the error instead of setting `errno`.
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// The user's home folder as the system has it, for a program started without `HOME`.
pub(crate) fn home_of_user() -> Option<PathBuf> {
    let uid = rustix::process::getuid().as_raw();
    let mut size = 4096;
    while size <= MAX_PASSWD {
        let mut buffer: Vec<c_char> = vec![0; size];
        let mut entry = MaybeUninit::<libc::passwd>::uninit();
        let mut found: *mut libc::passwd = ptr::null_mut();
        // SAFETY: every pointer is to memory of ours that lives through the call, and `size` is
        // the length of `buffer`.
        let result = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut found,
            )
        };
        match result {
            0 if found.is_null() => return None,
            0 => {
                // SAFETY: on success `found` points to `entry`, filled in; its strings lie in
                // `buffer`, which is still there, and end in a zero byte.
                let home = unsafe {
                    let home = (*found).pw_dir;
                    if home.is_null() {
                        return None;
                    }
                    CStr::from_ptr(home)
                };
                return Some(PathBuf::from(OsStr::from_bytes(home.to_bytes())));
            }
            libc::ERANGE => size *= 4,
            libc::EINTR => {}
            _ => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_end_of_a_list_is_its_end() {
        assert!(is_end(&io::Error::from_raw_os_error(libc::EINVAL)));
        for other in [libc::ENOMEM, libc::EIO, libc::ENOENT, libc::EPERM] {
            assert!(!is_end(&io::Error::from_raw_os_error(other)));
        }
    }
}
