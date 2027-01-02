//! Tokens: what they say, restricted ones, and the one a thread acts with.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NO_TOKEN, HANDLE};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, GetTokenInformation,
    RevertToSelf, SID_AND_ATTRIBUTES, SecurityImpersonation, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_APPCONTAINER_INFORMATION, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    TOKEN_USER, TokenAppContainerSid, TokenCapabilities, TokenDefaultDacl, TokenGroups,
    TokenImpersonation, TokenImpersonationLevel, TokenIsAppContainer,
    TokenIsLessPrivilegedAppContainer, TokenRestrictedSids, TokenUser,
};
use windows_sys::Win32::System::SystemServices::{
    SE_GROUP_INTEGRITY, SE_GROUP_LOGON_ID, SE_GROUP_USE_FOR_DENY_ONLY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken, SetThreadToken,
};

use super::security::{Descriptor, Sid};
use super::{check, own, size};

/// Whose token is asked.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asked<'a> {
    /// This process's. It needs no right on the token, which a locked worker does not have.
    Own,
    /// One that was opened.
    Opened(&'a OwnedHandle),
}

impl Asked<'_> {
    fn raw(self) -> HANDLE {
        match self {
            // `GetCurrentProcessToken()` of processthreadsapi.h, which is an inline function there.
            Self::Own => -4_isize as HANDLE,
            Self::Opened(token) => token.as_raw_handle(),
        }
    }
}

/// An answer of any length, in memory aligned for every structure in it.
fn information(token: Asked<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut length = 0;
    // SAFETY: asks for the length alone; that it "fails" is how it answers.
    unsafe { GetTokenInformation(token.raw(), class, null_mut(), 0, &mut length) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut room = vec![0_u64; (length as usize).div_ceil(8)];
    // SAFETY: the room has at least `length` bytes.
    check(unsafe {
        GetTokenInformation(
            token.raw(),
            class,
            room.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    })?;
    Ok(room)
}

/// An answer that is one number.
fn number(token: Asked<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
    let (mut answer, mut length) = (0_u32, 0);
    // SAFETY: the place has four bytes, and the call is told so.
    check(unsafe {
        GetTokenInformation(
            token.raw(),
            class,
            (&raw mut answer).cast(),
            size(&0_u32),
            &mut length,
        )
    })?;
    Ok(answer)
}

/// The SIDs of an answer that is a `TOKEN_GROUPS`, with their attributes.
fn groups(token: Asked<'_>, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<(Sid, u32)>> {
    let room = information(token, class)?;
    let answer = room.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: the answer begins with the number of entries.
    let count = unsafe { (*answer).GroupCount } as usize;
    // SAFETY: a place in the room, of which only the address is taken.
    let first = unsafe { &raw const (*answer).Groups }.cast::<SID_AND_ATTRIBUTES>();
    (0..count)
        .map(|index| {
            // SAFETY: the system wrote `count` entries there.
            let entry = unsafe { first.add(index).read() };
            // SAFETY: each has a valid SID in the same room.
            Ok((unsafe { Sid::copy(entry.Sid) }?, entry.Attributes))
        })
        .collect()
}

/// Whether the process is in a container.
pub(crate) fn is_container(token: Asked<'_>) -> io::Result<bool> {
    Ok(number(token, TokenIsAppContainer)? != 0)
}

/// Whether the container is a "less privileged" one; `None` if this Windows does not know the
/// question.
pub(crate) fn less_privileged(token: Asked<'_>) -> io::Result<Option<bool>> {
    match number(token, TokenIsLessPrivilegedAppContainer) {
        Ok(answer) => Ok(Some(answer != 0)),
        Err(error) if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER.cast_signed()) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Which container the process is in.
pub(crate) fn container(token: Asked<'_>) -> io::Result<Option<Sid>> {
    let room = information(token, TokenAppContainerSid)?;
    // SAFETY: the answer is this structure.
    let sid = unsafe {
        room.as_ptr()
            .cast::<TOKEN_APPCONTAINER_INFORMATION>()
            .read()
    };
    if sid.TokenAppContainer.is_null() {
        return Ok(None);
    }
    // SAFETY: a valid SID in the same room.
    unsafe { Sid::copy(sid.TokenAppContainer) }.map(Some)
}

/// How many capabilities the container has.
pub(crate) fn capabilities(token: Asked<'_>) -> io::Result<usize> {
    Ok(groups(token, TokenCapabilities)?.len())
}

/// The SIDs that an access must be allowed to besides the user's. None: the token is not
/// restricted.
pub(crate) fn restricting(token: Asked<'_>) -> io::Result<Vec<Sid>> {
    let sids = groups(token, TokenRestrictedSids)?;
    Ok(sids.into_iter().map(|(sid, _)| sid).collect())
}

/// The user it stands for.
pub(crate) fn user(token: Asked<'_>) -> io::Result<Sid> {
    let room = information(token, TokenUser)?;
    // SAFETY: the answer is this structure.
    let user = unsafe { room.as_ptr().cast::<TOKEN_USER>().read() };
    // SAFETY: a valid SID in the same room.
    unsafe { Sid::copy(user.User.Sid) }
}

/// Its groups without the integrity level, which is listed among them: those that can be used
/// "deny only", and the one of the logon, which is left as it is.
pub(crate) fn logon_groups(token: Asked<'_>) -> io::Result<(Vec<Sid>, Vec<Sid>)> {
    let bit = |attribute: i32, attributes: u32| {
        attributes & attribute.cast_unsigned() == attribute.cast_unsigned()
    };
    let (mut others, mut logon) = (Vec::new(), Vec::new());
    for (sid, attributes) in groups(token, TokenGroups)? {
        if bit(SE_GROUP_INTEGRITY, attributes) {
            continue;
        }
        if bit(SE_GROUP_LOGON_ID, attributes) {
            logon.push(sid);
        } else if !bit(SE_GROUP_USE_FOR_DENY_ONLY, attributes) {
            others.push(sid);
        }
    }
    Ok((others, logon))
}

/// This process's token, with the rights that starting a worker needs.
pub(crate) fn own_token() -> io::Result<OwnedHandle> {
    let rights = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    let mut token = null_mut();
    // SAFETY: this process and a place for the handle.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), rights, &mut token) })?;
    // SAFETY: the call made it for us.
    unsafe { own(token) }
}

/// Another process's token, to ask it.
pub(crate) fn process_token(process: &OwnedHandle) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: an open process and a place for the handle.
    check(unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call made it for us.
    unsafe { own(token) }
}

/// A copy of `from` without privileges (but the one to pass through folders), with the groups and
/// users in `deny` usable only to deny, and restricted to `restrict`.
pub(crate) fn restricted_token(
    from: &OwnedHandle,
    deny: &[Sid],
    restrict: &[Sid],
) -> io::Result<OwnedHandle> {
    let list = |sids: &[Sid]| -> Vec<SID_AND_ATTRIBUTES> {
        sids.iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_ptr(),
                Attributes: 0,
            })
            .collect()
    };
    let first = |list: &[SID_AND_ATTRIBUTES]| {
        if list.is_empty() {
            null()
        } else {
            list.as_ptr()
        }
    };
    let count = |list: &[SID_AND_ATTRIBUTES]| u32::try_from(list.len()).map_err(io::Error::other);
    let (deny, restrict) = (list(deny), list(restrict));
    let mut token = null_mut();
    // SAFETY: two lists with their lengths, whose SIDs live until the call returns, and a place for
    // the handle.
    check(unsafe {
        CreateRestrictedToken(
            from.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            count(&deny)?,
            first(&deny),
            0,
            null(),
            count(&restrict)?,
            first(&restrict),
            &mut token,
        )
    })?;
    // SAFETY: the call made it for us.
    unsafe { own(token) }
}

/// The access list of what a process with this token makes without giving one: its later threads
/// above all.
pub(crate) fn set_default_access(token: &OwnedHandle, access: &Descriptor) -> io::Result<()> {
    let wanted = TOKEN_DEFAULT_DACL {
        DefaultDacl: access.list()?,
    };
    // SAFETY: the structure that belongs to this class, with its size; its list lives in `access`.
    check(unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const wanted).cast(),
            size(&wanted),
        )
    })
}

/// A copy of a process's token that a thread can act with.
pub(crate) fn start_copy(process: &OwnedHandle) -> io::Result<OwnedHandle> {
    let (mut primary, mut copy) = (null_mut(), null_mut());
    // SAFETY: an open process and a place for the handle.
    check(unsafe {
        OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut primary,
        )
    })?;
    // SAFETY: the call made it for us.
    let primary = unsafe { own(primary) }?;
    // SAFETY: a token that may be copied and a place for the handle.
    check(unsafe {
        DuplicateTokenEx(
            primary.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut copy,
        )
    })?;
    // SAFETY: the call made it for us.
    unsafe { own(copy) }
}

/// Lets another process's thread act with `token`.
pub(crate) fn act_with(thread: &OwnedHandle, token: &OwnedHandle) -> io::Result<()> {
    let thread = thread.as_raw_handle();
    // SAFETY: a pointer to an open thread's handle, and a token.
    check(unsafe { SetThreadToken(&thread, token.as_raw_handle()) })
}

/// The token a thread of another process acts with; `None` if it has none of its own.
pub(crate) fn thread_token(thread: &OwnedHandle) -> io::Result<Option<OwnedHandle>> {
    token_of(thread.as_raw_handle())
}

/// Whether this thread acts with a token of its own. Also an error if it has one that it may not
/// open.
pub(crate) fn thread_has_token() -> io::Result<bool> {
    // SAFETY: a number that stands for the calling thread.
    token_of(unsafe { GetCurrentThread() }).map(|token| token.is_some())
}

fn token_of(thread: HANDLE) -> io::Result<Option<OwnedHandle>> {
    let mut token = null_mut();
    // SAFETY: a thread and a place for the handle. The 1: with the process's own rights.
    match check(unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token) }) {
        // SAFETY: the call made it for us.
        Ok(()) => unsafe { own(token) }.map(Some),
        Err(error) if error.raw_os_error() == Some(ERROR_NO_TOKEN.cast_signed()) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether one may act with this token, or only look who it stands for. The system lowers a token
/// without a word when it does not trust the process with it.
pub(crate) fn can_act(token: &OwnedHandle) -> io::Result<bool> {
    let level = number(Asked::Opened(token), TokenImpersonationLevel)?;
    Ok(level == SecurityImpersonation.cast_unsigned())
}

/// Gives up the token this thread acts with. There is no way back to it.
pub(crate) fn revert() -> io::Result<()> {
    // SAFETY: concerns this thread alone.
    check(unsafe { RevertToSelf() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_neither_contained_nor_restricted() {
        let token = own_token().unwrap();
        for asked in [Asked::Own, Asked::Opened(&token)] {
            assert!(!is_container(asked).unwrap());
            assert_eq!(container(asked).unwrap(), None);
            assert!(restricting(asked).unwrap().is_empty());
        }
        assert_eq!(
            user(Asked::Own).unwrap(),
            user(Asked::Opened(&token)).unwrap()
        );
        assert!(
            user(Asked::Own)
                .unwrap()
                .text()
                .unwrap()
                .starts_with("S-1-")
        );
        assert!(!thread_has_token().unwrap());
    }

    #[test]
    fn a_restricted_token_says_what_it_is_restricted_to() {
        let nobody = Sid::nobody().unwrap();
        let own = own_token().unwrap();
        let me = user(Asked::Own).unwrap();
        let token = restricted_token(&own, &[me], std::slice::from_ref(&nobody)).unwrap();
        assert_eq!(restricting(Asked::Opened(&token)).unwrap(), [nobody]);
        let access = Descriptor::parse("D:(A;;GA;;;SY)").unwrap();
        set_default_access(&token, &access).unwrap();
    }
}
