//! What tokens say, and the restricted ones (PORT.md 3.2, "Made once per run", steps 2 and 3).

use std::os::windows::io::OwnedHandle;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetTokenInformation, PSID, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
    TokenDefaultDacl, TokenGroups, TokenUser, WinNullSid,
};
use windows_sys::Win32::System::SystemServices::{
    SE_GROUP_INTEGRITY, SE_GROUP_LOGON_ID, SE_GROUP_USE_FOR_DENY_ONLY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::win::{Descriptor, Failure, Result, Sid, check, own, raw};

/// `GetCurrentProcessToken()` of processthreadsapi.h: may be asked, needs no right, is never closed.
/// It is an inline function there, so `windows-sys` does not have it.
pub const PROCESS_TOKEN: HANDLE = -4_isize as HANDLE;

/// A piece of information of any length, in memory aligned for every structure in it.
pub fn information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>> {
    let mut size = 0;
    // SAFETY: asks for the size alone.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut size) };
    if size == 0 {
        return Err(Failure::last(format!("GetTokenInformation({class})")));
    }
    let mut room = vec![0_u64; (size as usize).div_ceil(8)];
    // SAFETY: the room is at least `size` bytes.
    let ok =
        unsafe { GetTokenInformation(token, class, room.as_mut_ptr().cast(), size, &mut size) };
    check(ok, &format!("GetTokenInformation({class})"))?;
    Ok(room)
}

/// A piece of information that is one number.
pub fn number(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<u32> {
    let (mut value, mut size) = (0_u32, 0);
    // SAFETY: the place is four bytes, and the call is told so.
    let ok = unsafe { GetTokenInformation(token, class, (&raw mut value).cast(), 4, &mut size) };
    check(ok, &format!("GetTokenInformation({class})"))?;
    Ok(value)
}

/// The SIDs of a class that answers with `TOKEN_GROUPS`, with their attributes.
pub fn groups(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<(Sid, u32)>> {
    let room = information(token, class)?;
    let groups = room.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: the system filled the room with this structure: a count, and as many entries behind it,
    // whose SIDs lie in the same room.
    unsafe {
        let count = (*groups).GroupCount as usize;
        let first = (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>();
        (0..count)
            .map(|at| *first.add(at))
            .map(|one| Ok((Sid::copy(one.Sid)?, one.Attributes)))
            .collect()
    }
}

pub fn user(token: HANDLE) -> Result<Sid> {
    let room = information(token, TokenUser)?;
    // SAFETY: the system filled the room with this structure, whose SID lies in the same room.
    unsafe { Sid::copy((*room.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
}

/// The main process's own token, with the rights that the calls below need.
pub fn ours() -> Result<OwnedHandle> {
    let mut token = null_mut();
    let rights = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;
    // SAFETY: a place for the handle.
    check(
        unsafe { OpenProcessToken(GetCurrentProcess(), rights, &mut token) },
        "OpenProcessToken",
    )?;
    own(token, "OpenProcessToken")
}

fn restricted(from: &OwnedHandle, deny: &[Sid], restrict: &[Sid]) -> Result<OwnedHandle> {
    let list = |sids: &[Sid]| -> Vec<SID_AND_ATTRIBUTES> {
        sids.iter()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_ptr() as PSID,
                Attributes: 0,
            })
            .collect()
    };
    let (deny, restrict) = (list(deny), list(restrict));
    let pointer = |list: &[SID_AND_ATTRIBUTES]| {
        if list.is_empty() {
            null()
        } else {
            list.as_ptr()
        }
    };
    let mut token = null_mut();
    // SAFETY: lists with their lengths, whose SIDs live until the call returns.
    let ok = unsafe {
        CreateRestrictedToken(
            raw(from),
            DISABLE_MAX_PRIVILEGE,
            deny.len() as u32,
            pointer(&deny),
            0,
            null(),
            restrict.len() as u32,
            pointer(&restrict),
            &mut token,
        )
    };
    check(ok, "CreateRestrictedToken")?;
    own(token, "CreateRestrictedToken")
}

/// Who may open what a process with this token makes without saying who may: its later threads above all.
/// The system everything, the user what it takes to wait, the owner no more than to look at the list.
pub fn narrow_default(token: &OwnedHandle, user: &Sid) -> Result<()> {
    let list = Descriptor::parse(&format!(
        "D:(A;;GA;;;SY)(A;;GX;;;{})(A;;RC;;;OW)",
        user.text()?
    ))?;
    let wanted = TOKEN_DEFAULT_DACL {
        DefaultDacl: list.list()?,
    };
    // SAFETY: the structure that belongs to this class, with its size; its list lives in `list`.
    let ok = unsafe {
        SetTokenInformation(
            raw(token),
            TokenDefaultDacl,
            (&raw const wanted).cast(),
            size_of_val(&wanted) as u32,
        )
    };
    check(ok, "SetTokenInformation(default access list)")
}

/// The process token: every group and the user "deny only", except the logon and the integrity group, and
/// an access must be allowed to the null SID, which no list does.
pub fn locked(from: &OwnedHandle) -> Result<OwnedHandle> {
    let kept = SE_GROUP_INTEGRITY.cast_unsigned() | SE_GROUP_LOGON_ID.cast_unsigned();
    let mut deny = vec![user(raw(from))?];
    for (sid, attributes) in groups(raw(from), TokenGroups)? {
        if attributes & kept == 0 {
            deny.push(sid);
        }
    }
    restricted(from, &deny, &[Sid::well_known(WinNullSid)?])
}

/// The token whose container twin becomes the start token. `with_sids`: restricted to all SIDs the user
/// has, so that it allows what the user may, but counts as restricted. Chromium does so ("the initial token
/// has to be restricted if the main token is restricted", `sandbox_policy_base.cc`).
pub fn ordinary(from: &OwnedHandle, with_sids: bool) -> Result<OwnedHandle> {
    let mut restrict = Vec::new();
    if with_sids {
        restrict.push(user(raw(from))?);
        let not = SE_GROUP_INTEGRITY.cast_unsigned() | SE_GROUP_USE_FOR_DENY_ONLY.cast_unsigned();
        for (sid, attributes) in groups(raw(from), TokenGroups)? {
            if attributes & not == 0 {
                restrict.push(sid);
            }
        }
    }
    restricted(from, &[], &restrict)
}
