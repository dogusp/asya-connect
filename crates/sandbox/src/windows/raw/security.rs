//! Identifiers of accounts (SIDs) and access lists.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    FreeSid, GetAce, GetLengthSid, GetSecurityDescriptorDacl, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinNullSid,
};
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    ACCESS_DENIED_CALLBACK_ACE_TYPE, ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE,
    ACCESS_DENIED_OBJECT_ACE_TYPE,
};
use windows_sys::core::PWSTR;

use super::{Wide, check, size, succeeded};

/// The most bytes a SID can have (`SECURITY_MAX_SID_SIZE`).
const MAX_SID: u32 = 68;

/// An account's or a group's identifier, in memory of our own, aligned as the system wants it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sid(Vec<u32>);

impl Sid {
    /// # Safety
    /// `sid` points to a valid SID.
    pub(super) unsafe fn copy(sid: PSID) -> io::Result<Self> {
        // SAFETY: the caller's promise.
        let length = unsafe { GetLengthSid(sid) };
        let mut own = Self(vec![0; (length as usize).div_ceil(4)]);
        // SAFETY: the room has at least `length` bytes.
        check(unsafe { CopySid(length, own.0.as_mut_ptr().cast(), sid) })?;
        Ok(own)
    }

    /// Nobody: `S-1-0-0`, which no access list names.
    pub(crate) fn nobody() -> io::Result<Self> {
        let mut own = Self(vec![0; MAX_SID as usize / 4]);
        let mut length = MAX_SID;
        // SAFETY: the room has `length` bytes; this SID needs no domain.
        check(unsafe {
            CreateWellKnownSid(
                WinNullSid,
                null_mut(),
                own.0.as_mut_ptr().cast(),
                &mut length,
            )
        })?;
        own.0.truncate((length as usize).div_ceil(4));
        Ok(own)
    }

    /// For calls that only read it, though their type does not say so.
    pub(super) fn as_ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// `S-1-...`.
    pub(crate) fn text(&self) -> io::Result<String> {
        let mut text: PWSTR = null_mut();
        // SAFETY: a valid SID and a place for the pointer.
        check(unsafe { ConvertSidToStringSidW(self.as_ptr(), &mut text) })?;
        let mut length = 0;
        // SAFETY: the system made a text that ends with a zero; nothing behind that is read.
        while unsafe { *text.add(length) } != 0 {
            length += 1;
        }
        // SAFETY: these units were just read.
        let own = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
        // SAFETY: the documentation names this function for it, and it is freed once.
        unsafe { LocalFree(text.cast()) };
        Ok(own)
    }
}

/// Makes the container `name` for this user if it is not there yet, and gives its SID.
pub(crate) fn container_sid(name: &Wide, title: &Wide) -> io::Result<Sid> {
    let mut made: PSID = null_mut();
    // SAFETY: texts with their end marks, no capabilities, and a place for the pointer.
    let result = unsafe {
        CreateAppContainerProfile(
            name.as_ptr(),
            title.as_ptr(),
            title.as_ptr(),
            null(),
            0,
            &mut made,
        )
    };
    // `HRESULT_FROM_WIN32` of the code.
    if result.cast_unsigned() == 0x8007_0000 | ERROR_ALREADY_EXISTS {
        // SAFETY: as above.
        succeeded(unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut made) })?;
    } else {
        succeeded(result)?;
    }
    // SAFETY: the call that succeeded gave a valid SID.
    let own = unsafe { Sid::copy(made) };
    // SAFETY: the documentation of both calls names this function, and it is freed once.
    unsafe { FreeSid(made) };
    own
}

/// A security descriptor made from its text form (SDDL).
#[derive(Debug)]
pub(crate) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    pub(crate) fn parse(text: &str) -> io::Result<Self> {
        let text = Wide::text(text)?;
        let mut made: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a text with its end mark and a place for the pointer.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut made,
                null_mut(),
            )
        })?;
        Ok(Self(made))
    }

    /// For a handle that cannot be inherited. Valid for as long as the descriptor lives.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        let mut attributes = SECURITY_ATTRIBUTES {
            lpSecurityDescriptor: self.0,
            ..SECURITY_ATTRIBUTES::default()
        };
        attributes.nLength = size(&attributes);
        attributes
    }

    /// Its access list. Valid for as long as the descriptor lives.
    pub(super) fn list(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted, mut list) = (0, 0, null_mut());
        // SAFETY: a valid descriptor and places for the answers.
        check(unsafe {
            GetSecurityDescriptorDacl(self.0, &mut present, &mut list, &mut defaulted)
        })?;
        // None, or an empty pointer, would mean "everything to everybody".
        if present == 0 || list.is_null() {
            return Err(io::Error::other("the descriptor has no access list"));
        }
        Ok(list)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the system made it with `LocalAlloc`, and it is freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Who may do what with a file or folder.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// There is no access list: everybody may do everything.
    Everybody,
    /// What is allowed. What is denied is left out, which can only make it look more open.
    Listed(Vec<Grant>),
}

/// One thing that an access list allows.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    /// The account's SID as text; `None` if the entry is of a kind we cannot read.
    pub(crate) who: Option<String>,
    /// The rights, as bits.
    pub(crate) rights: u32,
}

/// The owner of an open file or folder, as a SID's text, and its access list. The handle needs the
/// right to read them (`READ_CONTROL`).
pub(crate) fn access_of(file: &OwnedHandle) -> io::Result<(String, Access)> {
    let (mut owner, mut list): (PSID, *mut ACL) = (null_mut(), null_mut());
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: an open handle and places for the answers.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // Frees it; the owner and the list lie in it.
    let _descriptor = Descriptor(descriptor);
    if owner.is_null() {
        return Err(io::Error::other("it has no owner"));
    }
    // SAFETY: the system gave a valid SID in the descriptor.
    let owner = unsafe { Sid::copy(owner) }?.text()?;
    if list.is_null() {
        return Ok((owner, Access::Everybody));
    }
    // SAFETY: a valid list in the descriptor.
    let count = unsafe { (*list).AceCount };
    let mut grants = Vec::with_capacity(count.into());
    for index in 0..u32::from(count) {
        let mut entry = null_mut();
        // SAFETY: a valid list and a place for the pointer.
        check(unsafe { GetAce(list, index, &mut entry) })?;
        // SAFETY: every entry begins with this header, and lies in the descriptor.
        let header = unsafe { entry.cast::<ACE_HEADER>().read() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            // Only for what is made below.
            continue;
        }
        match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {}
            // The second has a condition behind the SID. It is taken as fulfilled.
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: an entry of this type has this layout; the SID begins at its last field.
                let (rights, who) = unsafe {
                    let sid = (&raw const (*entry).SidStart).cast_mut().cast();
                    ((*entry).Mask, Sid::copy(sid)?)
                };
                grants.push(Grant {
                    who: Some(who.text()?),
                    rights,
                });
            }
            _ => grants.push(Grant {
                who: None,
                rights: u32::MAX,
            }),
        }
    }
    Ok((owner, Access::Listed(grants)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_has_the_known_number() {
        assert_eq!(Sid::nobody().unwrap().text().unwrap(), "S-1-0-0");
    }

    #[test]
    fn a_descriptor_without_a_list_is_no_list() {
        assert!(Descriptor::parse("O:SY").unwrap().list().is_err());
        assert!(
            Descriptor::parse("D:NO_ACCESS_CONTROL")
                .unwrap()
                .list()
                .is_err()
        );
        assert!(Descriptor::parse("D:").unwrap().list().is_ok());
        assert!(Descriptor::parse("no descriptor").is_err());
    }

    #[test]
    fn a_systems_file_can_be_changed_by_few() {
        let path = super::super::system_folder().unwrap().join("ntdll.dll");
        let file = OwnedHandle::from(std::fs::File::open(path).unwrap());
        let (owner, access) = access_of(&file).unwrap();
        assert!(owner.starts_with("S-1-5-"), "{owner}");
        let Access::Listed(grants) = access else {
            panic!("no list");
        };
        assert!(grants.iter().all(|grant| grant.who.is_some()));
        assert!(!grants.is_empty());
    }

    #[test]
    fn the_container_is_the_same_each_time() {
        let name = Wide::text("io.github.dogusp.AsyaConnect.worker").unwrap();
        let first = container_sid(&name, &name).unwrap();
        assert_eq!(container_sid(&name, &name).unwrap(), first);
        // Containers have numbers of their own kind.
        assert!(first.text().unwrap().starts_with("S-1-15-2-"));
    }
}
