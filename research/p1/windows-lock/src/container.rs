//! The AppContainer of all workers (PORT.md 3.2, "Made once per run", step 1).

use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{FreeSid, PSID};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::core::HRESULT;

use crate::win::{Failure, Result, Sid, from_wide, wide};

pub struct Container {
    pub name: String,
    pub sid: Sid,
    /// It was there already, and its SID was derived from the name.
    pub existed: bool,
}

fn succeeded(result: HRESULT, step: &str) -> Result<()> {
    if result < 0 {
        Err(Failure::new(step, result.cast_unsigned()))
    } else {
        Ok(())
    }
}

impl Container {
    /// Makes the profile, or takes the one that is there.
    pub fn open(name: &str) -> Result<Self> {
        let (wide_name, title) = (wide(name), wide("Asya Connect, a measurement"));
        let mut made: PSID = null_mut();
        // SAFETY: strings with their end marks, no capabilities, a place for the pointer.
        let result = unsafe {
            CreateAppContainerProfile(
                wide_name.as_ptr(),
                title.as_ptr(),
                title.as_ptr(),
                null(),
                0,
                &mut made,
            )
        };
        let existed = result.cast_unsigned() == 0x8007_0000 | ERROR_ALREADY_EXISTS;
        if existed {
            // SAFETY: as above.
            let result =
                unsafe { DeriveAppContainerSidFromAppContainerName(wide_name.as_ptr(), &mut made) };
            succeeded(result, "DeriveAppContainerSidFromAppContainerName")?;
        } else {
            succeeded(result, "CreateAppContainerProfile")?;
        }
        // SAFETY: the call gave a valid SID, which is freed once, by the function its documentation names.
        let sid = unsafe {
            let sid = Sid::copy(made);
            FreeSid(made);
            sid
        }?;
        Ok(Self {
            name: name.to_owned(),
            sid,
            existed,
        })
    }

    /// The folder a container may write to: `%LOCALAPPDATA%\Packages\<name>\AC`.
    pub fn folder(&self) -> Result<String> {
        let text = wide(&self.sid.text()?);
        let mut path = null_mut();
        // SAFETY: a string with its end mark and a place for the pointer, which is ours to free.
        unsafe {
            succeeded(
                GetAppContainerFolderPath(text.as_ptr(), &mut path),
                "GetAppContainerFolderPath",
            )?;
            let own = from_wide(path);
            CoTaskMemFree(path.cast());
            Ok(own)
        }
    }

    /// Takes the profile off this computer, with its folder and its part of the registry.
    pub fn remove(name: &str) -> Result<()> {
        // SAFETY: a string with its end mark.
        succeeded(
            unsafe { DeleteAppContainerProfile(wide(name).as_ptr()) },
            "DeleteAppContainerProfile",
        )
    }
}
