//! The same measurement as an ordinary user: an account made for it, and taken away afterwards.
//!
//! Its password is random, is only ever in this process's memory, and is never printed.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_lock::win::{Failure, Result, Sid, check, describe, own, raw, wide};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LOCALGROUP_MEMBERS_INFO_0, NetLocalGroupAddMembers, NetUserAdd, NetUserDel,
    UF_DONT_EXPIRE_PASSWD, UF_SCRIPT, USER_INFO_1, USER_PRIV_USER,
};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW, WinBuiltinUsersSid};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessWithLogonW, GetExitCodeProcess,
    LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::DeleteProfileW;

/// At most 20 characters, the limit for a local account.
const NAME: &str = "asya-measure";

struct Account {
    password: Vec<u16>,
}

fn net(code: u32, step: &str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Failure::new(step, code))
    }
}

impl Account {
    fn new() -> Result<Self> {
        let mut random = [0_u8; 28];
        getrandom::fill(&mut random).map_err(|_| Failure::new("getrandom", u32::MAX))?;
        // 32 letters, so 5 bits each; the end is for rules about kinds of characters.
        let letters = b"abcdefghijkmnpqrstuvwxyzABCDEFGH";
        let mut password: Vec<u16> = random
            .iter()
            .map(|byte| letters[usize::from(byte % 32)].into())
            .collect();
        password.extend("aA1!".encode_utf16().chain([0]));

        let (mut name, mut comment) = (
            wide(NAME),
            wide("Made by a measurement of Asya Connect; may be deleted"),
        );
        let user = USER_INFO_1 {
            usri1_name: name.as_mut_ptr(),
            usri1_password: password.as_mut_ptr(),
            usri1_password_age: 0,
            usri1_priv: USER_PRIV_USER,
            usri1_home_dir: null_mut(),
            usri1_comment: comment.as_mut_ptr(),
            usri1_flags: UF_SCRIPT | UF_DONT_EXPIRE_PASSWD,
            usri1_script_path: null_mut(),
        };
        // SAFETY: level 1 takes this structure; its strings live until the call returns.
        let code = unsafe { NetUserAdd(null(), 1, (&raw const user).cast(), null_mut()) };
        // 2224: there is one from a run that was killed. `cleanup` takes it away.
        net(
            code,
            "NetUserAdd (2224: run \"windows-lock cleanup\" first)",
        )?;
        // From here on it is ours, and dropping it deletes it. The group Users has another name in
        // other languages, so it is found by its SID.
        let account = Self { password };
        let result = (|| {
            let group = name_of(&Sid::well_known(WinBuiltinUsersSid)?)?;
            let sid = sid_of(NAME)?;
            let member = LOCALGROUP_MEMBERS_INFO_0 {
                lgrmi0_sid: sid.as_ptr(),
            };
            // SAFETY: level 0 takes this structure; the SID lives until the call returns.
            let code = unsafe {
                NetLocalGroupAddMembers(null(), group.as_ptr(), 0, (&raw const member).cast(), 1)
            };
            net(code, "NetLocalGroupAddMembers")
        })();
        result.map(|()| account)
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        for unit in &mut self.password {
            // SAFETY: a place of our own; volatile, so that it is really written.
            unsafe { std::ptr::write_volatile(unit, 0) };
        }
        for failure in remove() {
            println!("  (not cleaned up: {failure})");
        }
    }
}

fn sid_of(name: &str) -> Result<Sid> {
    let (mut sid, mut domain) = ([0_u32; 17], [0_u16; 256]);
    let (mut size, mut domain_size, mut kind) = (68, 256, 0);
    // SAFETY: room as large as the sizes say.
    unsafe {
        let ok = LookupAccountNameW(
            null(),
            wide(name).as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        );
        check(ok, "LookupAccountNameW")?;
        Sid::copy(sid.as_mut_ptr().cast())
    }
}

fn name_of(sid: &Sid) -> Result<Vec<u16>> {
    let (mut name, mut domain) = (vec![0_u16; 256], [0_u16; 256]);
    let (mut size, mut domain_size, mut kind) = (256, 256, 0);
    // SAFETY: room as large as the sizes say.
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            sid.as_ptr(),
            name.as_mut_ptr(),
            &mut size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        )
    };
    check(ok, "LookupAccountSidW")?;
    Ok(name)
}

/// Deletes the account and its profile, whoever made them.
pub fn remove() -> Vec<Failure> {
    let mut failures = Vec::new();
    let Ok(sid) = sid_of(NAME).and_then(|sid| sid.text()) else {
        return failures;
    };
    // The system lets go of the profile a moment after the last process ended.
    let mut last = None;
    for _ in 0..20 {
        // SAFETY: a string with its end mark.
        last = check(
            unsafe { DeleteProfileW(wide(&sid).as_ptr(), null(), null()) },
            "DeleteProfileW",
        )
        .err();
        // 2: there is none (any more).
        if last.as_ref().is_none_or(|failure| failure.code == 2) {
            last = None;
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    failures.extend(last);
    // SAFETY: a string with its end mark.
    failures.extend(
        net(
            unsafe { NetUserDel(null(), wide(NAME).as_ptr()) },
            "NetUserDel",
        )
        .err(),
    );
    failures
}

/// A folder that every user may read: the build's own folder may be closed to others.
fn public_copy(programs: &[PathBuf]) -> std::io::Result<PathBuf> {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_owned());
    let folder = Path::new(&base).join("asya-measure").join("programs");
    std::fs::create_dir_all(&folder)?;
    for program in programs {
        if let Some(name) = program.file_name() {
            std::fs::copy(program, folder.join(name))?;
        }
    }
    Ok(folder)
}

/// Runs the first program with these arguments as the new user, and prints what it prints. Gives its exit
/// code. The caller takes away `%ProgramData%\asya-measure`.
pub fn run(programs: &[PathBuf], arguments: &[String], limit: Duration) -> Result<u32> {
    let folder =
        public_copy(programs).map_err(|error| Failure::of("copying the programs", &error))?;
    let program = programs
        .first()
        .and_then(|first| first.file_name())
        .map(|name| folder.join(name));
    let program = program.ok_or_else(|| Failure::new("no program", u32::MAX))?;
    let account = Account::new()?;

    let (mut reading, mut writing) = (null_mut(), null_mut());
    // SAFETY: two places for handles.
    check(
        unsafe { CreatePipe(&mut reading, &mut writing, null(), 0) },
        "CreatePipe",
    )?;
    let (reading, writing) = (own(reading, "CreatePipe")?, own(writing, "CreatePipe")?);
    // SAFETY: our own handle; only this end may be inherited.
    check(
        unsafe { SetHandleInformation(raw(&writing), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) },
        "SetHandleInformation",
    )?;
    // SAFETY: all zero is a valid structure for both.
    let (mut startup, mut made): (STARTUPINFOW, PROCESS_INFORMATION) =
        unsafe { std::mem::zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = raw(&writing);
    startup.hStdError = raw(&writing);
    let path = program.to_string_lossy();
    let mut line = wide(&format!("\"{path}\" {}", arguments.join(" ")));
    // SAFETY: strings with their end marks; the command line may be written to. Without an environment the
    // new process gets the user's own.
    let ok = unsafe {
        CreateProcessWithLogonW(
            wide(NAME).as_ptr(),
            wide(".").as_ptr(),
            account.password.as_ptr(),
            LOGON_WITH_PROFILE,
            wide(&path).as_ptr(),
            line.as_mut_ptr(),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            null(),
            wide(&folder.to_string_lossy()).as_ptr(),
            &startup,
            &mut made,
        )
    };
    check(ok, "CreateProcessWithLogonW")?;
    let (process, _thread) = (
        own(made.hProcess, "CreateProcessWithLogonW")?,
        own(made.hThread, "CreateProcessWithLogonW")?,
    );
    drop(writing);

    // The text comes beside the waiting, so that the limit holds whatever the other one does.
    let printer = std::thread::spawn(move || {
        for line in BufReader::new(std::fs::File::from(reading)).split(b'\n') {
            let Ok(line) = line else { return };
            println!("{}", String::from_utf8_lossy(&line).trim_end());
        }
    });
    let limit = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
    let mut code = 0;
    // SAFETY: our own process handle and a place for the number.
    unsafe {
        if WaitForSingleObject(raw(&process), limit) != 0 {
            println!("the ordinary user's run took too long and was ended");
            TerminateProcess(raw(&process), 2);
            WaitForSingleObject(raw(&process), 5_000);
        }
        check(
            GetExitCodeProcess(raw(&process), &mut code),
            "GetExitCodeProcess",
        )?;
    }
    // Something it left behind could still hold the other end: not waited for without a limit either.
    for _ in 0..50 {
        if printer.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if code > 2 {
        println!("the ordinary user's run ended with {}", describe(code));
    }
    Ok(code)
}
