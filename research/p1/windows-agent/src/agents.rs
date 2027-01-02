//! The agents that run here: where their pipes are, whose they are, and whether they answer.

use std::os::windows::io::OwnedHandle;
use std::ptr::null_mut;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use windows_lock::pipe::Pipe;
use windows_lock::win::{Failure, Result, Sid, check, own, raw, wide};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_CROSS_PROCESS, CryptProtectMemory,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::System::WindowsProgramming::GetUserNameW;

use crate::pipes::is_pipe;
use crate::report::Report;
use crate::system::{open_pipe, owner, who};

const OPENSSH: &str = r"\\.\pipe\openssh-ssh-agent";
/// Parts of the names of pipes worth showing.
const TELLING: [&str; 5] = ["agent", "ssh", "keepass", "gpg", "1password"];
const PATIENCE: Duration = Duration::from_secs(5);

pub fn run(report: &mut Report, user: &Sid) {
    println!("\n== agents");
    let name = user_name();
    let listed = list();
    match &listed {
        Ok(names) => {
            let found: Vec<String> = names
                .iter()
                .filter(|name| {
                    let name = name.to_lowercase();
                    TELLING.iter().any(|part| name.contains(part))
                })
                .map(|found| hidden(found, name.as_deref().unwrap_or_default()))
                .collect();
            report.tell(
                "pipes here with an agent's name",
                &format!("{} of {}: {found:?}", found.len(), names.len()),
            );
        }
        Err(failure) => report.not_measured("the list of all pipes", &failure.to_string()),
    }

    agent(report, "Windows' own OpenSSH", OPENSSH, user);
    match name.and_then(|name| pageant(&name)) {
        Ok(path) => {
            let ours = path.rsplit('\\').next().unwrap_or_default();
            let is_pageants = |name: &&String| name.to_lowercase().starts_with("pageant.");
            match listed.as_ref().map(|names| {
                let all: Vec<&String> = names.iter().filter(is_pageants).collect();
                (all.len(), all.iter().any(|name| name.as_str() == ours))
            }) {
                Ok((0, _)) => report.not_measured(
                    "the name of Pageant's pipe is the one we work out",
                    "no Pageant runs here; start one, with a key",
                ),
                Ok((count, found)) => {
                    report.check(
                        "the name of Pageant's pipe is the one we work out",
                        Ok((found, format!("{count} pipes begin with \"pageant.\""))),
                    );
                }
                Err(_) => {}
            }
            agent(report, "Pageant", &path, user);
        }
        Err(failure) => report.not_measured("the name of Pageant's pipe", &failure.to_string()),
    }
    match std::env::var("SSH_AUTH_SOCK") {
        Ok(path) if is_pipe(&path) => agent(report, "SSH_AUTH_SOCK", &path, user),
        Ok(_) => report.tell("SSH_AUTH_SOCK", "set, and no pipe: passed over"),
        Err(_) => report.tell("SSH_AUTH_SOCK", "not set"),
    }
    // Its source, src/sshagent/SSHAgent.cpp: it is a client of OpenSSH's pipe or of Pageant's window.
    report.tell(
        "KeePassXC",
        "makes no agent of its own; its keys are in one of the two above: unlock it, and see their numbers",
    );
}

fn agent(report: &mut Report, which: &str, path: &str, user: &Sid) {
    let pipe = match open_pipe(path) {
        Ok(pipe) => pipe,
        Err(failure) if failure.code == ERROR_FILE_NOT_FOUND => {
            return report.not_measured(
                &format!("{which}: whose its pipe is"),
                "it does not run here",
            );
        }
        Err(failure) if failure.code == ERROR_PIPE_BUSY => {
            return report
                .not_measured(&format!("{which}: whose its pipe is"), "busy; run it again");
        }
        Err(failure) => {
            report.check(
                &format!("{which}: its pipe can be opened"),
                Ok((false, failure.to_string())),
            );
            return;
        }
    };
    report.check(
        &format!("{which}: the pipe's owner is one the product trusts"),
        owner(&pipe).and_then(|owner| who(&owner, user)),
    );
    report.tell(
        &format!("{which}: the program behind it"),
        &server(&pipe).unwrap_or_else(|failure| format!("may not be asked: {failure}")),
    );
    report.check(
        &format!("{which}: it says which keys it has"),
        keys(pipe).map(|text| (true, text)),
    );
}

/// Asks for the keys as OpenSSH's protocol says (draft-ietf-sshm-ssh-agent). Only their number is looked at.
fn keys(pipe: OwnedHandle) -> Result<String> {
    /// `SSH_AGENTC_REQUEST_IDENTITIES`, with its length.
    const QUESTION: [u8; 5] = [0, 0, 0, 1, 11];
    /// `SSH_AGENT_IDENTITIES_ANSWER`.
    const ANSWER: u8 = 12;
    const LONGEST: usize = 1 << 20;
    let pipe = Pipe::new(pipe)?;
    pipe.write(&QUESTION, PATIENCE)?;
    let mut head = [0_u8; 4];
    fill(&pipe, &mut head)?;
    let length = u32::from_be_bytes(head) as usize;
    if length == 0 || length > LONGEST {
        return Err(Failure::new(
            format!("an answer of {length} bytes"),
            u32::MAX,
        ));
    }
    let mut answer = vec![0_u8; length];
    fill(&pipe, &mut answer)?;
    match answer.as_slice() {
        [ANSWER, a, b, c, d, ..] => Ok(format!("{} keys", u32::from_be_bytes([*a, *b, *c, *d]))),
        [kind, ..] => Err(Failure::new(format!("an answer of type {kind}"), u32::MAX)),
        [] => Err(Failure::new("no answer", u32::MAX)),
    }
}

fn fill(pipe: &Pipe, room: &mut [u8]) -> Result<()> {
    let mut at = 0;
    while at < room.len() {
        let count = pipe.read(&mut room[at..], PATIENCE)?;
        if count == 0 {
            return Err(Failure::new("it closed the pipe", u32::MAX));
        }
        at += count;
    }
    Ok(())
}

/// The name and version of the program that made the pipe; not where it is.
fn server(pipe: &OwnedHandle) -> Result<String> {
    let mut id = 0;
    // SAFETY: an open pipe and a place for the number.
    check(
        unsafe { GetNamedPipeServerProcessId(raw(pipe), &mut id) },
        "GetNamedPipeServerProcessId",
    )?;
    // SAFETY: only numbers go in.
    let process = own(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id) },
        "OpenProcess",
    )?;
    let (mut room, mut length) = (vec![0_u16; 32 * 1024], 32 * 1024);
    // SAFETY: an open process and room for as many units.
    check(
        unsafe {
            QueryFullProcessImageNameW(
                raw(&process),
                PROCESS_NAME_WIN32,
                room.as_mut_ptr(),
                &mut length,
            )
        },
        "QueryFullProcessImageNameW",
    )?;
    let path = String::from_utf16_lossy(&room[..length as usize]);
    let name = path.rsplit('\\').next().unwrap_or_default();
    let version = version(&path).unwrap_or_else(|failure| format!("no version ({failure})"));
    Ok(format!("{name} {version}"))
}

fn version(path: &str) -> Result<String> {
    let path = wide(path);
    // SAFETY: a string with its end mark; nobody wants the second number.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), null_mut()) };
    if size == 0 {
        return Err(Failure::last("GetFileVersionInfoSizeW"));
    }
    let mut block = vec![0_u32; (size as usize).div_ceil(4)];
    // SAFETY: room for as many bytes as are named.
    check(
        unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) },
        "GetFileVersionInfoW",
    )?;
    let (mut found, mut length) = (null_mut(), 0);
    // SAFETY: the block the call before filled, a string with its end mark, places for the answers.
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr().cast(),
            wide(r"\").as_ptr(),
            &mut found,
            &mut length,
        )
    };
    if ok == 0 || found.is_null() || (length as usize) < size_of::<VS_FIXEDFILEINFO>() {
        return Err(Failure::new("VerQueryValueW", u32::MAX));
    }
    // SAFETY: the call says that the structure is there, inside `block`, which still lives.
    let info = unsafe { found.cast::<VS_FIXEDFILEINFO>().read_unaligned() };
    let (high, low) = (info.dwProductVersionMS, info.dwProductVersionLS);
    Ok(format!(
        "{}.{}.{}.{}",
        high >> 16,
        high & 0xFFFF,
        low >> 16,
        low & 0xFFFF
    ))
}

fn list() -> Result<Vec<String>> {
    let failed = |error: std::io::Error| Failure::of("listing the pipes", &error);
    std::fs::read_dir(r"\\.\pipe\")
        .map_err(failed)?
        .map(|entry| {
            entry
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .map_err(failed)
        })
        .collect()
}

/// A pipe's name without the user's.
fn hidden(name: &str, user: &str) -> String {
    let (lower, user) = (name.to_lowercase(), user.to_lowercase());
    let Some(at) = lower.find(&user).filter(|_| !user.is_empty()) else {
        return name.to_owned();
    };
    // Small letters can be longer than large ones; where that moves anything the whole name is left out.
    match (name.get(..at), name.get(at + user.len()..)) {
        (Some(before), Some(after)) if lower.len() == name.len() => format!("{before}USER{after}"),
        _ => "(a name with the user's in it)".to_owned(),
    }
}

fn user_name() -> Result<String> {
    // `UNLEN` (256) and the end mark.
    let (mut room, mut length) = ([0_u16; 257], 257);
    // SAFETY: room for as many units as are named.
    check(
        unsafe { GetUserNameW(room.as_mut_ptr(), &mut length) },
        "GetUserNameW",
    )?;
    Ok(String::from_utf16_lossy(
        &room[..(length as usize).saturating_sub(1)],
    ))
}

/// The product's own calculation (`w6_pageant_pipe` in crates/platform/src/agent/windows.rs).
fn pageant(user: &str) -> Result<String> {
    let text = b"Pageant\0";
    let size = text
        .len()
        .next_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize);
    let mut block = vec![0_u8; size];
    block[..text.len()].copy_from_slice(text);
    // SAFETY: as many bytes as are named, which may be written.
    check(
        unsafe {
            CryptProtectMemory(
                block.as_mut_ptr().cast(),
                size as u32,
                CRYPTPROTECTMEMORY_CROSS_PROCESS,
            )
        },
        "CryptProtectMemory",
    )?;
    let mut hasher = Sha256::new();
    hasher.update((size as u32).to_be_bytes());
    hasher.update(&block);
    let hash: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!(r"\\.\pipe\pageant.{user}.{hash}"))
}
