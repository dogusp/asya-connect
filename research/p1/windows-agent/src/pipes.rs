//! Whether a path that begins with `\\.\pipe\` can lead out of the pipes, and whose a pipe is that we make.

use std::os::windows::io::OwnedHandle;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use windows_lock::win::{Descriptor, Failure, Result, Sid, check, own, raw, system_root, wide};
use windows_sys::Win32::Foundation::{ERROR_INVALID_OWNER, ERROR_PIPE_CONNECTED, ERROR_PIPE_LOCAL};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_TYPE_PIPE, GetFileType, GetFullPathNameW,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientComputerNameW,
    PIPE_ACCEPT_REMOTE_CLIENTS, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES,
};

use crate::report::Report;
use crate::system::{MARK, elevated, open_pipe, owner, who};

/// The product's rule (`is_pipe` in crates/platform/src/agent/windows.rs), word for word.
pub fn is_pipe(path: &str) -> bool {
    let mut parts = path.split(['\\', '/']);
    let prefix = [parts.next(), parts.next(), parts.next()] == [Some(""), Some(""), Some(".")]
        && parts
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case("pipe"));
    let mut named = false;
    prefix
        && parts.all(|part| {
            named = true;
            !part.trim_matches(['.', ' ']).is_empty()
        })
        && named
}

pub fn run(report: &mut Report, user: &Sid) {
    println!("\n== paths that begin as a pipe's");
    texts(report);
    if let Err(failure) = openings(report, user) {
        report.not_measured("opening such paths", &failure.to_string());
    }
    println!("\n== whose a pipe of ours is");
    owners(report, user);
}

// ---- as text: nothing is opened ----

/// What Windows makes of a path before it opens it.
fn full(path: &str) -> Result<String> {
    let path = wide(path);
    let mut room = vec![0_u16; 1024];
    // SAFETY: a string with its end mark and room for as many units as are named.
    let length = unsafe {
        GetFullPathNameW(
            path.as_ptr(),
            room.len() as u32,
            room.as_mut_ptr(),
            null_mut(),
        )
    } as usize;
    match room.get(..length) {
        None | Some([]) => Err(Failure::last("GetFullPathNameW")),
        Some(path) => Ok(String::from_utf16_lossy(path)),
    }
}

fn stays(full: &str) -> bool {
    const PIPES: &str = r"\\.\pipe\";
    full.len() > PIPES.len()
        && full
            .get(..PIPES.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(PIPES))
}

/// Every path of up to three parts out of these, with every kind of stroke between them.
fn texts(report: &mut Report) {
    const PARTS: [&str; 14] = [
        "x", ".", "..", "...", "", " ", ".. ", " ..", ". .", "..x", "x..", "x. ", "a:b", "..\t",
    ];
    let mut paths: Vec<String> = [r"\\.\pipe", "//./pipe", r"\\.\PIPE", r"\/.\pipe"]
        .map(str::to_owned)
        .to_vec();
    let (mut asked, mut allowed, mut out) = (0, 0, Vec::new());
    for _ in 0..3 {
        paths = paths
            .iter()
            .flat_map(|path| {
                PARTS
                    .iter()
                    .flat_map(move |part| ['\\', '/'].map(|stroke| format!("{path}{stroke}{part}")))
            })
            .collect();
        for path in &paths {
            asked += 1;
            if !is_pipe(path) {
                continue;
            }
            allowed += 1;
            match full(path) {
                Ok(full) if stays(&full) => {}
                Ok(full) => out.push(format!("{path:?} -> {full:?}")),
                Err(failure) => out.push(format!("{path:?}: {failure}")),
            }
        }
    }
    let examples = out.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
    report.check(
        "every path that the product takes for a pipe is one to Windows too",
        Ok((
            out.is_empty(),
            format!(
                "{allowed} of {asked} taken, {} lead out {examples}",
                out.len()
            ),
        )),
    );
    for path in [
        r"\\.\pipe\..\UNC\host\pipe\x",
        "//./pipe/../UNC/host/pipe/x",
        r"\\.\pipe\.. \UNC\host\pipe\x",
        r"\\.\pipe\...\UNC\host\pipe\x",
        r"\\.\pipe\x\..\..\UNC\host\pipe\x",
        r"\\.\pipe\x\..\y",
        r"\\?\pipe\..\UNC\host\pipe\x",
    ] {
        let text = full(path).unwrap_or_else(|failure| failure.to_string());
        let taken = if is_pipe(path) { "taken" } else { "refused" };
        report.tell(&format!("{path} ({taken} by the product)"), &text);
    }
}

// ---- opened: only what is on this computer ----

/// A pipe for the user alone, and how each client came: `true` through the network.
fn serve(name: &str, user: &Sid) -> Result<Receiver<Result<bool>>> {
    let path = format!(r"\\.\pipe\{name}");
    let rights = format!("D:P(A;;GA;;;{})", user.text()?);
    let first = make(&path, Some(&rights), true)?;
    let (tell, told) = mpsc::channel();
    std::thread::spawn(move || {
        let mut pipe = first;
        loop {
            // SAFETY: our own pipe without overlapped I/O.
            let connected = check(
                unsafe { ConnectNamedPipe(raw(&pipe), null_mut()) },
                "ConnectNamedPipe",
            );
            let came = match connected {
                Err(failure) if failure.code != ERROR_PIPE_CONNECTED => Err(failure),
                _ => through_the_network(&pipe),
            };
            // The next one is there before this one goes, so the name never does.
            let next = make(&path, Some(&rights), true);
            if tell.send(came).is_err() {
                return;
            }
            // SAFETY: our own pipe.
            unsafe { DisconnectNamedPipe(raw(&pipe)) };
            let Ok(next) = next else { return };
            pipe = next;
        }
    });
    Ok(told)
}

fn through_the_network(pipe: &OwnedHandle) -> Result<bool> {
    let mut room = [0_u16; 256];
    // SAFETY: our own pipe and room for as many bytes as are named.
    let result = check(
        unsafe {
            GetNamedPipeClientComputerNameW(raw(pipe), room.as_mut_ptr(), size_of_val(&room) as u32)
        },
        "GetNamedPipeClientComputerNameW",
    );
    match result {
        // The name itself is nobody's business.
        Ok(()) => Ok(true),
        Err(failure) if failure.code == ERROR_PIPE_LOCAL => Ok(false),
        Err(failure) => Err(failure),
    }
}

fn make(path: &str, descriptor: Option<&str>, remote: bool) -> Result<OwnedHandle> {
    let descriptor = descriptor.map(Descriptor::parse).transpose()?;
    let attributes = descriptor.as_ref().map(|one| one.attributes(false));
    let path = wide(path);
    let clients = if remote {
        PIPE_ACCEPT_REMOTE_CLIENTS
    } else {
        PIPE_REJECT_REMOTE_CLIENTS
    };
    // SAFETY: a string with its end mark; the attributes and what they point to live until the call returns.
    own(
        unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | clients,
                PIPE_UNLIMITED_INSTANCES,
                0,
                4096,
                0,
                attributes.as_ref().map_or(null(), std::ptr::from_ref),
            )
        },
        "CreateNamedPipeW",
    )
}

/// Whether anything is there, for reading alone: a file is not to be written to.
fn look(path: &str) -> Result<OwnedHandle> {
    let path = wide(path);
    // SAFETY: a string with its end mark, no attributes, no template.
    own(
        unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        },
        "CreateFileW",
    )
}

fn openings(report: &mut Report, user: &Sid) -> Result<()> {
    let name = format!("{MARK}-{}", std::process::id());
    let clients = serve(&name, user)?;
    let file = format!(r"{}\win.ini", system_root());
    let direct = format!(r"\\.\pipe\{name}");
    // The control: without it the others mean nothing.
    let (reached, text) = reached(&direct, &clients);
    report.check("the pipe itself opens", Ok((reached, text)));
    for path in [
        format!(r"\\.\pipe\x\..\{name}"),
        format!(r"\\.\pipe\..\pipe\{name}"),
        format!(r"\\.\pipe\..\UNC\127.0.0.1\pipe\{name}"),
        format!("//./pipe/../UNC/127.0.0.1/pipe/{name}"),
        format!(r"\\.\pipe\.. \UNC\127.0.0.1\pipe\{name}"),
        format!(r"\\.\pipe\...\UNC\127.0.0.1\pipe\{name}"),
        format!(r"\\.\pipe\..\{file}"),
        format!(r"\\?\pipe\..\UNC\127.0.0.1\pipe\{name}"),
    ] {
        let (reached, text) = self::reached(&path, &clients);
        // What opens nothing may be taken; what opens something by a detour may not.
        report.check(
            &format!("{path}: refused by the product, or leads nowhere"),
            Ok((!reached || !is_pipe(&path), text)),
        );
    }
    Ok(())
}

/// Whether the path opened anything, and what.
fn reached(path: &str, clients: &Receiver<Result<bool>>) -> (bool, String) {
    let opened = match look(path) {
        Ok(opened) => opened,
        Err(failure) => return (false, format!("nothing: {failure}")),
    };
    // SAFETY: an open handle.
    if unsafe { GetFileType(raw(&opened)) } != FILE_TYPE_PIPE {
        return (true, "LEFT THE PIPES: it opened a file".to_owned());
    }
    let text = match clients.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(true)) => "LEFT THE PIPES: our pipe was reached through the network",
        Ok(Ok(false)) => "our pipe, on this computer",
        Ok(Err(failure)) => return (true, format!("our pipe; how is not known: {failure}")),
        Err(_) => "a pipe, and not ours",
    };
    (true, text.to_owned())
}

// ---- owners ----

/// With which owners Windows lets this program make a pipe.
fn owners(report: &mut Report, user: &Sid) {
    let (is_elevated, sid) = match (elevated(), user.text()) {
        (Ok(elevated), Ok(sid)) => (elevated, sid),
        (Err(failure), _) | (_, Err(failure)) => {
            return report.not_measured("who we are", &failure.to_string());
        }
    };
    report.tell(
        "this run",
        if is_elevated {
            "\"as administrator\" (elevated)"
        } else {
            "as an ordinary program; run it once more elevated"
        },
    );
    let mut number = 0;
    let mut with = |descriptor: Option<&str>| {
        number += 1;
        let path = format!(r"\\.\pipe\{MARK}-{}-{number}", std::process::id());
        let _server = make(&path, descriptor, false)?;
        owner(&open_pipe(&path)?).and_then(|owner| who(&owner, user))
    };
    match with(None) {
        Ok((_, text)) => report.tell("no owner named: it belongs to", &text),
        Err(failure) => report.not_measured("no owner named", &failure.to_string()),
    }
    // The product's own pipe (`user_pipe` in crates/platform/src/raw/windows.rs).
    report.check(
        "the user named: it belongs to the user, and opens",
        with(Some(&format!("O:{sid}D:P(A;;GA;;;{sid})")))
            .map(|(_, text)| (text == "the user", text)),
    );
    // What makes these owners worth trusting: nobody can claim them who is not one of them.
    for (name, short, may) in [
        ("Windows", "SY", false),
        ("the administrators", "BA", is_elevated),
        ("everybody", "WD", false),
    ] {
        let result = with(Some(&format!("O:{short}D:P(A;;GA;;;{sid})")));
        report.check(
            &format!("{name} named: {}", if may { "allowed" } else { "refused" }),
            match result {
                Ok((_, text)) => Ok((may, format!("made; it belongs to {text}"))),
                Err(failure) if failure.code == ERROR_INVALID_OWNER => {
                    Ok((!may, failure.to_string()))
                }
                Err(failure) => Err(failure),
            },
        );
    }
}
