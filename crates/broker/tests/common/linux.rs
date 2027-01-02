//! Linux: the roles this binary plays when the broker starts it again as its resolver helper, the
//! real one and hostile ones, and the processes that are left.

use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::time::Duration;

use asya_connect_broker::{
    RESOLVER_HELPER_FD, ResolverHelper, SystemResolver, run_resolver_helper,
};
use asya_connect_sandbox::linux::{Policy, confine};

const HELPER_ROLE: &str = "--resolver-helper";

/// Names as the application looks them up: in helpers that are this binary.
pub(crate) fn resolver() -> Result<SystemResolver, Box<dyn std::error::Error>> {
    Ok(SystemResolver::new(helper("honest")?))
}

/// Plays a helper if the broker started this process as one.
pub(crate) fn play_a_role(args: &[String]) -> Option<ExitCode> {
    match args {
        [first, role, ..] if first == HELPER_ROLE => Some(helper_role(role)),
        _ => None,
    }
}

/// The resolver helper as the tests start it: this binary, in the role `role` (`honest`, or one
/// of the scripted roles in `helper_role`).
pub(crate) fn helper(role: &str) -> Result<ResolverHelper, Box<dyn std::error::Error>> {
    helper_from(&std::env::current_exe()?, role)
}

/// The resolver helper `program` (this binary or a copy of it), in the role `role`.
pub(crate) fn helper_from(
    program: &std::path::Path,
    role: &str,
) -> Result<ResolverHelper, Box<dyn std::error::Error>> {
    Ok(ResolverHelper::new(
        asya_connect_sandbox::linux::WorkerProgram::open(program)?,
        [HELPER_ROLE, role],
    ))
}

/// What a helper says when it is locked in (the wire format in `asya_connect_broker::helper`).
const READY: [u8; 1] = [3];

fn helper_role(role: &str) -> ExitCode {
    // SAFETY: the broker started this process with its channel on RESOLVER_HELPER_FD and
    // nothing else in this process owns that descriptor.
    let channel = unsafe { OwnedFd::from_raw_fd(RESOLVER_HELPER_FD) };
    // All but these lock themselves in as the real one does, or they would be asked nothing.
    if !matches!(
        role,
        "honest" | "little-memory" | "unlocked" | "never-ready" | "silent-exit"
    ) {
        let policy = Policy::new()
            .for_name_resolution()
            .keep_fd(channel.as_fd())
            .max_open_files(64);
        if confine(&policy).is_err() {
            return ExitCode::from(3);
        }
        // Another first word than the one that is asked for.
        let word: &[u8] = if role == "wrong-word" {
            b"ready"
        } else {
            &READY
        };
        let _ = rustix::net::send(&channel, word, rustix::net::SendFlags::NOSIGNAL);
    }
    let send = |bytes: &[u8]| {
        let mut request = [0u8; 512];
        let _ = rustix::net::recv(&channel, &mut request[..], rustix::net::RecvFlags::empty());
        let _ = rustix::net::send(&channel, bytes, rustix::net::SendFlags::empty());
    };
    match role {
        "honest" => run_resolver_helper(channel),
        // The same where the user lets every program have half a gibibyte of address space.
        "little-memory" => {
            use rustix::process::{Resource, Rlimit, setrlimit};
            let most = Some(512 << 20);
            let limit = Rlimit {
                current: most,
                maximum: most,
            };
            match setrlimit(Resource::As, limit) {
                Ok(()) => run_resolver_helper(channel),
                Err(_) => ExitCode::from(9),
            }
        }
        // Bytes that are no answer.
        "garbage" => {
            send(b"\x00\x05junk");
            ExitCode::SUCCESS
        }
        // An IPv4 record whatever was asked (the tests ask names of both families).
        "wrong-family" => {
            let mut answer = vec![0u8, 1, 4, 192, 0, 2, 1];
            answer.extend_from_slice(&[0; 12 + 4]);
            let mut ipv6_answer = vec![0u8, 1, 6];
            ipv6_answer.extend_from_slice(
                &std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            );
            ipv6_answer.extend_from_slice(&[0; 4]);
            let mut request = [0u8; 512];
            let received =
                rustix::net::recv(&channel, &mut request[..], rustix::net::RecvFlags::empty());
            let asked_v6 = received.is_ok() && request[0] == 6;
            let reply = if asked_v6 { answer } else { ipv6_answer };
            let _ = rustix::net::send(&channel, &reply, rustix::net::SendFlags::empty());
            ExitCode::SUCCESS
        }
        // Every name is unknown (a hermetic stand-in for a name server's NXDOMAIN).
        "not-found" => {
            send(&[1]);
            ExitCode::SUCCESS
        }
        // Scripted answers: 127.0.0.1 for A, "no address" for AAAA, delivered in a hostile way.
        "twice" | "answer-then-hang" | "fdpass" | "huge" | "empty" | "flood" => {
            scripted(role, &channel);
            ExitCode::SUCCESS
        }
        // Says that it is locked in and is not. If it is told a name all the same, it answers.
        "unlocked" => {
            let _ = rustix::net::send(&channel, &READY, rustix::net::SendFlags::NOSIGNAL);
            send(&[1]);
            ExitCode::SUCCESS
        }
        // Answers a question with a valid answer, which nobody asks after that first word.
        "wrong-word" => {
            send(&[1]);
            ExitCode::SUCCESS
        }
        // Never answers, or never says that it is ready.
        "hang" | "never-ready" => {
            std::thread::sleep(Duration::from_secs(60));
            ExitCode::SUCCESS
        }
        // Exits without a word.
        "silent-exit" => ExitCode::FAILURE,
        _ => ExitCode::from(9),
    }
}

/// The hostile ways of answering, for a request read from `channel`.
fn scripted(role: &str, channel: &OwnedFd) {
    use rustix::net::{SendFlags, recv, send};
    let mut request = [0u8; 512];
    let received = recv(channel, &mut request[..], rustix::net::RecvFlags::empty());
    let asked_v6 = received.is_ok() && request[0] == 6;
    let record = |last: u8| {
        let mut answer = vec![0u8, 1, 4, 127, 0, 0, last];
        answer.extend_from_slice(&[0; 12 + 4]);
        answer
    };
    let honest = if asked_v6 { vec![1u8] } else { record(1) };
    let say = |bytes: &[u8]| {
        let _ = send(channel, bytes, SendFlags::NOSIGNAL);
    };
    match role {
        // A second answer after the first: only the first is read.
        "twice" => {
            say(&honest);
            say(&if asked_v6 { vec![1u8] } else { record(2) });
        }
        // Answers, then stays: it is killed once its grace is over.
        "answer-then-hang" => {
            say(&honest);
            std::thread::sleep(Duration::from_secs(60));
        }
        // Descriptors attached to the answer: never accepted by the main side.
        "fdpass" => {
            use std::mem::MaybeUninit;
            // Its own end of the channel: locked in, it can open nothing.
            let fds = [channel.as_fd(); 8];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut control = rustix::net::SendAncillaryBuffer::new(&mut space);
            if !control.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)) {
                return;
            }
            let _ = rustix::net::sendmsg(
                channel,
                &[std::io::IoSlice::new(&honest)],
                &mut control,
                SendFlags::NOSIGNAL,
            );
        }
        // One packet far longer than any answer.
        "huge" => say(&vec![0u8; 100_000]),
        // An empty packet.
        "empty" => say(&[]),
        // Packets as fast as the socket takes them, then stays.
        "flood" => {
            for _ in 0..100_000 {
                if send(
                    channel,
                    &[0u8; 4000],
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                )
                .is_err()
                {
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(60));
        }
        _ => {}
    }
}

/// The processes this process started that still exist (zombies included).
pub(crate) fn children() -> Result<Vec<String>, std::io::Error> {
    let mut children = Vec::new();
    for task in std::fs::read_dir("/proc/self/task")? {
        let text = std::fs::read_to_string(task?.path().join("children")).unwrap_or_default();
        children.extend(text.split_whitespace().map(str::to_owned));
    }
    Ok(children)
}

/// Waits up to 2 s for every child process to be gone (a killed helper is reaped in the
/// background, a moment later); the ones left otherwise.
pub(crate) fn children_after_grace() -> Result<Vec<String>, std::io::Error> {
    for _ in 0..100 {
        let left = children()?;
        if left.is_empty() {
            return Ok(left);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    children()
}
