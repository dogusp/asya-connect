//! M2 of docs/PORT.md: a worker's life on macOS, as sections 5.3 and 5.4 design it.
//!
//! Without arguments this is the main process; it starts itself again for every worker. It opens no
//! window, makes no file and talks only to its own listeners on 127.0.0.1. Every wait has a limit.
//! Ends with 0 when every question was answered, whatever the answer was.

mod system;
mod worker;

use std::collections::BTreeMap;
use std::ffi::c_int;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
use rustix::process::{Pid, Signal, WaitOptions, WaitStatus, kill_process, waitpid};
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, Interest};

use system::Way;

/// A limit for everything the main process waits for.
const LIMIT: Duration = Duration::from_secs(20);

/// How many workers the third part starts. A descriptor or a process lost per worker shows as a
/// difference of 100 or more against a tolerance of none, and the race between "has ended" and "can
/// be collected" gets 300 chances. 1,000 would show nothing else and take three times as long.
const WORKERS: usize = 300;

#[derive(Default)]
struct Tally {
    answered: u32,
    different: u32,
    unanswered: u32,
}

impl Tally {
    /// A question whose answer the design foresees.
    fn judge(&mut self, what: &str, as_designed: bool, answer: &str) {
        self.answered += 1;
        let verdict = if as_designed {
            "as designed"
        } else {
            "DIFFERENT"
        };
        self.different += u32::from(!as_designed);
        println!("  {what}: {answer} | {verdict}");
    }

    /// A question whose answer is only written down.
    fn note(&mut self, what: &str, answer: &str) {
        self.answered += 1;
        println!("  {what}: {answer} | written down");
    }

    fn open(&mut self, what: &str, why: &str) {
        self.unanswered += 1;
        println!("  {what}: {why} | NOT ANSWERED");
    }
}

/// Starts a worker with a channel.
fn start(arguments: &[&str], way: Way) -> io::Result<(Pid, UnixStream)> {
    let (ours, theirs) = UnixStream::pair()?;
    let theirs = system::out_of_the_way(theirs.into())?;
    let pid = system::start(arguments, &[(theirs.as_fd(), system::CHANNEL)], way)?;
    ours.set_read_timeout(Some(LIMIT))?;
    Ok((pid, ours))
}

/// Waits for a worker that ends by itself: each has an `alarm`.
fn collect(pid: Pid) -> io::Result<WaitStatus> {
    loop {
        match waitpid(Some(pid), WaitOptions::empty()) {
            Ok(Some((_, status))) => return Ok(status),
            Ok(None) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn said(status: WaitStatus) -> String {
    match (status.exit_status(), status.terminating_signal()) {
        (Some(number), _) => format!("exit status {number}"),
        (_, Some(number)) => format!("signal {number}"),
        _ => "neither an exit status nor a signal".into(),
    }
}

/// Waits until `fd` can be read or has ended.
fn readable(fd: impl AsFd, limit: Duration) -> io::Result<bool> {
    let limit = Timespec {
        tv_sec: i64::try_from(limit.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: limit.subsec_nanos().into(),
    };
    let mut wait = [PollFd::new(&fd, PollFlags::IN)];
    Ok(poll(&mut wait, Some(&limit))? > 0)
}

// ---- 1. One whole life, without a lock, locked, and locked without `warm_up` --------------------------

/// What a worker said: the error's number (0: it worked) and a text, by question.
type Answers = BTreeMap<String, (c_int, String)>;

/// A connection to a server of our own that answers once and then closes its side.
fn connection() -> io::Result<TcpStream> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (mut server, _) = listener.accept()?;
    server.set_read_timeout(Some(LIMIT))?;
    std::thread::spawn(move || {
        let mut asked = [0; 4];
        if server.read_exact(&mut asked).is_ok() && &asked == b"ping" {
            let _ = server.write_all(b"pong");
            let _ = server.read(&mut asked);
        }
    });
    Ok(client)
}

fn hand_over(channel: &UnixStream, socket: &TcpStream) -> io::Result<()> {
    let handles = [socket.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&handles)) {
        return Err(io::Error::other("no room for the descriptor"));
    }
    sendmsg(
        channel,
        &[IoSlice::new(b"s")],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

fn one_life(locked: bool, warm: bool, lure: u16) -> io::Result<(Vec<String>, Answers)> {
    let lure = lure.to_string();
    let locked = if locked { "locked" } else { "unlocked" };
    let warm = if warm { "warm" } else { "cold" };
    let (pid, mut channel) = start(&["--life", locked, warm, &lure], Way::Talking)?;
    // Kept until the worker has ended: what happens when it is not is a question for M3.
    let socket = connection()?;
    // As `Keeper::copy` of stream/unix.rs does: the mode belongs to the socket, not to one descriptor of it.
    rustix::io::ioctl_fionbio(&socket, true)?;
    let (mut order, mut answers) = (Vec::new(), Answers::new());
    let mut lines = BufReader::new(channel.try_clone()?);
    let mut line = String::new();
    loop {
        line.clear();
        if lines.read_line(&mut line)? == 0 {
            break;
        }
        match line.trim_end_matches('\n') {
            "ASK" => channel.write_all(b"ok")?,
            text => {
                let mut parts = text.splitn(3, '\t');
                let what = parts.next().unwrap_or_default().to_owned();
                let number = parts
                    .next()
                    .and_then(|number| number.parse().ok())
                    .unwrap_or(-1);
                let words = parts.next().unwrap_or_default().to_owned();
                match what.as_str() {
                    "SOCKET" => hand_over(&channel, &socket)?,
                    "END" => break,
                    _ => {
                        order.push(what.clone());
                        answers.insert(what, (number, words));
                    }
                }
            }
        }
    }
    let status = collect(pid)?;
    if status.exit_status() != Some(0) {
        println!(
            "  the worker ({locked}, {warm}) ended early: {}",
            said(status)
        );
    }
    Ok((order, answers))
}

fn lives(tally: &mut Tally) -> io::Result<()> {
    println!(
        "== 1. A worker's whole life: without the lock (the control), locked, locked without warm_up"
    );
    // Connections to it succeed without anybody accepting them.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let lure = listener.local_addr()?.port();
    let (order, control) = one_life(false, true, lure)?;
    let (_, warm) = one_life(true, true, lure)?;
    let (_, cold) = one_life(true, false, lure)?;
    if let Some((_, why)) = warm.get("NOT LOCKED") {
        tally.open("the lock", why);
    }
    let show = |answers: &Answers, what: &str| match answers.get(what) {
        None => "no answer".to_owned(),
        Some((0, words)) if words.is_empty() => "works".to_owned(),
        Some((_, words)) => words.clone(),
    };
    for what in &order {
        let text = format!(
            "unlocked: {} | locked: {} | not warmed up: {}",
            show(&control, what),
            show(&warm, what),
            show(&cold, what)
        );
        let number = |answers: &Answers| answers.get(what).map(|(number, _)| *number);
        let (before, after) = (number(&control), number(&warm));
        if after.is_none() {
            tally.open(what, &text);
        } else if what.starts_with("note: ") {
            tally.note(what, &text);
        } else if what.starts_with("port 9: ") {
            // Without the lock nobody listens there; with it, nobody may even ask.
            if before == Some(libc::ECONNREFUSED) {
                tally.judge(what, after == Some(libc::EPERM), &text);
            } else {
                tally.open(what, &text);
            }
        } else if before != Some(0) {
            tally.open(what, &text);
        } else if what.starts_with("wall: ") {
            tally.judge(what, after == Some(libc::EPERM), &text);
        } else {
            tally.judge(what, after == Some(0), &text);
        }
    }
    Ok(())
}

// ---- 2. Only what is named goes to the worker -----------------------------------------------------------

fn descriptors(tally: &mut Tally) -> io::Result<()> {
    println!("== 2. POSIX_SPAWN_CLOEXEC_DEFAULT, with a descriptor of ours that forgot FD_CLOEXEC");
    let (one, _other) = UnixStream::pair()?;
    // SAFETY: a new number for an open descriptor; nobody else owns the new one.
    let forgotten = unsafe {
        let number = libc::fcntl(one.as_raw_fd(), libc::F_DUPFD, 40);
        if number < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(number)
    };
    let mut lists = Vec::new();
    for way in [Way::Forgetful, Way::Product] {
        let (pid, mut channel) = start(&["--list"], way)?;
        let mut list = String::new();
        channel.read_to_string(&mut list)?;
        collect(pid)?;
        lists.push(list);
    }
    let number = forgotten.as_raw_fd().to_string();
    let text = format!("without the flag: {} | with it: {}", lists[0], lists[1]);
    if lists[0].split([' ', ',']).any(|one| one == number) {
        tally.judge(
            "the worker's descriptors and folder",
            lists[1] == "0 1 2 3, in /",
            &text,
        );
    } else {
        tally.open("the worker's descriptors and folder", &text);
    }
    Ok(())
}

// ---- 3. Many workers, watched through a kqueue inside tokio ----------------------------------------------

#[derive(Default)]
struct Many {
    ready: Vec<Duration>,
    told: Vec<Duration>,
    collected: Vec<Duration>,
    /// `kevent` said ESRCH: the worker was already ending when it was to be watched.
    gone: u32,
    /// `waitpid(WNOHANG)` had nothing yet, although the worker's end had been told.
    early_after_event: u32,
    early_after_gone: u32,
    wrong: u32,
}

async fn within<T>(what: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(LIMIT, what)
        .await
        .unwrap_or_else(|_| Err(io::Error::from_raw_os_error(libc::ETIMEDOUT)))
}

/// Waits for the end as PORT.md 5.4 says. `None`: it had ended before it could be watched.
fn watcher(pid: Pid) -> io::Result<Option<AsyncFd<OwnedFd>>> {
    let queue = match system::watch(pid) {
        Ok(queue) => queue,
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
        Err(error) => return Err(error),
    };
    readable_queue(queue).map(Some)
}

fn readable_queue(queue: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // Only for reading: a kqueue cannot be waited for to become writable.
    // SAFETY: the `AsyncFd` owns the queue, which always gives the same number.
    unsafe { AsyncFd::register_with_interest(queue, Interest::READABLE) }
        .map_err(|error| error.into_parts().1)
}

async fn ended(queue: &AsyncFd<OwnedFd>) -> io::Result<()> {
    loop {
        let mut guard = queue.readable().await?;
        if system::take_event(queue.get_ref().as_fd(), Some(Duration::ZERO))? {
            return Ok(());
        }
        guard.clear_ready();
    }
}

async fn one_of_many(turn: usize, many: &mut Many) -> io::Result<()> {
    let role = if turn % 3 == 0 { "--stay" } else { "--quick" };
    let begun = Instant::now();
    let (pid, channel) = start(&[role], Way::Talking)?;
    channel.set_nonblocking(true)?;
    let mut channel = tokio::net::UnixStream::from_std(channel)?;
    // Two of three are watched from the start, the third only when its channel has ended.
    let mut watch = None;
    if turn % 3 != 2 {
        watch = Some(watcher(pid)?);
    }
    let mut byte = [0];
    within(async { channel.read_exact(&mut byte).await }).await?;
    many.ready.push(begun.elapsed());
    if turn % 3 == 2 {
        // To the end of the channel, which comes while the process is still ending.
        within(async { channel.read(&mut byte).await }).await?;
        watch = Some(watcher(pid)?);
    }
    let killed = Instant::now();
    if turn % 3 == 0 {
        kill_process(pid, Signal::KILL)?;
    }
    let was_gone = match watch.flatten() {
        Some(queue) => {
            within(ended(&queue)).await?;
            many.told.push(killed.elapsed());
            false
        }
        None => {
            many.gone += 1;
            true
        }
    };
    let told = Instant::now();
    let mut first = true;
    let status = loop {
        if let Some((_, status)) = waitpid(Some(pid), WaitOptions::NOHANG)? {
            break status;
        }
        if first {
            first = false;
            if was_gone {
                many.early_after_gone += 1
            } else {
                many.early_after_event += 1
            }
        }
        if told.elapsed() > LIMIT {
            return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
        }
        tokio::task::yield_now().await;
    };
    many.collected.push(told.elapsed());
    let right = if turn % 3 == 0 {
        status.terminating_signal() == Some(libc::SIGKILL)
    } else {
        status.exit_status() == Some(7)
    };
    if !right {
        many.wrong += 1;
        println!("  worker {turn} ended with {}", said(status));
    }
    Ok(())
}

fn shown(times: &mut [Duration]) -> String {
    times.sort_unstable();
    match (times.get(times.len() / 2), times.last()) {
        (Some(middle), Some(most)) => format!(
            "median {:.2} ms, most {:.2} ms, of {}",
            middle.as_secs_f64() * 1000.0,
            most.as_secs_f64() * 1000.0,
            times.len()
        ),
        _ => "none".into(),
    }
}

fn many(tally: &mut Tally) -> io::Result<()> {
    println!(
        "== 3. {WORKERS} locked workers one after the other: killed, ended, ended before being watched"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut many = Many::default();
    // The first ones warm everything up; the counts begin after them.
    let (mut before, mut memory) = (Vec::new(), 0);
    let begun = Instant::now();
    for turn in 0..WORKERS {
        if turn == 15 {
            before = system::open_numbers(1024);
            memory = system::footprint();
        }
        if let Err(error) = runtime.block_on(one_of_many(turn, &mut many)) {
            tally.open(
                "many workers",
                &format!("stopped at number {turn}: {error}"),
            );
            return Ok(());
        }
    }
    let took = begun.elapsed();
    let after = system::open_numbers(1024);
    let grown = system::footprint().saturating_sub(memory);
    tally.note("all of them", &format!("{:.1} s", took.as_secs_f64()));
    tally.judge(
        "each ended as it should",
        many.wrong == 0,
        &format!("{} did not", many.wrong),
    );
    let text = format!("{} before, {} after", before.len(), after.len());
    tally.judge("open descriptors", before.len() == after.len(), &text);
    tally.note("memory grew by", &format!("{grown} KiB"));
    // SAFETY: asks for any child, without waiting. Every child has been collected by its number.
    let left = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
    let none = left == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
    tally.judge(
        "no child is left",
        none,
        if none { "ECHILD" } else { "there is one" },
    );
    tally.note(
        "from the start until the lock stands",
        &shown(&mut many.ready),
    );
    tally.note(
        "from kill, or ready, until the kqueue tells",
        &shown(&mut many.told),
    );
    tally.note(
        "from then until it is collected",
        &shown(&mut many.collected),
    );
    tally.note(
        "ESRCH when it was to be watched",
        &format!("{} workers", many.gone),
    );
    // The product asks again after the end was told (PORT.md 5.4), so these two are no longer questions of the
    // design, but they say how often it is needed.
    let early = many.early_after_event;
    let text = format!("{early} of {}", many.told.len());
    tally.note("nothing to collect yet right after the event", &text);
    let text = format!("{} of {}", many.early_after_gone, many.gone);
    tally.note("nothing to collect yet right after ESRCH", &text);
    let longest = many.collected.iter().max().copied().unwrap_or_default();
    let text = format!("{:.2} ms at most", longest.as_secs_f64() * 1000.0);
    tally.judge(
        "asking again collects it soon",
        longest < Duration::from_secs(1),
        &text,
    );
    runtime.block_on(ended_before(tally))
}

/// A worker that had ended before anybody watched it, and one that somebody else collected.
async fn ended_before(tally: &mut Tally) -> io::Result<()> {
    let (pid, _channel) = start(&["--quick"], Way::Talking)?;
    collect(pid)?;
    let none = matches!(watcher(pid), Ok(None));
    let text = if none { "ESRCH" } else { "something else" };
    tally.judge("watching a worker that was collected", none, text);
    let again = waitpid(Some(pid), WaitOptions::NOHANG);
    let gone = matches!(again, Err(Errno::CHILD));
    let text = match again {
        Err(error) => error.to_string(),
        Ok(_) => "no error".to_owned(),
    };
    tally.judge("collecting it once more is ECHILD", gone, &text);
    let queue = readable_queue(system::ended_already()?)?;
    let begun = Instant::now();
    let came = within(ended(&queue)).await;
    let text = match &came {
        Ok(()) => format!("after {:.2} ms", begun.elapsed().as_secs_f64() * 1000.0),
        Err(error) => error.to_string(),
    };
    tally.judge(
        "the queue that is ready at once (EVFILT_USER)",
        came.is_ok(),
        &text,
    );
    Ok(())
}

// ---- 4. The main process is killed while the worker computes ------------------------------------------------

fn orphan(kind: &str) -> io::Result<(Option<Duration>, Option<u8>)> {
    // The worker holds the pipe's other end: it ends when the worker does, and not before.
    let (mut life, end) = io::pipe()?;
    let (_ours, theirs) = UnixStream::pair()?;
    let (theirs, end) = (
        system::out_of_the_way(theirs.into())?,
        system::out_of_the_way(end.into())?,
    );
    let handed = [(theirs.as_fd(), system::CHANNEL), (end.as_fd(), 4)];
    let middle = system::start(&["--middle", kind], &handed, Way::Talking)?;
    drop((theirs, end));
    let mut number = [0; 4];
    let ready = readable(&life, LIMIT)?;
    let named = ready && life.read_exact(&mut number).is_ok();
    // A moment for the worker to get into its computation.
    std::thread::sleep(Duration::from_millis(50));
    kill_process(middle, Signal::KILL)?;
    let killed = Instant::now();
    collect(middle)?;
    if !named {
        return Err(io::Error::other("the worker did not start"));
    }
    let limit = if kind == "none" {
        Duration::from_secs(2)
    } else {
        LIMIT
    };
    let mut word = None;
    while killed.elapsed() < limit && readable(&life, limit.saturating_sub(killed.elapsed()))? {
        let mut byte = [0];
        if life.read(&mut byte)? == 0 {
            return Ok((Some(killed.elapsed()), word));
        }
        word = Some(byte[0]);
    }
    // Still there, as its end of the pipe is open, so the number is still its own.
    if let Some(worker) = Pid::from_raw(i32::from_le_bytes(number)) {
        kill_process(worker, Signal::KILL)?;
    }
    Ok((None, word))
}

fn orphans(tally: &mut Tally) -> io::Result<()> {
    println!(
        "== 4. The main process is killed while the locked worker computes and never reads its channel"
    );
    let (control, _) = orphan("none")?;
    let stays = control.is_none();
    let text = if stays {
        "still there after 2 s"
    } else {
        "ended by itself"
    };
    tally.note("nobody watches (the control)", text);
    for (kind, what) in [
        ("before", "the watching began before the lock"),
        ("after", "the watching began inside the lock"),
    ] {
        match orphan(kind)? {
            _ if !stays => tally.open(what, "the control ended too"),
            (Some(took), _) => {
                let text = format!("ended after {:.1} ms", took.as_secs_f64() * 1000.0);
                tally.judge(what, took < Duration::from_secs(1), &text);
            }
            (None, _) => tally.judge(what, false, "the worker stayed"),
        }
    }
    let (_, word) = orphan("late")?;
    let text = match word {
        Some(b'E') => "ESRCH",
        Some(b'W') => "watching was accepted",
        Some(_) => "another error",
        None => "no answer",
    };
    tally.judge(
        "watching a parent that is already gone",
        word == Some(b'E'),
        text,
    );
    Ok(())
}

// ---- 5. Crashes -----------------------------------------------------------------------------------------------

fn crashes(tally: &mut Tally) -> io::Result<()> {
    println!(
        "== 5. Crashes inside the lock end with 128 + the signal, so that macOS writes no report"
    );
    println!(
        "  (no control: a crash without the handlers would leave a report in the user's folder)"
    );
    let kinds: [(&str, &[c_int]); 7] = [
        ("raise", &[libc::SIGSEGV]),
        ("address", &[libc::SIGSEGV, libc::SIGBUS]),
        ("abort", &[libc::SIGABRT]),
        ("trap", &[libc::SIGTRAP]),
        ("illegal", &[libc::SIGILL]),
        ("stack", &[libc::SIGSEGV, libc::SIGBUS]),
        ("stack of a thread", &[libc::SIGSEGV, libc::SIGBUS]),
    ];
    for (kind, signals) in kinds {
        let (pid, _channel) = start(&["--crash", kind], Way::Talking)?;
        let status = collect(pid)?;
        let right = status
            .exit_status()
            .is_some_and(|number| signals.iter().any(|signal| number == 128 + signal));
        tally.judge(&format!("crash: {kind}"), right, &said(status));
        if status.terminating_signal().is_some() {
            tally.open("the other crashes", "not tried, as this one was not caught");
            break;
        }
    }
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        [] => {}
        ["--life", locked, warm, lure] => worker::life(
            locked == "locked",
            warm == "warm",
            lure.parse().unwrap_or(0),
        ),
        ["--list"] => worker::list(),
        ["--stay"] => worker::ready(true),
        ["--quick"] => worker::ready(false),
        ["--middle", kind] => worker::middle(kind),
        ["--busy", kind] => worker::busy(kind),
        ["--crash", kind] => worker::crash(kind),
        _ => {
            eprintln!("usage: p1-macos-process");
            std::process::exit(64);
        }
    }
    let mut tally = Tally::default();
    let parts: [(&str, fn(&mut Tally) -> io::Result<()>); 5] = [
        ("a whole life", lives),
        ("descriptors", descriptors),
        ("many workers", many),
        ("the main process is killed", orphans),
        ("crashes", crashes),
    ];
    for (name, part) in parts {
        if let Err(error) = part(&mut tally) {
            tally.open(name, &format!("stopped: {error}"));
        }
    }
    println!(
        "== SUMMARY: {} answered, {} of them different from the design, {} not answered",
        tally.answered, tally.different, tally.unanswered
    );
    std::process::exit(i32::from(tally.unanswered > 0));
}
