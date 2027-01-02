//! M3 of docs/PORT.md: framed messages with descriptors over `socketpair(AF_UNIX, SOCK_STREAM)`.
//!
//!   p1-macos-channel <folder>    <folder>: a temporary one that the caller made and removes
//!
//! It opens no window and talks only to itself on 127.0.0.1. Every wait has a limit. Ends with 0 when
//! every question was answered, whatever the answer was.

mod channel;
mod system;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_getfd};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
use rustix::net::sockopt;
use rustix::shm;

use channel::{AsyncChannel, Error, HEADER, MOST_BYTES, Packet, Reader, Writer};

/// A limit for a single wait.
const LIMIT: Duration = Duration::from_secs(5);
/// A limit for a whole stream of frames.
const STREAM_LIMIT: Duration = Duration::from_secs(90);

/// The frames of the mixed stream: 400,000 descriptors travel with them, and each is looked at. One
/// lost or left open in ten thousand would show 40 times. A million frames would show the same.
const MIXED_FRAMES: u64 = 200_000;

/// How often a descriptor is sent in each way in the first part. What takes it away there is made to
/// happen every time, so it is not a matter of luck.
const ROUNDS: usize = 10;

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

type Answer = Result<(), Error>;

fn other(text: &'static str) -> io::Error {
    io::Error::other(text)
}

fn readable(socket: BorrowedFd<'_>) -> io::Result<()> {
    let limit = Timespec {
        tv_sec: LIMIT.as_secs() as i64,
        tv_nsec: 0,
    };
    let mut wait = [PollFd::from_borrowed_fd(socket, PollFlags::IN)];
    match poll(&mut wait, Some(&limit))? {
        0 => Err(io::Error::from_raw_os_error(libc::ETIMEDOUT)),
        _ => Ok(()),
    }
}

/// The next frame, or an error within the limit.
fn next(reader: &mut Reader, socket: &OwnedFd) -> Result<Packet, Error> {
    loop {
        if let Some(packet) = reader.read(socket.as_fd())? {
            return Ok(packet);
        }
        readable(socket.as_fd())?;
    }
}

/// Lets the kernel look for descriptors that nobody can reach any more: it does so after any local
/// socket of any process was closed (`unp_gc`, `bsd/kern/uipc_usrreq.c`).
fn stir() -> io::Result<()> {
    for _ in 0..20 {
        drop(UnixStream::pair()?);
    }
    std::thread::sleep(Duration::from_millis(30));
    Ok(())
}

// ---- 1. Does a descriptor survive when the sender closes its own at once? ---------------------------------

#[derive(Clone, Copy, Debug)]
enum Kind {
    Memory,
    Tcp,
    Local,
    Pipe,
    File,
}

/// What shows that the other end of a descriptor is still the same.
enum Proof {
    Memory(u64),
    Tcp(TcpStream),
    Local(UnixStream),
    Pipe(io::PipeWriter),
    File(u64),
}

/// Shared memory as PORT.md 4.2 makes it.
fn memory(length: usize) -> io::Result<OwnedFd> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    let name = format!("/ac-{:024x}", now.as_nanos());
    let flags = shm::OFlags::CREATE | shm::OFlags::EXCL | shm::OFlags::RDWR;
    let memory = shm::open(name.as_str(), flags, shm::Mode::RUSR | shm::Mode::WUSR)?;
    shm::unlink(name.as_str())?;
    rustix::fs::ftruncate(&memory, length as u64)?;
    Ok(memory)
}

struct Mapped {
    start: *mut u64,
    length: usize,
}

impl Mapped {
    fn new(memory: &OwnedFd, length: usize, protection: ProtFlags) -> io::Result<Self> {
        // SAFETY: a new mapping at a place the kernel chooses.
        let start = unsafe { mmap(null_mut(), length, protection, MapFlags::SHARED, memory, 0) }?;
        Ok(Self {
            start: start.cast(),
            length,
        })
    }

    /// Every 4096th byte's number: enough to have touched each page.
    fn places(&self) -> impl Iterator<Item = *mut u64> + use<> {
        let start = self.start;
        // SAFETY: each stays inside the mapping.
        (0..self.length / 4096).map(move |page| unsafe { start.add(page * 512) })
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        // SAFETY: nobody keeps a pointer into it.
        let _ = unsafe { munmap(self.start.cast(), self.length) };
    }
}

fn sample(kind: Kind, folder: &Path, round: usize) -> io::Result<(OwnedFd, Proof)> {
    let mark = 0xA5A5_0000 + round as u64;
    Ok(match kind {
        Kind::Memory => {
            let memory = memory(16_384)?;
            let mapped = Mapped::new(&memory, 16_384, ProtFlags::READ | ProtFlags::WRITE)?;
            // SAFETY: the first number of the mapping.
            unsafe { mapped.start.write_volatile(mark) };
            (memory, Proof::Memory(mark))
        }
        Kind::Tcp => {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let ours = TcpStream::connect(listener.local_addr()?)?;
            let (mut server, _) = listener.accept()?;
            // A server that speaks first, as an SSH server does: this waits in the socket meanwhile.
            server.write_all(b"early")?;
            readable(ours.as_fd())?;
            (ours.into(), Proof::Tcp(server))
        }
        Kind::Local => {
            let (ours, mut server) = UnixStream::pair()?;
            server.write_all(b"early")?;
            (ours.into(), Proof::Local(server))
        }
        Kind::Pipe => {
            let (ours, mut writer) = io::pipe()?;
            writer.write_all(b"early")?;
            (ours.into(), Proof::Pipe(writer))
        }
        Kind::File => {
            let path = folder.join("sample");
            let mut file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)?;
            std::fs::remove_file(&path)?;
            file.write_all(&mark.to_le_bytes())?;
            (file.into(), Proof::File(mark))
        }
    })
}

fn spoken<S: Read + Write, P: Read + Write>(mut ours: S, mut server: P) -> io::Result<()> {
    server.write_all(b"late")?;
    let mut text = [0; 9];
    ours.read_exact(&mut text)?;
    if &text != b"earlylate" {
        return Err(other("other bytes than were written"));
    }
    ours.write_all(b"back")?;
    let mut text = [0; 4];
    server.read_exact(&mut text)?;
    if &text == b"back" {
        Ok(())
    } else {
        Err(other("other bytes came back"))
    }
}

fn prove(handle: OwnedFd, proof: Proof) -> io::Result<()> {
    let right = match proof {
        Proof::Memory(mark) => {
            let mapped = Mapped::new(&handle, 16_384, ProtFlags::READ)?;
            // SAFETY: the first number of the mapping.
            unsafe { mapped.start.read_volatile() == mark }
        }
        Proof::Tcp(server) => {
            let ours = TcpStream::from(handle);
            ours.set_read_timeout(Some(LIMIT))?;
            server.set_read_timeout(Some(LIMIT))?;
            return spoken(ours, server);
        }
        Proof::Local(server) => {
            let ours = UnixStream::from(handle);
            ours.set_read_timeout(Some(LIMIT))?;
            server.set_read_timeout(Some(LIMIT))?;
            return spoken(ours, server);
        }
        Proof::Pipe(mut writer) => {
            writer.write_all(b"late")?;
            drop(writer);
            let mut text = Vec::new();
            io::PipeReader::from(handle).read_to_end(&mut text)?;
            text == b"earlylate"
        }
        Proof::File(mark) => {
            let mut file = File::from(handle);
            let mut bytes = [0; 8];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut bytes)?;
            u64::from_le_bytes(bytes) == mark
        }
    };
    if right {
        Ok(())
    } else {
        Err(other("other contents than were written"))
    }
}

/// One descriptor through a channel. `keeps`: the sender's own stays open until it was received.
fn travel(
    kind: Kind,
    folder: &Path,
    round: usize,
    keeps: bool,
    stirs: bool,
) -> Result<io::Result<()>, Error> {
    let (near, far) = channel::pair()?;
    let (handle, proof) = sample(kind, folder, round)?;
    // What earlier rounds closed must not stir in a round that is to be quiet.
    std::thread::sleep(Duration::from_millis(30));
    let kept = if keeps {
        Some(handle.try_clone()?)
    } else {
        None
    };
    let mut writer = Writer::default();
    writer.push(b"here it is", vec![handle])?;
    if !writer.flush(near.as_fd())? {
        return Err(other("the frame did not go at once").into());
    }
    if stirs {
        stir()?;
    }
    let mut packet = next(&mut Reader::default(), &far)?;
    drop(kept);
    let Some(handle) = packet.handles.pop() else {
        return Ok(Err(other("no descriptor came")));
    };
    Ok(prove(handle, proof))
}

fn survival(tally: &mut Tally, folder: &Path) -> Answer {
    println!("== 1. Does a descriptor survive when the sender closes its own right after sending?");
    println!(
        "  (\"another socket closed\": any local socket, of any process, before the receiver reads)"
    );
    for kind in [Kind::Memory, Kind::Tcp, Kind::Local, Kind::Pipe, Kind::File] {
        for (keeps, stirs, way) in [
            (
                true,
                true,
                "the sender keeps its own, another socket closed (the control)",
            ),
            (false, false, "the sender closes its own"),
            (
                false,
                true,
                "the sender closes its own, another socket closed",
            ),
        ] {
            let mut lost = 0;
            let mut why = String::new();
            for round in 0..ROUNDS {
                if let Err(error) = travel(kind, folder, round, keeps, stirs)? {
                    lost += 1;
                    why = format!(", the last with: {error}");
                }
            }
            let text = format!("{} of {ROUNDS} whole{why}", ROUNDS - lost);
            let what = format!("{kind:?}, {way}");
            if keeps || !matches!(kind, Kind::Tcp | Kind::Local) {
                tally.judge(&what, lost == 0, &text);
            } else {
                // The product never does this: it keeps a connection until the worker says `Took`.
                tally.note(&what, &text);
            }
        }
    }
    Ok(())
}

// ---- 2. A stream of frames to another process, inside tokio on both sides ------------------------------------

/// Four files, whose numbers tell which descriptor arrived.
fn four_files(folder: &Path) -> io::Result<Vec<(OwnedFd, u64)>> {
    (0..4)
        .map(|number| {
            let file = File::create(folder.join(format!("file{number}")))?;
            let inode = inode(file.as_fd())?;
            Ok((file.into(), inode))
        })
        .collect()
}

fn inode(file: BorrowedFd<'_>) -> io::Result<u64> {
    Ok(rustix::fs::fstat(file)?.st_ino)
}

/// What a stream looks like: the length of frame `turn` and how many descriptors it carries.
fn shape(mix: &str, turn: u64) -> (usize, usize) {
    match mix {
        "mixed" => {
            let lengths = [64, 64, 64, 1500, 64, 64, 16_384, 64];
            (lengths[(turn % 8) as usize], (turn % 5) as usize)
        }
        "small" => (64, 0),
        "small with one" => (64, 1),
        _ => (MOST_BYTES, 0),
    }
}

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

async fn within<T>(what: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    tokio::time::timeout(STREAM_LIMIT, what)
        .await
        .unwrap_or_else(|_| Err(io::Error::from_raw_os_error(libc::ETIMEDOUT).into()))
}

/// The other process: reads the whole stream, looks at every frame and answers with one.
fn peer(mix: &str, frames: u64) -> Answer {
    // SAFETY: sets a timer that ends this process.
    unsafe { libc::alarm(STREAM_LIMIT.as_secs() as u32 + 5) };
    let socket = io::stdin().as_fd().try_clone_to_owned()?;
    runtime()?.block_on(within(async {
        let mut channel = AsyncChannel::new(socket)?;
        let before = system::open_numbers().len();
        let (mut handles, mut wrong) = (0_u64, 0_u64);
        for turn in 0..frames {
            let packet = channel.recv().await?;
            let (length, count) = shape(mix, turn);
            let number = |at: usize| {
                let bytes = packet.bytes.get(at * 8..at * 8 + 8)?;
                Some(u64::from_le_bytes(bytes.try_into().ok()?))
            };
            let mut right = packet.bytes.len() == length
                && packet.handles.len() == count
                && number(0) == Some(turn);
            for (at, handle) in packet.handles.iter().enumerate() {
                right &= number(at + 1) == Some(inode(handle.as_fd())?);
                right &= fcntl_getfd(handle)?.contains(FdFlags::CLOEXEC);
            }
            handles += packet.handles.len() as u64;
            wrong += u64::from(!right);
        }
        let after = system::open_numbers().len();
        let mut answer = Vec::new();
        for number in [handles, wrong, before as u64, after as u64] {
            answer.extend_from_slice(&number.to_le_bytes());
        }
        channel.send(&answer, Vec::new()).await?;
        channel.finish().await
    }))
}

/// Ends the other process however this one leaves.
struct Ended(Child);
impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn stream(mix: &str, frames: u64, files: &[(OwnedFd, u64)]) -> Result<([u64; 4], Duration), Error> {
    let (near, far) = channel::pair()?;
    let child = Command::new(std::env::current_exe()?)
        .args(["--peer", mix, &frames.to_string()])
        .stdin(Stdio::from(far))
        .spawn()?;
    let _child = Ended(child);
    runtime()?.block_on(within(async {
        let mut channel = AsyncChannel::new(near)?;
        let begun = Instant::now();
        for turn in 0..frames {
            let (length, count) = shape(mix, turn);
            let mut bytes = vec![0; length];
            bytes[..8].copy_from_slice(&turn.to_le_bytes());
            let mut handles = Vec::with_capacity(count);
            for at in 0..count {
                let (file, inode) = &files[(turn as usize + at) % files.len()];
                bytes[(at + 1) * 8..(at + 2) * 8].copy_from_slice(&inode.to_le_bytes());
                // Closed by the writer as soon as the frame's first byte went.
                handles.push(fcntl_dupfd_cloexec(file, 3)?);
            }
            channel.send(&bytes, handles).await?;
        }
        channel.finish().await?;
        let answer = channel.recv().await?;
        let took = begun.elapsed();
        let mut numbers = [0; 4];
        for (number, bytes) in numbers.iter_mut().zip(answer.bytes.chunks_exact(8)) {
            *number =
                u64::from_le_bytes(bytes.try_into().map_err(|_| Error::Broken("the answer"))?);
        }
        Ok((numbers, took))
    }))
}

fn streams(tally: &mut Tally, folder: &Path) -> Answer {
    println!(
        "== 2. {MIXED_FRAMES} frames with 0 to 4 descriptors to another process, which looks at each"
    );
    let files = four_files(folder)?;
    let before = system::open_numbers().len();
    // Somebody closes local sockets all the time, as on a computer in use.
    let stop = Arc::new(AtomicBool::new(false));
    let stirring = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            while !stop.load(Ordering::Relaxed) {
                drop(UnixStream::pair());
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let result = stream("mixed", MIXED_FRAMES, &files);
    stop.store(true, Ordering::Relaxed);
    let _ = stirring.join();
    let ([handles, wrong, peer_before, peer_after], took) = result?;
    let after = system::open_numbers().len();
    let expected: u64 = (0..MIXED_FRAMES)
        .map(|turn| shape("mixed", turn).1 as u64)
        .sum();
    tally.judge(
        "descriptors that arrived",
        handles == expected,
        &format!("{handles} of {expected}"),
    );
    tally.judge(
        "frames with a wrong number, length or descriptor",
        wrong == 0,
        &wrong.to_string(),
    );
    let text = format!("{peer_before} before, {peer_after} after");
    tally.judge(
        "open descriptors of the receiver",
        peer_before == peer_after,
        &text,
    );
    let text = format!("{before} before, {after} after");
    tally.judge("open descriptors of the sender", before == after, &text);
    tally.note("time", &format!("{:.1} s", took.as_secs_f64()));
    for (mix, frames, shown) in [
        ("small", 100_000, "64 bytes, no descriptor"),
        ("small with one", 100_000, "64 bytes, one descriptor"),
        ("large", 10_000, "65,536 bytes, no descriptor"),
    ] {
        let ([_, wrong, ..], took) = stream(mix, frames, &files)?;
        let seconds = took.as_secs_f64();
        let bytes = frames as f64 * (shape(mix, 0).0 + HEADER) as f64;
        let text = format!(
            "{:.0} frames/s, {:.0} MiB/s, {wrong} wrong",
            frames as f64 / seconds,
            bytes / seconds / 1_048_576.0
        );
        tally.note(&format!("speed: {shown}"), &text);
    }
    Ok(())
}

// ---- 3. Too many descriptors ------------------------------------------------------------------------------------

fn broken(result: Result<Packet, Error>) -> (bool, String) {
    match result {
        Err(Error::Broken(why)) => (true, format!("broken: {why}")),
        Err(error) => (false, format!("{error:?}")),
        Ok(packet) => (
            false,
            format!("accepted, with {} descriptors", packet.handles.len()),
        ),
    }
}

fn too_many(tally: &mut Tally) -> Answer {
    println!("== 3. More descriptors than are allowed");
    let (given, _end) = io::pipe()?;
    let number = given.as_raw_fd();

    let mut most = 0;
    let mut refused = String::new();
    for count in [4, 100, 200, 250, 253, 254, 255, 256, 300, 512] {
        let (near, _far) = channel::pair()?;
        match system::send_many(near.as_fd(), b"x", number, count) {
            Ok(_) => most = count,
            Err(error) => {
                refused = format!("{count} are refused: {error}");
                break;
            }
        }
    }
    // The room of every read of the product is for 254.
    let text = format!("{most}; {refused}");
    tally.judge("the most in one message is 254", most == 254, &text);
    if most < 100 {
        tally.open(
            "the attacks with many descriptors",
            "the kernel takes too few",
        );
        return Ok(());
    }

    // A receiver that has room for four.
    let (near, far) = channel::pair()?;
    let before = system::open_numbers();
    system::send_many(near.as_fd(), &channel::header(4, 1), number, most)?;
    let got = system::receive_carelessly(far.as_fd(), &mut [0; HEADER], 4)?;
    let (told, cut) = (got.handles.len(), got.cut);
    drop(got.handles);
    let lost = system::close_new(&before);
    let text = format!("{told} told, MSG_CTRUNC {cut}, {lost} left open and unknown");
    tally.judge(
        &format!("{most} against room for 4: those without room are lost open"),
        lost > 0,
        &text,
    );

    // A plain `recv`, as somebody might write for the bytes of a frame.
    let before = system::open_numbers();
    system::send_many(near.as_fd(), b"x", number, 10)?;
    let got = system::receive_carelessly(far.as_fd(), &mut [0], 0)?;
    let lost = system::close_new(&before);
    let text = format!(
        "{} byte, MSG_CTRUNC {}, {lost} left open and unknown",
        got.bytes, got.cut
    );
    tally.note("10 against a receive without any room", &text);

    // Our own reader against the same, and against what a hostile worker can do with the framing.
    type Attack = fn(BorrowedFd<'_>, i32, usize) -> io::Result<()>;
    let attacks: [(&str, Attack); 5] = [
        (
            "as many as go in one message, the header says 4",
            |near, number, most| {
                system::send_many(near, &channel::header(4, 1), number, most).map(drop)
            },
        ),
        (
            "300 in two messages, both inside the header",
            |near, number, _| {
                let header = channel::header(4, 1);
                system::send_many(near, &header[..4], number, 150)?;
                system::send_many(near, &header[4..], number, 150).map(drop)
            },
        ),
        (
            "one message for each byte of the header, 4 with each",
            |near, number, _| {
                for byte in channel::header(4, 1) {
                    system::send_many(near, &[byte], number, 4)?;
                }
                Ok(())
            },
        ),
        (
            "4 announced and sent, 10 more with the bytes",
            |near, number, _| {
                system::send_many(near, &channel::header(4, 1), number, 4)?;
                system::send_many(near, b"x", number, 10).map(drop)
            },
        ),
        ("none announced, one sent", |near, number, _| {
            system::send_many(near, &channel::header(0, 1), number, 1).map(drop)
        }),
    ];
    for (what, attack) in attacks {
        let before = system::open_numbers();
        {
            let (near, far) = channel::pair()?;
            attack(near.as_fd(), number, most)?;
            let (right, text) = broken(next(&mut Reader::default(), &far));
            tally.judge(&format!("our reader: {what}"), right, &text);
        }
        let lost = system::close_new(&before);
        tally.judge("  left open", lost == 0, &lost.to_string());
    }

    full_table(tally, number)
}

/// A receiver that has no number left for what comes.
fn full_table(tally: &mut Tally, number: i32) -> Answer {
    let (near, far) = channel::pair()?;
    let before = system::open_numbers();
    let highest = before.last().copied().unwrap_or(0).max(64) as u64;
    let old = system::limit_descriptors(highest + 8)?;
    let mut filling = Vec::new();
    while let Ok(one) = fcntl_dupfd_cloexec(&near, 3) {
        filling.push(one);
    }
    // Room for three, and five come.
    filling.truncate(filling.len().saturating_sub(3));
    let sent = system::send_many(near.as_fd(), b"x", number, 5);
    let first = system::receive_carelessly(far.as_fd(), &mut [0], 5);
    let second = system::receive_carelessly(far.as_fd(), &mut [0], 5);
    drop(filling);
    system::limit_descriptors(old)?;
    sent?;
    let show = |result: &io::Result<system::Careless>| match result {
        Ok(got) => format!("{} byte with {} descriptors", got.bytes, got.handles.len()),
        Err(error) => error.to_string(),
    };
    let text = format!("first: {} | again: {}", show(&first), show(&second));
    drop((first, second));
    tally.note("5 come and only 3 numbers are free", &text);
    let lost = system::close_new(&before);
    tally.judge("  left open", lost == 0, &lost.to_string());
    Ok(())
}

// ---- 4. A receiver that does not read, and ends -------------------------------------------------------------------

fn waiting(tally: &mut Tally, folder: &Path) -> Answer {
    println!("== 4. A receiver that does not read, and one that is gone");
    let (near, far) = channel::plain_pair()?;
    let text = format!(
        "send {}, receive {}",
        sockopt::socket_send_buffer_size(&near)?,
        sockopt::socket_recv_buffer_size(&far)?
    );
    tally.note("buffers as macOS makes them", &text);
    let (near, far) = channel::pair()?;
    let (send, receive) = (
        sockopt::socket_send_buffer_size(&near)?,
        sockopt::socket_recv_buffer_size(&far)?,
    );
    let right = send == channel::SOCKET_BUFFER && receive == channel::SOCKET_BUFFER;
    tally.judge(
        "buffers after setting them",
        right,
        &format!("send {send}, receive {receive}"),
    );

    let files = four_files(folder)?;
    let before = system::open_numbers().len();
    let mut writer = Writer::default();
    let mut frames = 0_usize;
    let begun = Instant::now();
    let refused = loop {
        let (file, _) = &files[frames % 4];
        match writer.push(&[frames as u8; 1024], vec![fcntl_dupfd_cloexec(file, 3)?]) {
            Ok(()) => {}
            Err(error) => break error,
        }
        writer.flush(near.as_fd())?;
        frames += 1;
        if frames > 100_000 {
            break Error::Broken("it was never full");
        }
    };
    let took = begun.elapsed();
    let text = format!(
        "after {frames} frames of 1 KiB and {:.1} ms: {refused:?}",
        took.as_secs_f64() * 1000.0
    );
    let right = matches!(refused, Error::Backlogged) && took < Duration::from_secs(1);
    tally.judge("the sender is told and never waits", right, &text);
    let mut reader = Reader::default();
    let mut wrong = 0;
    for turn in 0..frames {
        writer.flush(near.as_fd())?;
        let packet = next(&mut reader, &far)?;
        let same = packet.bytes == [turn as u8; 1024]
            && packet.handles.len() == 1
            && inode(packet.handles[0].as_fd())? == files[turn % 4].1;
        wrong += usize::from(!same);
    }
    tally.judge(
        "all of them arrive when it reads again",
        wrong == 0,
        &format!("{wrong} of {frames} wrong"),
    );
    let after = system::open_numbers().len();
    tally.judge(
        "open descriptors",
        before == after,
        &format!("{before} before, {after} after"),
    );

    // The end of the other side.
    let (near, far) = channel::pair()?;
    system::send_many(
        near.as_fd(),
        &channel::header(1, 1),
        files[0].0.as_raw_fd(),
        1,
    )?;
    drop(near);
    let (right, text) = broken(next(&mut Reader::default(), &far));
    tally.judge("the other side ends inside a frame", right, &text);
    let (near, far) = channel::pair()?;
    drop(near);
    let end = next(&mut Reader::default(), &far);
    let right = matches!(end, Err(Error::Closed));
    let text = if right {
        "closed".to_owned()
    } else {
        format!("{end:?}")
    };
    tally.judge("the other side ends between two frames", right, &text);

    // Writing to one that is gone, in a process where SIGPIPE was not switched off.
    let mut ends = Vec::new();
    for option in ["without", "with"] {
        let status = Command::new(std::env::current_exe()?)
            .args(["--gone", option])
            .status()?;
        ends.push((status.signal(), status.code()));
    }
    let text = format!(
        "without SO_NOSIGPIPE: {:?} | with it: {:?} (signal, exit status)",
        ends[0], ends[1]
    );
    if ends[0].0 == Some(libc::SIGPIPE) {
        tally.judge(
            "SO_NOSIGPIPE keeps the signal away",
            ends[1] == (None, Some(0)),
            &text,
        );
    } else {
        tally.open("SO_NOSIGPIPE keeps the signal away", &text);
    }
    Ok(())
}

/// Writes to a channel whose other side is gone; ends with 0 when that is only an error.
fn gone(option: &str) -> Answer {
    // SAFETY: puts back what every other program starts with, and a timer that ends this process.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::alarm(10);
    }
    let (near, far) = channel::plain_pair()?;
    if option == "with" {
        sockopt::set_socket_nosigpipe(&near, true)?;
    }
    drop(far);
    let mut writer = Writer::default();
    writer.push(b"x", Vec::new())?;
    match writer.flush(near.as_fd()) {
        Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EPIPE) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(other("it was accepted").into()),
    }
}

// ---- 5. The look of the main process --------------------------------------------------------------------------------------

/// Whether the other end of a pipe is gone: every descriptor of it, those on their way too.
fn all_closed(reader: &io::PipeReader, limit: Duration) -> io::Result<bool> {
    let limit = Timespec {
        tv_sec: limit.as_secs() as i64,
        tv_nsec: limit.subsec_nanos().into(),
    };
    let mut wait = [PollFd::new(reader, PollFlags::IN)];
    Ok(poll(&mut wait, Some(&limit))? > 0)
}

fn looks(tally: &mut Tally) -> Answer {
    println!(
        "== 5. Looking (MSG_PEEK, 8 bytes of room) before a read: does a descriptor ever come in?"
    );
    for count in [0, 1, 254] {
        for bytes in [&b"x"[..], &b""[..]] {
            if count == 0 && bytes.is_empty() {
                continue;
            }
            let shown = if bytes.is_empty() {
                "no byte"
            } else {
                "a byte"
            };
            let what = format!("{count} descriptors with {shown}");
            let (near, far) = channel::pair()?;
            let (reader, writer) = io::pipe()?;
            let sent = if count == 0 {
                rustix::net::send(&near, bytes, rustix::net::SendFlags::empty())
                    .map_err(io::Error::from)
            } else {
                system::send_many(near.as_fd(), bytes, writer.as_raw_fd(), count)
            };
            drop(writer);
            if let Err(error) = sent {
                // Then nobody can do it, and the look need not see it.
                tally.note(&what, &format!("the kernel does not send this: {error}"));
                continue;
            }
            if count > 0 && all_closed(&reader, Duration::ZERO)? {
                tally.note(
                    &what,
                    "the kernel took the message and dropped the descriptors",
                );
                continue;
            }
            let before = system::open_numbers();
            // Twice: a look must change nothing.
            let seen = [system::look(far.as_fd()), system::look(far.as_fd())];
            let waits = channel::descriptors_wait(far.as_fd());
            let entered = system::close_new(&before);
            let show = |seen: &io::Result<system::Seen>| match seen {
                Ok(seen) => format!(
                    "{} bytes, MSG_CTRUNC {}, control {}",
                    seen.bytes, seen.cut, seen.control
                ),
                Err(error) => error.to_string(),
            };
            let text = format!("{} | again: {}", show(&seen[0]), show(&seen[1]));
            let right = matches!(waits, Ok(waits) if waits == (count > 0));
            tally.judge(&what, right, &text);
            tally.judge(
                "  came in through the look",
                entered == 0,
                &entered.to_string(),
            );
            if count > 0 {
                let result = next(&mut Reader::of_the_main_process(), &far);
                let (right, text) = broken(result);
                tally.judge("  the main process's reader", right, &text);
                let entered = system::close_new(&before);
                tally.judge("  came in through that", entered == 0, &entered.to_string());
                drop((near, far));
                let closed = all_closed(&reader, LIMIT)?;
                let text = if closed {
                    "yes"
                } else {
                    "NO, they stay open in the kernel"
                };
                tally.judge("  closed with the channel", closed, text);
            }
        }
    }

    // Bytes first, descriptors after them: nobody can put them under a read that was looked at already.
    let (near, far) = channel::pair()?;
    let (_reader, writer) = io::pipe()?;
    rustix::net::send(&near, b"abc", rustix::net::SendFlags::empty())?;
    let first = channel::descriptors_wait(far.as_fd())?;
    system::send_many(near.as_fd(), b"d", writer.as_raw_fd(), 1)?;
    rustix::net::send(&near, b"efg", rustix::net::SendFlags::empty())?;
    let got = system::receive_carelessly(far.as_fd(), &mut [0; 64], 4)?;
    let second = channel::descriptors_wait(far.as_fd())?;
    let text = format!(
        "looked: {first}; the read after it: {} bytes, {} descriptors; looked again: {second}",
        got.bytes,
        got.handles.len()
    );
    let right = !first && got.bytes == 3 && got.handles.is_empty() && second;
    tally.judge(
        "descriptors sent between the look and the read",
        right,
        &text,
    );
    let got = system::receive_carelessly(far.as_fd(), &mut [0; 64], 4)?;
    let text = format!("{} bytes, {} descriptor", got.bytes, got.handles.len());
    tally.note("a read where descriptors and then more bytes wait", &text);
    Ok(())
}

// ---- 6. Closing what a worker spoiled ------------------------------------------------------------------------------------

/// What `SO_LINGER` is set to. macOS counts it in hundredths of a second, so this is two seconds.
const LINGER: Duration = Duration::from_secs(200);
/// A close that took less waited for nothing.
const AT_ONCE: Duration = Duration::from_millis(500);

/// Asks for the last close to wait, and makes the socket one that waits: both belong to the socket, whoever has
/// it.
fn spoil(socket: &TcpStream) -> io::Result<()> {
    sockopt::set_socket_linger(socket, Some(LINGER))?;
    socket.set_nonblocking(false)
}

/// What `raw::Closer` does right before its close.
fn put_back(socket: &TcpStream) -> io::Result<()> {
    sockopt::set_socket_linger(socket, None)?;
    Ok(rustix::io::ioctl_fionbio(socket, true)?)
}

/// A connection with more written than its server takes, and the server's end, which never reads.
fn overfull() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let socket = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    sockopt::set_socket_send_buffer_size(&socket, 16 * 1024)?;
    socket.set_nonblocking(true)?;
    let block = vec![0; 64 * 1024];
    loop {
        match (&socket).write(&block) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => return Err(error),
        }
    }
    Ok((socket, server))
}

/// How long it takes to close what is given; `None`: longer than the limit. On a thread, so that nothing here hangs.
fn closing_takes(what: impl Send + 'static) -> Option<Duration> {
    let (sender, done) = mpsc::channel();
    std::thread::spawn(move || {
        let begun = Instant::now();
        drop(what);
        let _ = sender.send(begun.elapsed());
    });
    done.recv_timeout(Duration::from_secs(10)).ok()
}

fn waited(took: Option<Duration>) -> String {
    took.map_or_else(
        || "more than 10 s".to_owned(),
        |took| format!("{:.1} ms", took.as_secs_f64() * 1000.0),
    )
}

fn closing(tally: &mut Tally) -> Answer {
    println!(
        "== 6. Closing a connection whose worker asked for SO_LINGER of 2 s and left data that nobody takes"
    );
    let at_once = |took: Option<Duration>| took.is_some_and(|took| took < AT_ONCE);

    let (socket, server) = overfull()?;
    spoil(&socket)?;
    let control = closing_takes(socket);
    drop(server);
    let text = waited(control);
    if at_once(control) {
        tally.open(
            "closed as it is (the control)",
            &format!("{text}, so nothing waits here"),
        );
        return Ok(());
    }
    tally.note("closed as it is (the control)", &text);

    let (socket, _server) = overfull()?;
    spoil(&socket)?;
    put_back(&socket)?;
    let took = closing_takes(socket);
    tally.judge(
        "both settings put back before the close",
        at_once(took),
        &waited(took),
    );

    // The worker has the same socket, and may be quick.
    let (socket, _server) = overfull()?;
    spoil(&socket)?;
    put_back(&socket)?;
    sockopt::set_socket_linger(&socket, Some(LINGER))?;
    let took = closing_takes(socket);
    tally.judge(
        "SO_LINGER set again between that and the close",
        at_once(took),
        &waited(took),
    );

    let (socket, _server) = overfull()?;
    spoil(&socket)?;
    put_back(&socket)?;
    spoil(&socket)?;
    let took = closing_takes(socket);
    tally.note("both set again between that and the close", &waited(took));

    let (socket, _server) = overfull()?;
    let worker = socket.try_clone()?;
    spoil(&worker)?;
    let took = closing_takes(socket);
    tally.judge(
        "closed while the worker still has it",
        at_once(took),
        &waited(took),
    );
    put_back(&worker)?;

    let (socket, mut server) = overfull()?;
    server.write_all(&[0; 1000])?;
    readable(socket.as_fd())?;
    spoil(&socket)?;
    let took = closing_takes(socket);
    tally.note(
        "with bytes of the server that nobody took, too",
        &waited(took),
    );

    // A spoiled connection in the channel, which the main process never takes out.
    let (near, far) = channel::pair()?;
    let (socket, _server) = overfull()?;
    spoil(&socket)?;
    system::send_many(far.as_fd(), b"x", socket.as_raw_fd(), 1)?;
    drop(socket);
    let begun = Instant::now();
    rustix::net::shutdown(&near, rustix::net::Shutdown::Write)?;
    let took = Some(begun.elapsed());
    tally.judge(
        "ending our side of a channel that holds one",
        at_once(took),
        &waited(took),
    );
    readable(far.as_fd())?;
    let end = Reader::default().read(far.as_fd());
    let right = matches!(end, Err(Error::Closed));
    let text = if right {
        "yes".to_owned()
    } else {
        format!("{end:?}")
    };
    tally.judge("  the worker sees the end at once", right, &text);
    drop(far);
    let took = closing_takes(near);
    tally.note("the last close of that channel", &waited(took));
    Ok(())
}

// ---- 7. A large piece of memory on its way while memory is used -----------------------------------------------------

fn pressure(tally: &mut Tally) -> Answer {
    println!(
        "== 7. The largest framebuffer, sent, unmapped and closed, while the sender uses other memory"
    );
    println!("  (256 MiB on the way, 512 MiB used: no more, as this is somebody's computer)");
    const LENGTH: usize = 256 << 20;
    let (near, far) = channel::pair()?;
    let memory = memory(LENGTH)?;
    {
        let mapped = Mapped::new(&memory, LENGTH, ProtFlags::READ | ProtFlags::WRITE)?;
        for (page, place) in mapped.places().enumerate() {
            // SAFETY: inside the mapping.
            unsafe { place.write_volatile(page as u64 ^ 0x5A5A) };
        }
    }
    let mut writer = Writer::default();
    writer.push(b"buffer", vec![memory])?;
    if !writer.flush(near.as_fd())? {
        return Err(other("the frame did not go at once").into());
    }
    let mut used = vec![0_u8; 512 << 20];
    for (page, block) in used.chunks_mut(4096).enumerate() {
        block[0] = page as u8 | 1;
    }
    std::hint::black_box(&used);
    stir()?;
    let mut packet = next(&mut Reader::default(), &far)?;
    drop(used);
    let Some(memory) = packet.handles.pop() else {
        tally.judge("the memory after it arrived", false, "no descriptor came");
        return Ok(());
    };
    let mapped = Mapped::new(&memory, LENGTH, ProtFlags::READ)?;
    let wrong = mapped
        .places()
        .enumerate()
        // SAFETY: inside the mapping.
        .filter(|(page, place)| unsafe { place.read_volatile() } != *page as u64 ^ 0x5A5A)
        .count();
    tally.judge(
        "pages with other contents",
        wrong == 0,
        &format!("{wrong} of {}", LENGTH / 4096),
    );
    for (what, length) in [("smaller", LENGTH / 2), ("larger", LENGTH * 2)] {
        let result = rustix::fs::ftruncate(&memory, length as u64);
        let text = result.map_or_else(|error| error.to_string(), |()| "it was done".into());
        let what = format!("the receiver makes it {what}");
        tally.judge(&what, result == Err(rustix::io::Errno::INVAL), &text);
    }
    Ok(())
}

fn everything(folder: &Path) -> i32 {
    let mut tally = Tally::default();
    // Enough for the attacks; an ssh session may begin with 256.
    if let Err(error) = system::limit_descriptors(4096) {
        println!("  the limit of descriptors stays as it is: {error}");
    }
    let before = system::in_flight();
    type Part<'a> = Box<dyn Fn(&mut Tally) -> Answer + 'a>;
    let parts: [(&str, Part<'_>); 7] = [
        (
            "survival",
            Box::new(|tally: &mut Tally| survival(tally, folder)),
        ),
        (
            "streams",
            Box::new(|tally: &mut Tally| streams(tally, folder)),
        ),
        ("too many", Box::new(too_many)),
        (
            "not reading",
            Box::new(|tally: &mut Tally| waiting(tally, folder)),
        ),
        ("the look", Box::new(looks)),
        ("closing", Box::new(closing)),
        ("memory", Box::new(pressure)),
    ];
    for (name, part) in &parts {
        if let Err(error) = part(&mut tally) {
            tally.open(name, &format!("stopped: {error:?}"));
        }
    }
    println!("== 8. In the whole system");
    std::thread::sleep(Duration::from_millis(200));
    match (before, system::in_flight()) {
        (Ok(before), Ok(after)) => {
            // Other programs send descriptors too, so this is no proof.
            tally.note(
                "descriptors on their way",
                &format!("{before} before, {after} after"),
            );
        }
        (Err(error), _) | (_, Err(error)) => {
            tally.note("descriptors on their way", &error.to_string())
        }
    }
    println!(
        "== SUMMARY: {} answered, {} of them different from the design, {} not answered",
        tally.answered, tally.different, tally.unanswered
    );
    i32::from(tally.unanswered > 0)
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let result = match arguments[..] {
        ["--peer", mix, frames] => peer(mix, frames.parse().unwrap_or(0)),
        ["--gone", option] => gone(option),
        [folder] if Path::new(folder).is_dir() => std::process::exit(everything(Path::new(folder))),
        _ => {
            eprintln!("usage: p1-macos-channel <an empty folder>");
            std::process::exit(64);
        }
    };
    if let Err(error) = result {
        println!("  {}: {error:?}", arguments[0]);
        std::process::exit(1);
    }
}
