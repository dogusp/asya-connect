//! Everything that runs in a started process. Each role ends by itself: `alarm` ends it if it hangs.

use std::ffi::c_int;
use std::hint::black_box;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::{Duration, Instant};

use aws_lc_rs::signature::KeyPair;
use aws_lc_rs::{aead, agreement, digest, kem, rand, signature};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
use rustix::process::{Pid, getppid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::system;

/// What a worker that saw its main process end says with its exit status.
const PARENT_ENDED: c_int = 111;
/// A limit for everything that is awaited in a worker.
const LIMIT: Duration = Duration::from_secs(5);

/// A descriptor this process was started with.
///
/// # Safety
/// The caller names each number once.
unsafe fn inherited(number: c_int) -> OwnedFd {
    // SAFETY: the starter put an open descriptor there, and nobody else owns it.
    unsafe { OwnedFd::from_raw_fd(number) }
}

fn leave(status: c_int) -> ! {
    // SAFETY: ends the process.
    unsafe { libc::_exit(status) }
}

// ---- Hygiene, before the lock -----------------------------------------------------------------------

extern "C" fn crashed(signal: c_int) {
    // SAFETY: `_exit` may be called in a signal handler.
    unsafe { libc::_exit(128 + signal) }
}

/// The signals that would otherwise make macOS write a report.
const CRASHES: [c_int; 7] = [
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGABRT,
    libc::SIGTRAP,
    libc::SIGSYS,
];

fn done(result: c_int) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn no_core() -> io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: reads one structure.
    done(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) })
}

fn few_descriptors() -> io::Result<()> {
    let few = libc::rlimit {
        rlim_cur: 128,
        rlim_max: 128,
    };
    // SAFETY: reads one structure.
    done(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &few) })
}

fn no_debugger() -> io::Result<()> {
    // SAFETY: this request uses none of the other arguments.
    done(unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) })
}

/// Whether this thread has a second stack, which Rust's library gives every thread of its own. Without one the
/// handlers below could not run when the first is used up, and the product makes one then.
fn second_stack() -> io::Result<bool> {
    let mut stack = MaybeUninit::<libc::stack_t>::uninit();
    // SAFETY: nothing is set, and `stack` is a place for the answer, which is filled when the call worked.
    unsafe {
        done(libc::sigaltstack(std::ptr::null(), stack.as_mut_ptr()))?;
        Ok(stack.assume_init().ss_flags & libc::SS_DISABLE == 0)
    }
}

fn no_reports() -> io::Result<()> {
    for signal in CRASHES {
        let action = libc::sigaction {
            sa_sigaction: crashed as *const () as libc::sighandler_t,
            sa_mask: !0,
            sa_flags: libc::SA_ONSTACK,
        };
        // SAFETY: the handler only calls `_exit`.
        done(unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) })?;
    }
    Ok(())
}

fn hygiene() -> io::Result<()> {
    // SAFETY: sets a timer that ends this process.
    unsafe { libc::alarm(20) };
    no_core()?;
    few_descriptors()?;
    no_debugger()?;
    no_reports()
}

// ---- The roles of the many workers -------------------------------------------------------------------

fn hygiene_and_lock() {
    if let Err(error) = hygiene() {
        println!("  hygiene: {error}");
        leave(1);
    }
    if let Err(error) = system::limit_memory() {
        println!("  the limit on memory: {error}");
        leave(1);
    }
    if let Err(error) = system::lock() {
        println!("  NOT LOCKED: {error}");
        leave(2);
    }
}

/// Locks itself in, says so and waits until the channel ends, or ends at once with 7.
pub fn ready(stays: bool) -> ! {
    hygiene_and_lock();
    // SAFETY: named once in this role.
    let mut channel = UnixStream::from(unsafe { inherited(system::CHANNEL) });
    if channel.write_all(b"r").is_err() {
        leave(3);
    }
    if stays {
        let _ = channel.read(&mut [0]);
        leave(0);
    }
    leave(7)
}

/// Writes the numbers of its descriptors.
pub fn list() -> ! {
    // SAFETY: sets a timer that ends this process.
    unsafe { libc::alarm(20) };
    let open = system::open_numbers(256);
    // SAFETY: named once in this role.
    let mut channel = UnixStream::from(unsafe { inherited(system::CHANNEL) });
    let text: Vec<String> = open.iter().map(c_int::to_string).collect();
    let folder = std::env::current_dir().is_ok_and(|folder| folder.as_os_str() == "/");
    let place = if folder { "in /" } else { "in another folder" };
    let _ = channel.write_all(format!("{}, {place}", text.join(" ")).as_bytes());
    leave(0)
}

// ---- The main process is gone ------------------------------------------------------------------------

/// A main process of its own, which starts a worker and is then killed.
pub fn middle(kind: &str) -> ! {
    // SAFETY: sets a timer that ends this process.
    unsafe { libc::alarm(15) };
    // SAFETY: named once in this role.
    let life = system::out_of_the_way(unsafe { inherited(4) });
    let pair = UnixStream::pair();
    let (Ok(life), Ok((_ours, theirs))) = (life, pair) else {
        leave(1)
    };
    let Ok(theirs) = system::out_of_the_way(theirs.into()) else {
        leave(1)
    };
    let handed = [(theirs.as_fd(), system::CHANNEL), (life.as_fd(), 4)];
    if let Err(error) = system::start(&["--busy", kind], &handed, system::Way::Talking) {
        println!("  starting the worker: {error}");
        leave(1);
    }
    drop(life);
    std::thread::sleep(Duration::from_secs(14));
    leave(0)
}

/// Waits in a thread of its own for the end of `parent`.
fn leave_with(parent: Pid, queue: OwnedFd) {
    // Between asking for the number and watching it the parent may have ended, and another
    // process may have got its number.
    if getppid() != Some(parent) {
        leave(PARENT_ENDED);
    }
    std::thread::spawn(move || {
        let came = system::take_event(queue.as_fd(), None);
        leave(if matches!(came, Ok(true)) {
            PARENT_ENDED
        } else {
            112
        })
    });
}

/// Computes without ever asking the system for anything, so only the watching thread can end it.
/// The pipe with number 4 stays open as long as this process lives.
pub fn busy(kind: &str) -> ! {
    // SAFETY: named once in this role.
    let mut life = std::fs::File::from(unsafe { inherited(4) });
    let parent = getppid();
    let Some(parent) = parent else { leave(1) };
    if let Err(error) = hygiene() {
        println!("  hygiene: {error}");
        leave(1);
    }
    // SAFETY: shortens the limit: the control is meant to be left behind, but not for long.
    unsafe { libc::alarm(10) };
    if kind == "before" {
        match system::watch(parent) {
            Ok(queue) => leave_with(parent, queue),
            Err(error) => println!("  watching before the lock: {error}"),
        }
    }
    if let Err(error) = system::lock() {
        println!("  NOT LOCKED: {error}");
        leave(2);
    }
    if kind == "after" {
        match system::watch(parent) {
            Ok(queue) => leave_with(parent, queue),
            Err(error) => println!("  watching inside the lock: {error}"),
        }
    }
    let number = std::process::id().to_le_bytes();
    if life.write_all(&number).is_err() {
        leave(3);
    }
    if kind == "late" {
        // Watching begins only when the parent is already gone.
        while getppid() == Some(parent) {
            std::thread::sleep(Duration::from_millis(2));
        }
        // A moment for the parent to be collected by whoever has it.
        std::thread::sleep(Duration::from_millis(200));
        let said = match system::watch(parent) {
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => b'E',
            Err(_) => b'?',
            Ok(_) => b'W',
        };
        let _ = life.write_all(&[said]);
        leave(PARENT_ENDED);
    }
    let mut value = 1_u64;
    loop {
        value = black_box(
            value
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1),
        );
    }
}

// ---- Crashes ------------------------------------------------------------------------------------------

fn deeper(level: u64) -> u64 {
    let block = black_box([level; 512]);
    if level == u64::MAX {
        return 0;
    }
    deeper(level + 1).wrapping_add(block[(level % 512) as usize])
}

/// Ends in the named way, inside the lock.
pub fn crash(kind: &str) -> ! {
    hygiene_and_lock();
    match kind {
        "raise" => {
            // SAFETY: the signal meets our handler.
            unsafe { libc::raise(libc::SIGSEGV) };
        }
        "address" => {
            let nowhere = black_box(4096_usize) as *const u8;
            // SAFETY: none: this is the fault that is wanted. The page is never mapped.
            black_box(unsafe { nowhere.read_volatile() });
        }
        "stack" => {
            black_box(deeper(black_box(0)));
        }
        "stack of a thread" => {
            let _ = std::thread::spawn(|| black_box(deeper(black_box(0)))).join();
        }
        "abort" => std::process::abort(),
        "trap" => {
            #[cfg(target_arch = "aarch64")]
            // SAFETY: stops this process.
            unsafe {
                std::arch::asm!("brk #1")
            };
            #[cfg(target_arch = "x86_64")]
            // SAFETY: stops this process.
            unsafe {
                std::arch::asm!("int3")
            };
        }
        "illegal" => {
            #[cfg(target_arch = "aarch64")]
            // SAFETY: stops this process.
            unsafe {
                std::arch::asm!("udf #0")
            };
            #[cfg(target_arch = "x86_64")]
            // SAFETY: stops this process.
            unsafe {
                std::arch::asm!("ud2")
            };
        }
        _ => {}
    }
    leave(99)
}

// ---- One whole life -----------------------------------------------------------------------------------

struct Report(UnixStream);

impl Report {
    /// One line for the main process: what, the error's number (0: it worked), a text.
    fn say(&mut self, what: &str, result: io::Result<String>) {
        let (number, text) = match result {
            Ok(text) => (0, text),
            Err(error) => (error.raw_os_error().unwrap_or(-1), error.to_string()),
        };
        let text = text.replace(['\t', '\n'], " ");
        if self
            .0
            .write_all(format!("{what}\t{number}\t{text}\n").as_bytes())
            .is_err()
        {
            leave(3);
        }
    }
}

fn worked<T>(result: io::Result<T>) -> io::Result<String> {
    result.map(|_| String::new())
}

fn features() -> String {
    let mut found = Vec::new();
    macro_rules! ask {
        ($detect:ident: $($name:tt)*) => {
            $(if std::arch::$detect!($name) { found.push($name); })*
        };
    }
    // The last two are not in every Apple processor, so the library has to ask for them.
    #[cfg(target_arch = "aarch64")]
    ask!(is_aarch64_feature_detected: "aes" "sha2" "sha3" "bf16" "i8mm");
    #[cfg(target_arch = "x86_64")]
    ask!(is_x86_feature_detected: "aes" "pclmulqdq" "avx2");
    found.join(" ")
}

fn random() -> io::Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        error.raw_os_error().map_or_else(
            || io::Error::other("no random numbers"),
            io::Error::from_raw_os_error,
        )
    })?;
    Ok(String::new())
}

fn no(what: &'static str) -> impl Fn(aws_lc_rs::error::Unspecified) -> io::Error {
    move |_| io::Error::other(what)
}

fn same(what: bool) -> io::Result<String> {
    if what {
        Ok(String::new())
    } else {
        Err(io::Error::other("a wrong result"))
    }
}

fn sealed(algorithm: &'static aead::Algorithm) -> io::Result<String> {
    let mut key = [0; 32];
    rand::fill(&mut key).map_err(no("random"))?;
    let key = aead::UnboundKey::new(algorithm, &key).map_err(no("key"))?;
    let key = aead::LessSafeKey::new(key);
    let nonce = || aead::Nonce::assume_unique_for_key([1; 12]);
    let mut text = b"drawn".to_vec();
    key.seal_in_place_append_tag(nonce(), aead::Aad::empty(), &mut text)
        .map_err(no("seal"))?;
    let open = key
        .open_in_place(nonce(), aead::Aad::empty(), &mut text)
        .map_err(no("open"))?;
    same(open == b"drawn")
}

/// Shows whether the library found the processor's instructions: without them it is many times slower.
fn speed() -> io::Result<String> {
    const MIB: usize = 1 << 20;
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &[7; 32]).map_err(no("key"))?;
    let key = aead::LessSafeKey::new(key);
    let mut text = Vec::with_capacity(MIB + 16);
    text.resize(MIB, 0);
    let begun = Instant::now();
    for round in 0..64_u8 {
        text.truncate(MIB);
        let nonce = aead::Nonce::assume_unique_for_key([round; 12]);
        key.seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut text)
            .map_err(no("seal"))?;
    }
    Ok(format!("{:.0} MiB/s", 64.0 / begun.elapsed().as_secs_f64()))
}

fn agreed() -> io::Result<String> {
    let random = rand::SystemRandom::new();
    let make = || agreement::EphemeralPrivateKey::generate(&agreement::X25519, &random);
    let (one, two) = (make().map_err(no("key"))?, make().map_err(no("key"))?);
    let first = one.compute_public_key().map_err(no("public key"))?;
    let second = two.compute_public_key().map_err(no("public key"))?;
    let with = |key, other: &agreement::PublicKey| {
        let bytes: &[u8] = other.as_ref();
        let other = agreement::UnparsedPublicKey::new(&agreement::X25519, bytes.to_vec());
        agreement::agree_ephemeral(key, other, io::Error::other("agree"), |secret| {
            Ok(secret.to_vec())
        })
    };
    same(with(one, &second)? == with(two, &first)?)
}

fn encapsulated() -> io::Result<String> {
    let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(no("key"))?;
    let public = key.encapsulation_key().map_err(no("public key"))?;
    let (sent, one) = public.encapsulate().map_err(no("encapsulate"))?;
    let two = key.decapsulate(sent).map_err(no("decapsulate"))?;
    let (one, two): (&[u8], &[u8]) = (one.as_ref(), two.as_ref());
    same(one == two)
}

fn signed() -> io::Result<String> {
    let key = signature::Ed25519KeyPair::generate().map_err(no("key"))?;
    let signature = key.sign(b"drawn");
    let public: &[u8] = key.public_key().as_ref();
    signature::UnparsedPublicKey::new(&signature::ED25519, public)
        .verify(b"drawn", signature.as_ref())
        .map_err(no("verify"))?;
    Ok(String::new())
}

fn hashed() -> io::Result<String> {
    let hash = digest::digest(&digest::SHA256, b"abc");
    let hash: &[u8] = hash.as_ref();
    same(hash.starts_with(&[0xba, 0x78, 0x16, 0xbf]))
}

/// PORT.md section 2: what some libraries ask the system for once has to be asked before the lock.
fn warm_up() -> io::Result<()> {
    random()?;
    rand::fill(&mut [0; 32]).map_err(no("random"))?;
    std::thread::available_parallelism()?;
    features();
    Ok(())
}

/// The connection, over the channel, as the product gets it.
fn receive_socket(channel: &UnixStream) -> io::Result<OwnedFd> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0];
    recvmsg(
        channel,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::empty(),
    )?;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(mut handles) = message {
            if let Some(handle) = handles.next() {
                return Ok(handle);
            }
        }
    }
    Err(io::Error::other("no descriptor came"))
}

async fn within<T>(what: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(LIMIT, what)
        .await
        .unwrap_or_else(|_| Err(io::Error::from_raw_os_error(libc::ETIMEDOUT)))
}

/// What `stream/unix.rs` asks of every connection before it is used. The main process made it non-blocking, so
/// that the worker sets nothing.
fn checked(socket: &OwnedFd) -> io::Result<String> {
    use rustix::net::{AddressFamily, SocketType, getpeername, getsockname, sockopt};
    let socket_file = rustix::fs::FileType::from_raw_mode(rustix::fs::fstat(socket)?.st_mode);
    let right = socket_file == rustix::fs::FileType::Socket
        && sockopt::socket_type(socket)? == SocketType::STREAM
        && getsockname(socket)?.address_family() == AddressFamily::INET
        && getpeername(socket)?.is_some()
        && rustix::fs::fcntl_getfl(socket)?.contains(rustix::fs::OFlags::NONBLOCK);
    same(right)
}

async fn talk(socket: OwnedFd) -> io::Result<String> {
    let socket = TcpStream::from(socket);
    let mut socket = tokio::net::TcpStream::from_std(socket)?;
    let mut answer = [0; 4];
    socket.write_all(b"ping").await?;
    socket.read_exact(&mut answer).await?;
    socket.shutdown().await?;
    let after = socket.read(&mut answer).await?;
    same(after == 0 && &answer == b"pong")
}

fn with_tokio(report: &mut Report, socket: io::Result<OwnedFd>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return report.say("use: a tokio runtime", Err(error)),
    };
    report.say("use: a tokio runtime", Ok(String::new()));
    runtime.block_on(async {
        let talked = match socket {
            Ok(socket) => within(talk(socket)).await,
            Err(error) => Err(error),
        };
        report.say(
            "use: tokio: the socket handed over, both ways, half closed",
            talked,
        );
        let begun = Instant::now();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let took = begun.elapsed();
        let text = format!("{} ms", took.as_millis());
        let right = took >= Duration::from_millis(50) && took < Duration::from_millis(500);
        report.say(
            "use: tokio: a timer of 50 ms",
            if right {
                Ok(text)
            } else {
                Err(io::Error::other(text))
            },
        );
        let blocking = tokio::task::spawn_blocking(|| 7).await;
        report.say(
            "use: tokio: a blocking thread",
            worked(blocking.map_err(io::Error::other)),
        );
        let asked = within(async {
            let channel = report.0.try_clone()?;
            channel.set_nonblocking(true)?;
            let mut channel = tokio::net::UnixStream::from_std(channel)?;
            channel.write_all(b"ASK\n").await?;
            let mut answer = [0; 2];
            channel.read_exact(&mut answer).await?;
            same(&answer == b"ok")
        })
        .await;
        let _ = report.0.set_nonblocking(false);
        report.say("use: tokio: the channel", asked);
    });
}

/// `locked`: with the lock, or the control. `warm`: with `warm_up`, or without. `lure`: the port of a
/// listener that would take a connection.
pub fn life(locked: bool, warm: bool, lure: u16) -> ! {
    // SAFETY: sets a timer that ends this process.
    unsafe { libc::alarm(30) };
    let open: Vec<String> = system::open_numbers(256)
        .iter()
        .map(c_int::to_string)
        .collect();
    let parent = getppid();
    // SAFETY: named once in this role.
    let mut report = Report(UnixStream::from(unsafe { inherited(system::CHANNEL) }));
    let Some(parent) = parent else { leave(1) };
    report.say(
        "note: the descriptors it was started with",
        Ok(open.join(" ")),
    );
    // SAFETY: both only answer.
    let leads = unsafe { libc::getsid(0) == libc::getpid() };
    report.say("use: a session of its own", same(leads));
    report.say("use: no core file", worked(no_core()));
    report.say("use: at most 128 descriptors", worked(few_descriptors()));
    report.say("use: PT_DENY_ATTACH", worked(no_debugger()));
    report.say(
        "use: a second stack for the handlers",
        second_stack().and_then(same),
    );
    report.say("use: handlers for crashes", worked(no_reports()));
    if warm && let Err(error) = warm_up() {
        report.say("use: warm_up", Err(error));
    }
    // From here on the product's order: memory, the parent, what is open, the lock.
    let begun = Instant::now();
    let limited = system::limit_memory().map(|size| {
        let took = begun.elapsed().as_secs_f64() * 1000.0;
        format!("the size was {size} MiB, found in {took:.2} ms")
    });
    report.say("use: the limit on memory", limited);
    let early = system::watch(parent);
    let mut given = vec![0, 1, 2, system::CHANNEL];
    given.extend(early.as_ref().ok().map(AsRawFd::as_raw_fd));
    let stray = system::listed().and_then(|open| {
        if open.iter().all(|fd| given.contains(fd)) {
            Ok(String::new())
        } else {
            Err(io::Error::other(format!("{open:?} are open")))
        }
    });
    report.say("use: only what was given is open, with the queue", stray);
    if locked && let Err(error) = system::lock() {
        report.say("NOT LOCKED", Err(io::Error::other(error)));
        leave(2);
    }

    report.say(
        "wall: open /etc/passwd",
        worked(std::fs::File::open("/etc/passwd")),
    );
    report.say("wall: open /", worked(std::fs::File::open("/")));
    let connect = |port| {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        worked(TcpStream::connect_timeout(&address, LIMIT))
    };
    report.say("wall: connect to a listener", connect(lure));
    report.say("port 9: connect to 127.0.0.1:9", connect(9));
    let started = Command::new("/usr/bin/true").env_clear().status();
    report.say("wall: start /usr/bin/true", worked(started));

    // Before anything else uses these libraries, so that the run without `warm_up` is a fair one.
    report.say("use: getrandom", random());
    report.say(
        "use: aws-lc-rs: random numbers",
        worked(rand::fill(&mut [0; 32]).map_err(no("random"))),
    );
    report.say("use: aws-lc-rs: SHA-256", hashed());
    report.say("use: aws-lc-rs: AES-256-GCM", sealed(&aead::AES_256_GCM));
    report.say(
        "use: aws-lc-rs: ChaCha20-Poly1305",
        sealed(&aead::CHACHA20_POLY1305),
    );
    report.say("use: aws-lc-rs: X25519", agreed());
    report.say("use: aws-lc-rs: ML-KEM-768", encapsulated());
    report.say("use: aws-lc-rs: Ed25519", signed());
    report.say("note: aws-lc-rs: speed of AES-256-GCM", speed());
    report.say(
        "note: processor features Rust's library finds",
        Ok(features()),
    );
    let parallel = std::thread::available_parallelism().map(|number| number.to_string());
    report.say("note: available_parallelism", parallel);

    let waited =
        early.and_then(|queue| system::take_event(queue.as_fd(), Some(Duration::from_millis(20))));
    let quiet = waited.and_then(|came| same(!came));
    report.say(
        "use: kevent on the parent, registered before the lock",
        quiet,
    );
    report.say(
        "use: kevent on the parent, registered inside it",
        worked(system::watch(parent)),
    );

    report.say("SOCKET", Ok(String::new()));
    let socket = receive_socket(&report.0);
    let fine = match &socket {
        Ok(socket) => checked(socket),
        Err(_) => Err(io::Error::other("there is none")),
    };
    report.say("use: the questions about the socket handed over", fine);
    with_tokio(&mut report, socket);
    report.say("END", Ok(String::new()));
    leave(0)
}
