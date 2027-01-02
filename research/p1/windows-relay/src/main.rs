//! W3 of docs/PORT.md: server ◄─ TCP ─► relay in this process ◄─ two pipes ─► locked worker.
//!
//!   windows-relay                 10 GiB each way, then one byte at a time, then the two half closes
//!   windows-relay --gib=1         less of it
//!   windows-relay cleanup         takes away the container of a run that was killed
//!
//! Each is done three times: by this process directly on the socket, by a worker without a lock, and by a
//! worker with the whole lock. Every process has one thread for its data, as tokio's current-thread runtime.
//!
//! Exit code: 0 the relay works and carries at least 500 Mbit/s, 1 it does not, 2 not measured.
#![cfg(windows)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::io::{AsRawHandle, IntoRawHandle, OwnedHandle};
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_lock::container::Container;
use windows_lock::layers::Layers;
use windows_lock::lock::{Line, PATIENCE};
use windows_lock::pipe::{Direction, pair};
use windows_lock::spawn::{Program, Worker};
use windows_lock::win::{Failure, check, describe, raw};
use windows_relay::{BLOCK, HALF, Job, work};
use windows_sys::Win32::Foundation::{FILETIME, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

const CONTAINER_NAME: &str = "io.github.dogusp.AsyaConnect.measure.w3";
const PINGS: u64 = 20_000;
/// For one job. 10 GiB at 500 Mbit/s take three minutes.
const LIMIT: Duration = Duration::from_secs(400);
/// Below this PORT.md wants it looked into.
const ENOUGH: f64 = 500.0;
/// Asks the server how much it got in the connection before.
const QUESTION: char = '?';

type Result<T> = std::result::Result<T, String>;

fn text(failure: Failure) -> String {
    failure.to_string()
}

fn said(error: std::io::Error) -> String {
    Failure::of("input or output", &error).to_string()
}

fn main() -> ExitCode {
    // SAFETY: a setting of this process, which its children inherit: no dialogs.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let mut gib = 10;
    for argument in std::env::args().skip(1) {
        match argument.as_str() {
            "server" => return serve(),
            "cleanup" => {
                let result = Container::remove(CONTAINER_NAME);
                return match result {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(failure) => {
                        println!("not cleaned up: {failure}");
                        ExitCode::from(2)
                    }
                };
            }
            other => match other
                .strip_prefix("--gib=")
                .and_then(|number| number.parse::<u64>().ok())
            {
                Some(number @ 1..=1000) => gib = number,
                _ => {
                    eprintln!("what is \"{other}\"?");
                    return ExitCode::from(2);
                }
            },
        }
    }
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(50 * 60));
        println!("RESULT: not measured to the end, 50 minutes are over");
        std::process::exit(2);
    });
    let result = measure(gib);
    if let Err(failure) = Container::remove(CONTAINER_NAME) {
        println!("  (not cleaned up: {failure})");
    }
    match result {
        Ok(true) => {
            println!("\nRESULT: the relay works, and every way carries at least {ENOUGH} Mbit/s");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("\nRESULT: NOT as designed, see above");
            ExitCode::from(1)
        }
        Err(error) => {
            println!("\nRESULT: not measured: {error}");
            ExitCode::from(2)
        }
    }
}

// ---- the server: a process of its own, with threads that block ----

fn serve() -> ExitCode {
    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
        return ExitCode::from(2);
    };
    let Ok(address) = listener.local_addr() else {
        return ExitCode::from(2);
    };
    println!("port {}", address.port());
    let _ = std::io::stdout().flush();
    // It ends with the main process: that one holds the other end of the input.
    std::thread::spawn(|| {
        let _ = std::io::stdin().read(&mut [0_u8; 1]);
        std::process::exit(0);
    });
    let got = Arc::new(AtomicU64::new(0));
    for connection in listener.incoming().flatten() {
        // One after the other, as the main process asks.
        let _ = answer(connection, &got);
    }
    ExitCode::SUCCESS
}

fn answer(mut connection: std::net::TcpStream, got: &AtomicU64) -> std::io::Result<()> {
    connection.set_nodelay(true)?;
    let mut head = [0_u8; 9];
    connection.read_exact(&mut head)?;
    let number = u64::from_le_bytes(std::array::from_fn(|at| head[at + 1]));
    let letter = char::from(head[0]);
    if letter == QUESTION {
        return connection.write_all(&got.load(Ordering::SeqCst).to_le_bytes());
    }
    got.store(0, Ordering::SeqCst);
    let end = std::net::Shutdown::Write;
    let all = match Job::of(letter) {
        Some(Job::Down | Job::ServerFirst) => {
            send(&connection, number)?;
            connection.shutdown(end)?;
            take(&connection)?
        }
        Some(Job::Up) => take(&connection)?,
        Some(Job::WorkerFirst) => {
            let all = take(&connection)?;
            send(&connection, number)?;
            all
        }
        Some(Job::Both) => std::thread::scope(|scope| {
            let sending =
                scope.spawn(|| send(&connection, number).and_then(|()| connection.shutdown(end)));
            let all = take(&connection);
            let sent = sending
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("a thread panicked")));
            sent.and(all)
        })?,
        Some(Job::Ping) => {
            let (mut byte, mut all) = ([0_u8; 1], 0);
            while connection.read(&mut byte)? == 1 {
                connection.write_all(&byte)?;
                all += 1;
            }
            all
        }
        None => 0,
    };
    got.store(all, Ordering::SeqCst);
    Ok(())
}

fn send(mut to: &std::net::TcpStream, number: u64) -> std::io::Result<()> {
    let block = vec![0x5A_u8; BLOCK];
    let mut left = number;
    while left > 0 {
        let count = left.min(BLOCK as u64) as usize;
        to.write_all(&block[..count])?;
        left -= count as u64;
    }
    Ok(())
}

fn take(mut from: &std::net::TcpStream) -> std::io::Result<u64> {
    let (mut room, mut all) = (vec![0_u8; BLOCK], 0);
    loop {
        match from.read(&mut room)? {
            0 => return Ok(all),
            count => all += count as u64,
        }
    }
}

struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start() -> Result<Self> {
        let mut child = Command::new(std::env::current_exe().map_err(said)?)
            .arg("server")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(said)?;
        let mut line = String::new();
        if let Some(stdout) = child.stdout.take() {
            // The server says its port first, or ends, which closes the pipe.
            BufReader::new(stdout).read_line(&mut line).map_err(said)?;
        }
        let port = line
            .trim()
            .strip_prefix("port ")
            .and_then(|port| port.parse().ok());
        match port {
            Some(port) => Ok(Self { child, port }),
            None => {
                let _ = child.kill();
                Err("the server did not start".to_owned())
            }
        }
    }

    async fn connect(&self, letter: char, number: u64) -> Result<TcpStream> {
        let mut connection = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .map_err(said)?;
        connection.set_nodelay(true).map_err(said)?;
        let mut head = vec![letter as u8];
        head.extend(number.to_le_bytes());
        connection.write_all(&head).await.map_err(said)?;
        Ok(connection)
    }

    /// How much it got in the last connection. It answers when it has finished with that one.
    async fn got(&self) -> Result<u64> {
        let mut number = [0_u8; 8];
        self.connect(QUESTION, 0)
            .await?
            .read_exact(&mut number)
            .await
            .map_err(said)?;
        Ok(u64::from_le_bytes(number))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- the relay, as `crates/broker/src/relay.rs` will have it ----

/// Carries blocks until `from` ends. Dropping `to` closes it: a socket's half with a FIN, a pipe as a whole.
async fn relay(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
) -> std::io::Result<u64> {
    let (mut room, mut all) = (vec![0_u8; BLOCK], 0);
    loop {
        let count = from.read(&mut room).await?;
        if count == 0 {
            return Ok(all);
        }
        to.write_all(&room[..count]).await?;
        all += count as u64;
    }
}

/// Seconds of processor time, of the program itself and of the system for it.
fn processor(process: HANDLE) -> f64 {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut made, mut ended, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: a process handle and four places.
    let ok = unsafe { GetProcessTimes(process, &mut made, &mut ended, &mut kernel, &mut user) };
    if let Err(failure) = check(ok, "GetProcessTimes") {
        println!("  ({failure})");
    }
    let seconds = |time: FILETIME| {
        ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) as f64 / 1e7
    };
    seconds(kernel) + seconds(user)
}

fn ours() -> f64 {
    // SAFETY: a handle that needs no closing.
    processor(unsafe { GetCurrentProcess() })
}

fn measure(gib: u64) -> Result<bool> {
    let path = std::env::current_exe()
        .map_err(said)?
        .with_file_name("windows-relay-worker.exe");
    if !path.exists() {
        return Err(format!("{} is not there", path.display()));
    }
    let server = Server::start()?;
    let container = Container::open(CONTAINER_NAME).map_err(text)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(said)?;
    println!(
        "{gib} GiB each way, blocks of {} KiB, {} processors",
        BLOCK / 1024,
        std::thread::available_parallelism().map_or(0, usize::from)
    );

    let mut good = true;
    println!("\n== directly on the socket (to compare)");
    for job in Job::ALL {
        let number = amount(job, gib);
        good &= runtime.block_on(async {
            tokio::time::timeout(LIMIT, direct(&server, job, number))
                .await
                .map_err(|_| late(job))?
        })?;
    }
    for (name, layers) in [
        ("a worker without a lock", Layers::none()),
        ("a worker with the whole lock", Layers::full()),
    ] {
        println!("\n== {name}");
        let mut worker = start(&path, &layers, &container)?;
        let program = Program::new(&path, &layers, &container).map_err(text)?;
        for job in Job::ALL {
            let number = amount(job, gib);
            let result = runtime.block_on(async {
                tokio::time::timeout(LIMIT, through(&server, &program, worker, job, number)).await
            });
            let Ok(result) = result else {
                // A thread of ours still waits for the worker, which ends with this process.
                println!("RESULT: NOT as designed: {}", late(job));
                let _ = Container::remove(CONTAINER_NAME);
                drop(server);
                std::process::exit(1);
            };
            let fine;
            (worker, fine) = result?;
            good &= fine;
        }
    }
    Ok(good)
}

fn late(job: Job) -> String {
    format!("{job:?} did not end within {} s", LIMIT.as_secs())
}

fn amount(job: Job, gib: u64) -> u64 {
    match job {
        Job::Down | Job::Up | Job::Both => gib << 30,
        Job::Ping => PINGS,
        Job::ServerFirst | Job::WorkerFirst => HALF,
    }
}

fn start(path: &Path, layers: &Layers, container: &Container) -> Result<Worker> {
    let program = Program::new(path, layers, container).map_err(text)?;
    let mut worker = program.spawn("").map_err(text)?;
    let mut wrong = Vec::new();
    loop {
        match worker.channel.line(PATIENCE) {
            Ok(Some(line)) => {
                let (kind, line) =
                    Line::from_wire(&line).ok_or("the worker says something nobody understands")?;
                if !line.good {
                    wrong.push(format!("{}: {}", line.name, line.text));
                }
                if kind == "ready" {
                    break;
                }
            }
            Ok(None) => {
                let code = worker
                    .wait(Duration::from_secs(5))
                    .map_or("nothing".to_owned(), describe);
                return Err(format!(
                    "the worker ended with {code}; before that: {wrong:?}"
                ));
            }
            Err(failure) => return Err(text(failure)),
        }
    }
    wrong.extend(
        worker
            .inspect(layers, container)
            .iter()
            .filter(|line| !line.good)
            .map(|line| format!("{}: {}", line.name, line.text)),
    );
    // Without the lock nothing is asked of it. With it, a part that does not hold belongs to W1, but the
    // numbers here would be those of another worker, so it is said.
    println!("  the worker is ready; parts of its lock that are not as they should be: {wrong:?}");
    Ok(worker)
}

async fn direct(server: &Server, job: Job, number: u64) -> Result<bool> {
    let connection = server.connect(job.letter(), number).await?;
    let (before, start) = (ours(), Instant::now());
    let (down, up) = connection.into_split();
    let (fine, what) = work(job, number, down, up).await.map_err(said)?;
    let time = start.elapsed();
    let used = ours() - before;
    let got = server.got().await?;
    Ok(tell(
        job,
        number,
        time,
        fine,
        &what,
        got,
        &format!("this process {used:.1} s"),
    ))
}

async fn through(
    server: &Server,
    program: &Program,
    mut worker: Worker,
    job: Job,
    number: u64,
) -> Result<(Worker, bool)> {
    let (down, their_down) = pair(Direction::Down, program.user(), false).map_err(text)?;
    let (up, their_up) = pair(Direction::Up, program.user(), false).map_err(text)?;
    let pipe = |end: OwnedHandle| {
        // SAFETY: an overlapped handle of a pipe that is ours alone; tokio owns it from here on.
        unsafe { NamedPipeServer::from_raw_handle(end.into_raw_handle()) }.map_err(said)
    };
    let (down, up) = (pipe(down)?, pipe(up)?);
    let connection = server.connect(job.letter(), number).await?;
    let line = format!(
        "{} {number} {} {}",
        job.letter(),
        worker
            .give(their_down.as_raw_handle(), None)
            .map_err(text)?,
        worker.give(their_up.as_raw_handle(), None).map_err(text)?,
    );
    drop((their_down, their_up));
    let (before, before_worker, start) = (ours(), processor(raw(&worker.process)), Instant::now());
    worker.channel.send(&line).map_err(text)?;
    let (from, to) = connection.into_split();
    let (downwards, upwards) = (tokio::spawn(relay(from, down)), tokio::spawn(relay(up, to)));
    // In a thread, and not after the relay: mio closes the end of "down" only when this runtime looks at its
    // completion port after the last write, so the runtime must go on until the worker has seen that end.
    let answer = tokio::task::spawn_blocking(move || {
        let line = worker.channel.line(LIMIT);
        (worker, line)
    });
    let ended = [("down", downwards.await), ("up", upwards.await)];
    let time = start.elapsed();
    let (worker, line) = answer.await.map_err(|error| error.to_string())?;
    let used = format!(
        "this process {:.1} s, the worker {:.1} s",
        ours() - before,
        processor(raw(&worker.process)) - before_worker
    );
    let Some(line) = line.map_err(text)? else {
        let code = worker
            .wait(Duration::from_secs(5))
            .map_or("nothing".to_owned(), describe);
        return Err(format!("{job:?}: the worker ended with {code}"));
    };
    let (_, line) = Line::from_wire(&line).ok_or("the worker says something nobody understands")?;
    let what = match line.code {
        Some(code) => Failure::new(line.text.clone(), code).to_string(),
        None => line.text.clone(),
    };
    let mut fine = line.good;
    let (sent, received) = (job.bytes(number).1, job.bytes(number).0);
    for ((name, result), expected) in ended.into_iter().zip([sent, received]) {
        match result.map_err(|error| error.to_string())? {
            Ok(count) if count == expected => {}
            Ok(count) => {
                fine = false;
                println!("  WRONG | the relay carried {count} of {expected} bytes {name}");
            }
            Err(error) => {
                fine = false;
                println!("  WRONG | the relay {name}: {}", said(error));
            }
        }
    }
    let got = server.got().await?;
    Ok((worker, tell(job, number, time, fine, &what, got, &used)))
}

/// One line for one job.
fn tell(
    job: Job,
    number: u64,
    time: Duration,
    fine: bool,
    what: &str,
    got: u64,
    used: &str,
) -> bool {
    let expected = job.bytes(number).0;
    let mut good = fine && got == expected;
    let mut line = format!("{job:?} | {what}; the server got {got} of {expected}");
    if matches!(job, Job::Down | Job::Up | Job::Both) {
        // For both at once: what goes one way, while as much goes the other way.
        let speed = number as f64 * 8.0 / 1e6 / time.as_secs_f64();
        good &= speed >= ENOUGH;
        line += &format!(
            "; {speed:.0} Mbit/s each way, {:.1} s; processor time: {used}",
            time.as_secs_f64()
        );
    }
    println!("  {} | {line}", if good { "ok   " } else { "WRONG" });
    good
}
