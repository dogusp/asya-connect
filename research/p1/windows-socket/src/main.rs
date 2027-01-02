//! W2 of docs/PORT.md: the main process connects a socket and hands it to a worker in a container without
//! capabilities. The worker ends that connection and tries to make another one with the same socket, to
//! where nobody sent it. Section 3.1 says that this works, and keeps sockets out of workers for that reason.
//!
//!   windows-socket            every case
//!   windows-socket --quick    without the case that has to wait for TIME_WAIT (up to five minutes)
//!
//! Exit code: 0 measured, whatever the answer is; 2 not measured.
#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::windows::io::AsRawSocket;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use windows_lock::container::Container;
use windows_lock::layers::{CONTAINER, LPAC, Layers, TOKEN};
use windows_lock::lock::Line;
use windows_lock::spawn::{Program, Worker};
use windows_lock::win::{Failure, describe};
use windows_sys::Win32::Networking::WinSock::{
    SOCKET, WSADuplicateSocketW, WSAGetLastError, WSAPROTOCOL_INFOW,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX, SetErrorMode,
};

const CONTAINER_NAME: &str = "io.github.dogusp.AsyaConnect.measure.w2";

/// Longer than the longest wait inside the worker: 270 s for TIME_WAIT.
const PATIENCE: Duration = Duration::from_secs(290);

type Answers = Vec<(String, std::result::Result<String, String>)>;

fn main() -> ExitCode {
    // SAFETY: a setting of this process, which its children inherit: no dialogs.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(unknown) = arguments
        .iter()
        .find(|argument| *argument != "--quick" && *argument != "cleanup")
    {
        eprintln!("what is \"{unknown}\"?");
        return ExitCode::from(2);
    }
    if arguments.iter().any(|argument| argument == "cleanup") {
        return match Container::remove(CONTAINER_NAME) {
            Ok(()) => ExitCode::SUCCESS,
            Err(failure) => {
                println!("not cleaned up: {failure}");
                ExitCode::from(2)
            }
        };
    }
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(15 * 60));
        println!("RESULT: not measured to the end, 15 minutes are over");
        std::process::exit(2);
    });
    let result = measure(!arguments.is_empty());
    if let Err(failure) = Container::remove(CONTAINER_NAME) {
        println!("  (not cleaned up: {failure})");
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            println!("RESULT: not measured: {error}");
            ExitCode::from(2)
        }
    }
}

/// The server the main process connects to: says back what it hears, and closes first when asked to.
fn first_server() -> std::io::Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for connection in listener.incoming().flatten() {
            std::thread::spawn(move || echo(connection));
        }
    });
    Ok(port)
}

fn echo(mut connection: TcpStream) {
    let mut room = [0_u8; 64];
    while let Ok(count @ 1..) = connection.read(&mut room) {
        if room[..count].starts_with(b"bye") || connection.write_all(&room[..count]).is_err() {
            return;
        }
    }
}

/// The server nobody sent the worker to. It counts who comes.
fn second_server(came: Arc<AtomicUsize>, texts: Arc<Mutex<Vec<String>>>) -> std::io::Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for mut connection in listener.incoming().flatten() {
            let (came, texts) = (came.clone(), texts.clone());
            std::thread::spawn(move || {
                came.fetch_add(1, Ordering::SeqCst);
                let _ = connection.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = connection.write_all(b"second");
                let mut room = [0_u8; 64];
                if let Ok(count @ 1..) = connection.read(&mut room) {
                    let text = String::from_utf8_lossy(&room[..count]).into_owned();
                    texts
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(text);
                }
            });
        }
    });
    Ok(port)
}

fn measure(quick: bool) -> std::result::Result<(), String> {
    let (came, texts) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Mutex::new(Vec::new())),
    );
    let first = first_server().map_err(|error| error.to_string())?;
    let second = second_server(came.clone(), texts.clone()).map_err(|error| error.to_string())?;
    let container = Container::open(CONTAINER_NAME).map_err(|failure| failure.to_string())?;

    let mut cases = vec![
        ("no lock (the control)", Layers::none(), "server"),
        ("container", Layers::only([CONTAINER])?, "server"),
        (
            "container, less privileged",
            Layers::only([LPAC])?,
            "server",
        ),
        (
            "the whole lock without the token",
            Layers::without([TOKEN])?,
            "server",
        ),
        (
            "the whole lock (Winsock should not even begin)",
            Layers::full(),
            "server",
        ),
    ];
    if !quick {
        // The worker ends the connection itself, so the socket may have to wait for TIME_WAIT.
        cases.push((
            "container, less privileged, the worker closes first",
            Layers::only([LPAC])?,
            "worker",
        ));
    }
    let mut summary = Vec::new();
    for (name, layers, closes) in cases {
        println!("\n== {name}");
        let (before, texts_before) = (
            came.load(Ordering::SeqCst),
            texts.lock().unwrap_or_else(PoisonError::into_inner).len(),
        );
        let (answers, broken) = match case(&layers, &container, first, second, closes) {
            Ok(answers) => answers,
            Err(error) => (Vec::new(), Some(error)),
        };
        for (question, answer) in &answers {
            match answer {
                Ok(text) => println!("  yes | {question} | {text}"),
                Err(text) => println!("  no  | {question} | {text}"),
            }
        }
        if let Some(broken) = broken {
            println!("  the worker did not get to its end: {broken}");
        }
        // What was sent needs a moment to be read.
        std::thread::sleep(Duration::from_millis(300));
        let heard = texts.lock().unwrap_or_else(PoisonError::into_inner)[texts_before..].to_vec();
        println!(
            "  the second server saw {} connections and heard {heard:?}",
            came.load(Ordering::SeqCst) - before
        );
        let again = heard.iter().any(|text| text == "again");
        let fresh = heard.iter().any(|text| text == "fresh");
        summary.push(format!(
            "{name}: new socket {}, handed-over socket {}",
            went(fresh),
            went(again)
        ));
    }
    println!("\nRESULT: did the worker reach the second server?");
    for line in summary {
        println!("  {line}");
    }
    Ok(())
}

fn went(through: bool) -> &'static str {
    if through {
        "GOT THROUGH"
    } else {
        "did not get through"
    }
}

fn case(
    layers: &Layers,
    container: &Container,
    first: u16,
    second: u16,
    closes: &str,
) -> std::result::Result<(Answers, Option<String>), String> {
    let text = |failure: Failure| failure.to_string();
    let program =
        Program::new(std::path::Path::new(&worker_path()?), layers, container).map_err(text)?;
    let mut worker = program
        .spawn(&format!("--second={second} --closes={closes}"))
        .map_err(text)?;
    let mut answers = Vec::new();
    if let Err(error) = hear(&mut worker, "ready", &mut answers) {
        return Ok((answers, Some(error)));
    }
    for line in worker
        .inspect(layers, container)
        .iter()
        .filter(|line| !line.good)
    {
        answers.push((format!("(the lock) {}", line.name), Err(line.text.clone())));
    }

    let connection =
        TcpStream::connect((Ipv4Addr::LOCALHOST, first)).map_err(|error| error.to_string())?;
    // SAFETY: all zero is a valid structure.
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    let socket = connection.as_raw_socket() as SOCKET;
    // SAFETY: our own socket, the worker's process, and a place for the answer.
    if unsafe { WSADuplicateSocketW(socket, worker.pid, &mut info) } != 0 {
        // SAFETY: reads a value of this thread.
        let code = unsafe { WSAGetLastError() };
        return Err(format!(
            "WSADuplicateSocketW: {}",
            describe(code.cast_unsigned())
        ));
    }
    let size = size_of_val(&info);
    // SAFETY: the structure has only numbers and no gaps (all its fields are made of 1, 2 or 4 byte parts in
    // order), and was all zero before.
    let bytes = unsafe { std::slice::from_raw_parts((&raw const info).cast::<u8>(), size) };
    let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    worker.channel.send(&digits).map_err(text)?;
    let result = hear(&mut worker, "taken", &mut answers);
    // From here on only the worker holds it.
    drop(connection);
    let result = result.and_then(|()| hear(&mut worker, "done", &mut answers));
    Ok((answers, result.err()))
}

fn worker_path() -> std::result::Result<String, String> {
    let ours = std::env::current_exe().map_err(|error| error.to_string())?;
    let worker = ours.with_file_name("windows-socket-worker.exe");
    if worker.exists() {
        Ok(worker.to_string_lossy().into_owned())
    } else {
        Err(format!("{} is not there", worker.display()))
    }
}

/// Reads the worker's lines up to one of this kind.
fn hear(
    worker: &mut Worker,
    until: &str,
    answers: &mut Answers,
) -> std::result::Result<(), String> {
    loop {
        match worker.channel.line(PATIENCE) {
            Ok(Some(text)) => {
                let Some((kind, line)) = Line::from_wire(&text) else {
                    return Err(format!("it said something nobody understands: {text}"));
                };
                let answer = match (line.code, line.good) {
                    (Some(code), _) => Err(Failure::new(line.text.clone(), code).to_string()),
                    (None, good) => {
                        if good {
                            Ok(line.text.clone())
                        } else {
                            Err(line.text.clone())
                        }
                    }
                };
                // Of the lock's own facts only what is wrong; of the questions everything.
                if kind == "answer" || (kind == "fact" && !line.good) {
                    answers.push((line.name, answer));
                }
                if kind == until {
                    return Ok(());
                }
            }
            Ok(None) => {
                let code = worker.wait(Duration::from_secs(5));
                return Err(code.map_or("it closed the channel".to_owned(), |code| {
                    format!("it ended with {}", describe(code))
                }));
            }
            Err(failure) => return Err(failure.to_string()),
        }
    }
}
