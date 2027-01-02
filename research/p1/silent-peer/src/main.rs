//! N1 of docs/PORT.md: the other side of a connection goes silent. After how long does the connection end,
//! with the options of section 6.1, and without them? And one whose other side is alive, answers the system's
//! probes, and never reads (a closed window, RFC 9293 section 3.8.6.1)?
//!
//!   silent-peer                      a server within this program; what arrives is dropped by a filter
//!   silent-peer --peer=ADDRESS:PORT  a server on another computer, started there with the next line
//!   silent-peer serve PORT           says back what it hears, until it is ended; on the port after it
//!                                    it takes connections and never reads
//!   silent-peer cleanup              takes away what a run that was killed left behind (macOS)
//!
//! Switch: --limit=SECONDS, how long a connection is waited for (300).
//! It needs an administrator on Windows and root on macOS, for the filter alone.
//!
//! Exit code: 0 the connections with the options of 6.1 ended in time, 1 they did not, 2 not measured.

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod system;
#[cfg(windows)]
#[path = "windows.rs"]
mod system;
#[cfg(not(any(windows, target_os = "macos")))]
compile_error!("this is about Windows and macOS; Linux has TCP_USER_TIMEOUT");

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionName {
    KeepAlive,
    Idle,
    Interval,
    Count,
    /// How long data may stay unanswered.
    Unanswered,
}

pub type Setting = (OptionName, u32);

/// PORT.md 6.1: after 60 s without a word ask, every 15 s again, four times.
const KEEP_ALIVE: [Setting; 4] = [
    (OptionName::KeepAlive, 1),
    (OptionName::Idle, 60),
    (OptionName::Interval, 15),
    (OptionName::Count, 4),
];
const UNANSWERED: [Setting; 1] = [(OptionName::Unanswered, 120)];

/// Both ways end after 120 s by design. Systems look at their timers in steps, and the last wait between two
/// tries can be long, so this is what still counts as designed.
const IN_TIME: std::ops::RangeInclusive<u64> = 110..=190;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sends {
    Nothing,
    Once,
    EverySecond,
}

struct Case {
    name: &'static str,
    settings: Vec<Setting>,
    sends: Sends,
    /// Is this how the product will be?
    product: bool,
}

fn cases() -> Vec<Case> {
    let all: Vec<Setting> = KEEP_ALIVE.into_iter().chain(UNANSWERED).collect();
    let case = |name, settings: &[Setting], sends, product| Case {
        name,
        settings: settings.to_vec(),
        sends,
        product,
    };
    vec![
        case("as designed, idle", &all, Sends::Nothing, true),
        case("as designed, sends once", &all, Sends::Once, true),
        case(
            "as designed, sends every second",
            &all,
            Sends::EverySecond,
            true,
        ),
        case("keep-alive alone, idle", &KEEP_ALIVE, Sends::Nothing, false),
        case(
            "keep-alive alone, sends once",
            &KEEP_ALIVE,
            Sends::Once,
            false,
        ),
        case(
            "time for unanswered data alone, idle",
            &UNANSWERED,
            Sends::Nothing,
            false,
        ),
        case(
            "time for unanswered data alone, sends once",
            &UNANSWERED,
            Sends::Once,
            false,
        ),
        case("no options, idle", &[], Sends::Nothing, false),
        case("no options, sends once", &[], Sends::Once, false),
    ]
}

fn main() -> ExitCode {
    let (mut peer, mut limit) = (None, 300);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("serve") => {
            let port = arguments
                .get(1)
                .and_then(|port| port.parse().ok())
                .unwrap_or(0);
            return match TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
                Ok(listener) => {
                    println!("listening: {:?}", listener.local_addr());
                    let next = listener.local_addr().map(|address| address.port() + 1);
                    match next.and_then(|port| TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))) {
                        Ok(deaf) => {
                            println!("never reading: {:?}", deaf.local_addr());
                            std::thread::spawn(move || hold(&deaf));
                        }
                        Err(error) => {
                            println!("not listening on the next port: {error}");
                            return ExitCode::from(2);
                        }
                    }
                    serve(&listener);
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    println!("not listening: {error}");
                    ExitCode::from(2)
                }
            };
        }
        Some("cleanup") => {
            return match system::cleanup() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    println!("not cleaned up: {error}");
                    ExitCode::from(2)
                }
            };
        }
        _ => {}
    }
    for argument in &arguments {
        let known = match argument.split_once('=') {
            Some(("--peer", value)) => value
                .parse::<SocketAddrV4>()
                .map(|address| peer = Some(address))
                .is_ok(),
            Some(("--limit", value)) => value.parse::<u64>().map(|seconds| limit = seconds).is_ok(),
            _ => false,
        };
        if !known || limit == 0 {
            eprintln!("what is \"{argument}\"?");
            return ExitCode::from(2);
        }
    }
    match measure(peer, Duration::from_secs(limit)) {
        Ok(true) => {
            println!("\nRESULT: the connections with the options of PORT.md 6.1 end as designed");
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

/// Says back what it hears, and never closes first.
fn serve(listener: &TcpListener) {
    for mut connection in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let mut room = [0_u8; 256];
            while let Ok(count @ 1..) = connection.read(&mut room) {
                if connection.write_all(&room[..count]).is_err() {
                    break;
                }
            }
        });
    }
}

/// Takes connections and never reads from them, so their windows close. The system behind it goes on
/// answering.
fn hold(listener: &TcpListener) {
    let mut held = Vec::new();
    for connection in listener.incoming().flatten() {
        held.push(connection);
    }
}

/// Writes until nothing more is taken, and then waits for the end of the connection.
fn closed_window(
    name: &str,
    settings: &[Setting],
    to: SocketAddrV4,
    limit: Duration,
) -> Result<String, String> {
    let text = |error: std::io::Error| format!("{name}: {}", error_text(&error));
    let mut stream =
        TcpStream::connect_timeout(&to.into(), Duration::from_secs(10)).map_err(text)?;
    for setting in settings {
        system::set(&stream, *setting).map_err(text)?;
    }
    stream.set_nonblocking(true).map_err(text)?;
    let block = vec![b'c'; 64 * 1024];
    let (mut sent, mut last) = (0, Instant::now());
    // Full when nothing was taken for three seconds: the buffers of both sides grow for a while.
    while last.elapsed() < Duration::from_secs(3) {
        match stream.write(&block) {
            Ok(count) => {
                sent += count;
                last = Instant::now();
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(text(error)),
        }
    }
    // What nobody reads stays unsent, so only an error can come.
    let ended = loop {
        if last.elapsed() > limit {
            break "STILL OPEN at the limit".to_owned();
        }
        match stream.write(&block) {
            Ok(_) => return Err(format!("{name}: the other side reads after all")),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => break error_text(&error),
        }
    };
    Ok(format!(
        "        | {name} | {:.1} s after {sent} bytes were taken: {ended}",
        last.elapsed().as_secs_f64()
    ))
}

fn error_text(error: &std::io::Error) -> String {
    format!(
        "code {}: {error}",
        error
            .raw_os_error()
            .map_or("-".to_owned(), |code| code.to_string())
    )
}

/// One byte there and back within three seconds.
fn echo(stream: &mut TcpStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"a")?;
    stream.read_exact(&mut [0_u8; 1])
}

struct Ready {
    case: Case,
    stream: TcpStream,
    /// When the last byte came: the idle time counts from here.
    last: Instant,
}

fn prepare(case: Case, to: SocketAddrV4) -> Result<Ready, String> {
    let mut stream = TcpStream::connect_timeout(&to.into(), Duration::from_secs(10))
        .map_err(|error| format!("connecting: {}", error_text(&error)))?;
    stream
        .set_nodelay(true)
        .map_err(|error| error_text(&error))?;
    for setting in &case.settings {
        system::set(&stream, *setting).map_err(|error| {
            format!(
                "{}: setting {:?}: {}",
                case.name,
                setting.0,
                error_text(&error)
            )
        })?;
    }
    echo(&mut stream).map_err(|error| {
        format!(
            "{}: no answer before the silence: {}",
            case.name,
            error_text(&error)
        )
    })?;
    Ok(Ready {
        case,
        stream,
        last: Instant::now(),
    })
}

fn measure(peer: Option<SocketAddrV4>, limit: Duration) -> Result<bool, String> {
    let (to, deaf) = match peer {
        Some(peer) => (peer, SocketAddrV4::new(*peer.ip(), peer.port() + 1)),
        None => {
            let deaf =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| error.to_string())?;
            let deaf_port = deaf.local_addr().map_err(|error| error.to_string())?.port();
            std::thread::spawn(move || hold(&deaf));
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|error| error.to_string())?;
            let port = listener
                .local_addr()
                .map_err(|error| error.to_string())?
                .port();
            std::thread::spawn(move || serve(&listener));
            (
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, deaf_port),
            )
        }
    };
    println!(
        "{} {}, the peer is {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        if peer.is_some() {
            "another computer"
        } else {
            "within this computer"
        }
    );

    let mut probe = TcpStream::connect_timeout(&to.into(), Duration::from_secs(10))
        .map_err(|error| format!("connecting: {}", error_text(&error)))?;
    println!(
        "== the options as the system gives them on a new connection, and after they were set"
    );
    let names = KEEP_ALIVE.iter().chain(&UNANSWERED);
    for setting in names {
        let before = system::get(&probe, setting.0);
        let set = system::set(&probe, *setting);
        let after = system::get(&probe, setting.0);
        let say = |result: std::io::Result<u32>| match result {
            // Windows says "for ever" or "the system decides" with the highest number.
            Ok(u32::MAX) => "-1".to_owned(),
            Ok(value) => value.to_string(),
            Err(error) => error_text(&error),
        };
        let set = set.map_or_else(|error| error_text(&error), |()| "set".to_owned());
        println!(
            "  {:?}: {}; {set} to {}; {}",
            setting.0,
            say(before),
            setting.1,
            say(after)
        );
    }
    echo(&mut probe)
        .map_err(|error| format!("no answer even before the silence: {}", error_text(&error)))?;

    let mut ready = Vec::new();
    for case in cases() {
        ready.push(prepare(case, to)?);
    }
    let silence = system::Silence::new(*to.ip(), to.port())?;
    let silent = Instant::now();
    // Without this proof every number below would mean nothing.
    match echo(&mut probe) {
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            println!("== silence: a byte sent now is not answered within 3 s, and nobody says why");
        }
        Err(error) => {
            return Err(format!(
                "the filter does not keep silent, it ends the connection: {}",
                error_text(&error)
            ));
        }
        Ok(()) => return Err("the filter drops nothing: an answer still came".to_owned()),
    }

    println!("== waiting, at most {} s", limit.as_secs());
    let (say, heard) = mpsc::channel();
    // The filter leaves this port alone: the other side answers. No way of ending is right or wrong here;
    // the relay has a limit of its own (crates/broker/src/relay.rs), and this says whether it needs it.
    let all: Vec<Setting> = KEEP_ALIVE.into_iter().chain(UNANSWERED).collect();
    let windows = [
        ("as designed, closed window", all),
        ("no options, closed window", Vec::new()),
    ];
    let count = ready.len() + windows.len();
    for (name, settings) in windows {
        let say = say.clone();
        std::thread::spawn(move || {
            let _ = say.send(match closed_window(name, &settings, deaf, limit) {
                Ok(line) => (line, true),
                Err(error) => (format!("  WRONG | {error}"), false),
            });
        });
    }
    for one in ready {
        let say = say.clone();
        std::thread::spawn(move || {
            let _ = say.send(watch(one, silent, limit));
        });
    }
    drop(say);
    let (mut good, mut came) = (true, 0);
    // Each thread ends by its own limit; this one is for a system that does not keep to it.
    let end = Instant::now() + limit + Duration::from_secs(60);
    while came < count {
        let Ok((line, fine)) = heard.recv_timeout(end.saturating_duration_since(Instant::now()))
        else {
            println!(
                "  WRONG | {} connections neither ended nor ran into the limit",
                count - came
            );
            good = false;
            break;
        };
        println!("{line}");
        good &= fine;
        came += 1;
    }
    drop(silence);
    Ok(good)
}

/// Waits for the end of one connection.
fn watch(one: Ready, silent: Instant, limit: Duration) -> (String, bool) {
    let Ready {
        case,
        mut stream,
        last,
    } = one;
    let start = if case.sends == Sends::Nothing {
        last
    } else {
        Instant::now()
    };
    let mut writing = None;
    if case.sends != Sends::Nothing {
        match stream.try_clone() {
            Ok(mut stream) => {
                let again = case.sends == Sends::EverySecond;
                writing = Some(std::thread::spawn(move || {
                    loop {
                        // It never blocks: even one byte a second does not fill the buffer within the limit.
                        if let Err(error) = stream.write_all(b"b") {
                            return Some((start.elapsed(), error_text(&error)));
                        }
                        if !again || start.elapsed() > limit {
                            return None;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }));
            }
            Err(error) => {
                return (
                    format!("  WRONG | {}: {}", case.name, error_text(&error)),
                    false,
                );
            }
        }
    }
    let result = stream
        .set_read_timeout(Some(limit))
        .and_then(|()| stream.read(&mut [0_u8; 16]));
    let time = start.elapsed();
    let (ended, what) = match result {
        Ok(0) => (true, "the end, as if the other side had closed".to_owned()),
        Ok(count) => (false, format!("{count} bytes came through the silence")),
        // The limit above looks like one of these, but the system's own time-out came before it.
        Err(error)
            if time >= limit
                && matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
        {
            (false, "STILL OPEN at the limit".to_owned())
        }
        Err(error) => (true, error_text(&error)),
    };
    let wrote = writing.and_then(|thread| thread.join().ok().flatten());
    let wrote = wrote.map_or(String::new(), |(time, error)| {
        format!(
            "; writing failed after {:.1} s with {error}",
            time.as_secs_f64()
        )
    });
    let fine = !case.product || (ended && IN_TIME.contains(&time.as_secs()));
    let mark = match (case.product, fine) {
        (false, _) => "     ",
        (true, true) => "ok   ",
        (true, false) => "WRONG",
    };
    let since = if case.sends == Sends::Nothing {
        "the last byte came"
    } else {
        "the first byte was sent"
    };
    let line = format!(
        "  {mark} | {} | {:.1} s after {since} ({:.1} s of silence): {what}{wrote}",
        case.name,
        time.as_secs_f64(),
        silent.elapsed().as_secs_f64()
    );
    (line, fine)
}
