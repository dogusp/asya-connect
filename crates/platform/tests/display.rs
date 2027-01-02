//! The user's display, against an X server of our own in this process: no X server of the computer is ever
//! connected to. It listens at a port of the loopback interface, as X servers do on Windows, so the tests
//! are the same on the three systems; the sockets of Linux and macOS have theirs in `display/socket.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use asya_connect_platform::display::{
    Display, DisplayError, DisplayStream, DisplayVariables, SetupAs, X11Access, made_up_cookie,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// The cookie of the user in these tests.
const REAL: [u8; 16] = *b"the real cookie!";
const METHOD: &[u8] = b"MIT-MAGIC-COOKIE-1";
const PROGRAM: SetupAs = SetupAs {
    big_endian: false,
    major: 11,
    minor: 0,
};
/// The major opcode of SECURITY in this server.
const OPCODE: u8 = 140;

/// How the server behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// As Xorg does.
    Sound,
    /// It has no SECURITY.
    WithoutSecurity,
    /// It has SECURITY and makes no authorization.
    Unwilling,
    /// It makes a cookie it then does not know, and lets everybody of this computer in as trusted
    /// (`xhost +local:`).
    LetsEverybodyIn,
    /// It makes a cookie it then does not know.
    Forgetful,
    /// It starts afresh when its last client goes, as Xorg does with `-reset`.
    StartsAfresh,
    /// It takes the connection and is silent.
    Silent,
    /// It is no X server.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Setup {
    order: u8,
    method: Vec<u8>,
    cookie: Vec<u8>,
    trusted: bool,
}

#[derive(Default)]
struct State {
    made: Vec<[u8; 16]>,
    setups: Vec<Setup>,
    clients: usize,
}

struct Server {
    kind: Kind,
    /// Whether a client needs a cookie at all.
    asks_for_a_cookie: bool,
    state: Mutex<State>,
}

/// An X server, and the folder of a user's files.
struct Fixture {
    server: Arc<Server>,
    variables: DisplayVariables,
    folder: tempfile::TempDir,
}

impl Fixture {
    async fn start(kind: Kind) -> Self {
        Self::start_as(kind, true).await
    }

    async fn start_as(kind: Kind, asks_for_a_cookie: bool) -> Self {
        // A port of the system's choice is above 6000, and so belongs to some display.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let number = listener.local_addr().unwrap().port() - 6000;
        let server = Arc::new(Server {
            kind,
            asks_for_a_cookie,
            state: Mutex::default(),
        });
        let accepting = Arc::clone(&server);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let server = Arc::clone(&accepting);
                tokio::spawn(async move {
                    let _ = server.serve(stream).await;
                });
            }
        });

        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("cookies");
        std::fs::write(&file, cookie_file(number, &REAL)).unwrap();
        Self {
            server,
            variables: DisplayVariables {
                display: Some(format!("127.0.0.1:{number}.0").into()),
                xauthority: Some(file.into_os_string()),
                home: None,
            },
            folder,
        }
    }

    async fn find(&self) -> Result<Display, DisplayError> {
        Display::find(&self.variables).await
    }

    fn setups(&self) -> Vec<Setup> {
        self.server.state.lock().unwrap().setups.clone()
    }
}

/// A `.Xauthority` with one entry, for the loopback address.
fn cookie_file(number: u16, cookie: &[u8]) -> Vec<u8> {
    let number = number.to_string();
    let mut out = vec![0, 0];
    for field in [&[127, 0, 0, 1][..], number.as_bytes(), METHOD, cookie] {
        out.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

impl Server {
    async fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
        if self.kind == Kind::Silent {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        let mut head = [0; 12];
        stream.read_exact(&mut head).await?;
        let big_endian = head[0] == b'B';
        let number = |at: usize| {
            let bytes = [head[at], head[at + 1]];
            usize::from(if big_endian {
                u16::from_be_bytes(bytes)
            } else {
                u16::from_le_bytes(bytes)
            })
        };
        let (method_length, data_length) = (number(6), number(8));
        let mut names =
            vec![0; method_length.next_multiple_of(4) + data_length.next_multiple_of(4)];
        stream.read_exact(&mut names).await?;
        let method = names[..method_length].to_vec();
        let cookie = names[method_length.next_multiple_of(4)..][..data_length].to_vec();

        if self.kind == Kind::Other {
            return stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
        let trusted = {
            let mut state = self.state.lock().unwrap();
            let known = state.made.iter().any(|made| made.as_slice() == cookie)
                && !matches!(self.kind, Kind::LetsEverybodyIn | Kind::Forgetful);
            let trusted = if known {
                Some(false)
            } else if cookie == REAL
                || !self.asks_for_a_cookie
                || self.kind == Kind::LetsEverybodyIn
            {
                Some(true)
            } else {
                None
            };
            if let Some(trusted) = trusted {
                state.setups.push(Setup {
                    order: head[0],
                    method,
                    cookie,
                    trusted,
                });
                state.clients += 1;
            }
            trusted
        };
        let words = |number: u16| {
            if big_endian {
                number.to_be_bytes()
            } else {
                number.to_le_bytes()
            }
        };
        let Some(trusted) = trusted else {
            let reason = b"No protocol specified\n\0\0";
            let mut out = vec![0, 22];
            out.extend_from_slice(&words(11));
            out.extend_from_slice(&words(0));
            out.extend_from_slice(&words(6));
            out.extend_from_slice(reason);
            return stream.write_all(&out).await;
        };
        let mut out = vec![1, 0];
        out.extend_from_slice(&words(11));
        out.extend_from_slice(&words(0));
        out.extend_from_slice(&words(2));
        out.extend_from_slice(b"screens.");
        stream.write_all(&out).await?;
        let result = self.answer(&mut stream, trusted).await;
        let mut state = self.state.lock().unwrap();
        state.clients -= 1;
        if state.clients == 0 && self.kind == Kind::StartsAfresh {
            state.made.clear();
        }
        result
    }

    /// Answers the requests of a client that writes numbers as this computer does.
    async fn answer(&self, stream: &mut TcpStream, trusted: bool) -> std::io::Result<()> {
        for sequence in 1_u16.. {
            let mut head = [0; 4];
            stream.read_exact(&mut head).await?;
            let length = usize::from(u16::from_ne_bytes([head[2], head[3]])) * 4;
            let mut body = vec![0; length - 4];
            stream.read_exact(&mut body).await?;
            let mut reply = vec![1, 0];
            reply.extend_from_slice(&sequence.to_ne_bytes());
            reply.extend_from_slice(&[0; 28]);
            match (head[0], head[1]) {
                (98, _) => {
                    assert_eq!(
                        body,
                        [&8_u16.to_ne_bytes()[..], &[0; 2], b"SECURITY"].concat()
                    );
                    if trusted && self.kind != Kind::WithoutSecurity {
                        reply[8..10].copy_from_slice(&[1, OPCODE]);
                    }
                }
                (OPCODE, 0) if trusted => reply[8..10].copy_from_slice(&1_u16.to_ne_bytes()),
                (OPCODE, 1) if trusted && self.kind != Kind::Unwilling => {
                    // The mask stands before the method's name (`securproto.h`): timeout and trust level.
                    assert_eq!(body[4..8], 3_u32.to_ne_bytes());
                    assert_eq!(&body[8..26], METHOD);
                    assert_eq!(body[32..36], 1_u32.to_ne_bytes());
                    let made = made_up_cookie().unwrap();
                    self.state.lock().unwrap().made.push(made);
                    reply[4..8].copy_from_slice(&4_u32.to_ne_bytes());
                    reply[12..14].copy_from_slice(&16_u16.to_ne_bytes());
                    reply.extend_from_slice(&made);
                }
                _ => reply[0] = 0,
            }
            stream.write_all(&reply).await?;
        }
        Ok(())
    }
}

/// Reads the answer to the setup as the program does, and asks whether SECURITY is there.
async fn is_untrusted(stream: &mut DisplayStream) -> bool {
    // In pieces, as a reader with a small buffer gets it.
    let mut answer = [0; 16];
    for piece in answer.chunks_mut(5) {
        stream.read_exact(piece).await.unwrap();
    }
    assert_eq!(answer, *b"\x01\0\x0b\0\0\0\x02\0screens.");
    let mut request = vec![98, 0];
    request.extend_from_slice(&4_u16.to_ne_bytes());
    request.extend_from_slice(&8_u16.to_ne_bytes());
    request.extend_from_slice(b"\0\0SECURITY");
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 32];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 1);
    reply[8] == 0
}

#[tokio::test]
async fn an_untrusted_program_gets_a_cookie_of_its_own() {
    let fixture = Fixture::start(Kind::Sound).await;
    let display = fixture.find().await.unwrap();
    assert!(display.tells_untrusted_apart());
    for _ in 0..2 {
        let mut stream = display.open(X11Access::Untrusted, PROGRAM).await.unwrap();
        assert!(is_untrusted(&mut stream).await);
        assert!(!format!("{stream:?} {display:?}").contains("116, 104, 101"));
    }
    let setups = fixture.setups();
    // To find it: the user and the proof. For each program: the user, the program, the proof.
    let trusted: Vec<bool> = setups.iter().map(|setup| setup.trusted).collect();
    assert_eq!(
        trusted,
        [true, false, true, false, false, true, false, false]
    );
    for setup in &setups {
        assert_eq!(setup.method, METHOD);
        assert_eq!(setup.cookie == REAL, setup.trusted);
    }
    // One authorization for each connection.
    assert_eq!(setups[3].cookie, setups[4].cookie);
    assert_ne!(setups[3].cookie, setups[6].cookie);
}

/// It would forget the cookie between two connections if nobody stayed.
#[tokio::test]
async fn the_server_always_has_a_client_while_the_cookie_is_needed() {
    let fixture = Fixture::start(Kind::StartsAfresh).await;
    let display = fixture.find().await.unwrap();
    assert!(display.tells_untrusted_apart());
    let mut stream = display.open(X11Access::Untrusted, PROGRAM).await.unwrap();
    assert!(is_untrusted(&mut stream).await);
}

#[tokio::test]
async fn full_access_uses_the_users_cookie_and_asks_for_no_other() {
    let fixture = Fixture::start(Kind::Sound).await;
    let display = fixture.find().await.unwrap();
    let before = fixture.setups().len();
    let mut stream = display.open(X11Access::Full, PROGRAM).await.unwrap();
    assert!(!is_untrusted(&mut stream).await);
    let setups = fixture.setups();
    assert_eq!(setups.len(), before + 1);
    assert_eq!(setups[before].cookie, REAL);
    assert_eq!(fixture.server.state.lock().unwrap().made.len(), 1);
}

/// Nothing leads from "can't" to "then with everything": the program gets no connection.
#[tokio::test]
async fn where_untrusted_programs_cannot_be_told_apart_there_is_no_connection() {
    for kind in [
        Kind::WithoutSecurity,
        Kind::Unwilling,
        Kind::LetsEverybodyIn,
        Kind::Forgetful,
    ] {
        let fixture = Fixture::start(kind).await;
        let display = fixture.find().await.unwrap();
        assert!(!display.tells_untrusted_apart(), "{kind:?}");
        let error = display
            .open(X11Access::Untrusted, PROGRAM)
            .await
            .unwrap_err();
        match kind {
            // The program's own connection is refused first.
            Kind::Forgetful => assert!(matches!(error, DisplayError::Refused { .. })),
            _ => assert!(
                matches!(error, DisplayError::CannotTellApart),
                "{kind:?}: {error:?}"
            ),
        }
        // Full access is another question, and has another answer.
        let mut stream = display.open(X11Access::Full, PROGRAM).await.unwrap();
        let hidden = is_untrusted(&mut stream).await;
        assert_eq!(hidden, kind == Kind::WithoutSecurity, "{kind:?}");
    }
}

#[tokio::test]
async fn the_connection_is_set_up_in_the_programs_byte_order() {
    let fixture = Fixture::start(Kind::Sound).await;
    let display = fixture.find().await.unwrap();
    let big = SetupAs {
        big_endian: true,
        ..PROGRAM
    };
    let mut stream = display.open(X11Access::Untrusted, big).await.unwrap();
    let mut answer = [0; 16];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, *b"\x01\0\0\x0b\0\0\0\x02screens.");
    let orders: Vec<u8> = fixture.setups()[2..].iter().map(|s| s.order).collect();
    let ours = if cfg!(target_endian = "big") {
        b'B'
    } else {
        b'l'
    };
    assert_eq!(orders, [ours, b'B', ours]);
}

/// The server's words are for the user, and say nothing of the cookie.
#[tokio::test]
async fn a_wrong_cookie_is_refused_in_the_servers_words() {
    let fixture = Fixture::start(Kind::Sound).await;
    let file = fixture.folder.path().join("cookies");
    let mut wrong = std::fs::read(&file).unwrap();
    *wrong.last_mut().unwrap() ^= 1;
    std::fs::write(&file, wrong).unwrap();
    let error = fixture.find().await.unwrap_err();
    let DisplayError::Refused { reason } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(reason, "No protocol specified");
    assert_eq!(
        error.to_string(),
        "the X server refused: No protocol specified"
    );
}

/// A desktop may write a new cookie while we run.
#[tokio::test]
async fn the_users_cookie_is_read_for_each_connection() {
    let fixture = Fixture::start(Kind::Sound).await;
    let display = fixture.find().await.unwrap();
    std::fs::remove_file(fixture.folder.path().join("cookies")).unwrap();
    let result = display.open(X11Access::Full, PROGRAM).await;
    assert!(matches!(result, Err(DisplayError::Refused { .. })));
}

/// Many X servers of Windows ask for none.
#[tokio::test]
async fn a_server_without_cookies_is_reached_without_one() {
    let mut fixture = Fixture::start_as(Kind::WithoutSecurity, false).await;
    fixture.variables.xauthority = None;
    let display = fixture.find().await.unwrap();
    let mut stream = display.open(X11Access::Full, PROGRAM).await.unwrap();
    is_untrusted(&mut stream).await;
    assert!(fixture.setups().iter().all(|s| s.cookie.is_empty()));
    assert!(fixture.setups().iter().all(|s| s.method.is_empty()));
}

/// Any user of this computer may listen at a port, so a cookie that is not for this display is kept back.
#[tokio::test]
async fn a_cookie_for_every_display_is_not_sent_to_a_port() {
    let fixture = Fixture::start_as(Kind::WithoutSecurity, false).await;
    // `FamilyWild`, no address, no number.
    let mut entry = vec![0xff, 0xff, 0, 0, 0, 0];
    for field in [METHOD, &REAL] {
        entry.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        entry.extend_from_slice(field);
    }
    std::fs::write(fixture.folder.path().join("cookies"), entry).unwrap();
    let display = fixture.find().await.unwrap();
    let mut stream = display.open(X11Access::Full, PROGRAM).await.unwrap();
    is_untrusted(&mut stream).await;
    let setups = fixture.setups();
    assert_eq!(setups.len(), 2);
    assert!(setups.iter().all(|setup| setup.cookie.is_empty()));
}

#[tokio::test]
async fn a_cookie_file_that_cannot_be_read_is_said() {
    let mut fixture = Fixture::start(Kind::Sound).await;
    let folder = fixture.folder.path().as_os_str().to_owned();
    fixture.variables.xauthority = Some(folder);
    let error = fixture.find().await.unwrap_err();
    assert!(matches!(error, DisplayError::CookieFile(_)), "{error:?}");
}

#[tokio::test]
async fn what_is_no_x_server_is_said() {
    let fixture = Fixture::start(Kind::Other).await;
    let error = fixture.find().await.unwrap_err();
    assert!(matches!(error, DisplayError::Malformed), "{error:?}");

    // Nobody listens at a port that was given back.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let number = listener.local_addr().unwrap().port() - 6000;
    drop(listener);
    let variables = DisplayVariables {
        display: Some(format!("127.0.0.1:{number}").into()),
        ..DisplayVariables::default()
    };
    let error = Display::find(&variables).await.unwrap_err();
    assert!(matches!(error, DisplayError::NoServer), "{error:?}");

    for bad in ["nonsense", ":0.x", "host::0"] {
        let variables = DisplayVariables {
            display: Some(bad.into()),
            ..DisplayVariables::default()
        };
        let error = Display::find(&variables).await.unwrap_err();
        assert!(matches!(error, DisplayError::BadAddress), "{bad}");
    }
}

/// On Windows and macOS a display is looked for where the X servers there are; the test would reach the
/// user's.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn without_the_variable_there_is_no_display() {
    for display in [None, Some("".into())] {
        let variables = DisplayVariables {
            display,
            ..DisplayVariables::default()
        };
        let error = Display::find(&variables).await.unwrap_err();
        assert!(matches!(
            error,
            DisplayError::NoDisplay | DisplayError::NotInThisPackage
        ));
    }
}

/// The clock stands still but for what is waited for, so this takes no time.
#[tokio::test(start_paused = true)]
async fn a_silent_server_is_not_waited_for() {
    let fixture = Fixture::start(Kind::Silent).await;
    let error = fixture.find().await.unwrap_err();
    assert!(matches!(error, DisplayError::TimedOut), "{error:?}");
}

#[test]
fn a_made_up_cookie_is_another_one_each_time() {
    let one = made_up_cookie().unwrap();
    assert_ne!(one, made_up_cookie().unwrap());
    assert_ne!(one, [0; 16]);
}

#[test]
fn what_is_written_for_logs_names_no_path() {
    let variables = DisplayVariables {
        display: Some(":0".into()),
        xauthority: Some("/run/user/1000/somebody".into()),
        home: Some(PathBuf::from("/home/somebody")),
    };
    assert!(!format!("{variables:?}").contains("somebody"));
}
