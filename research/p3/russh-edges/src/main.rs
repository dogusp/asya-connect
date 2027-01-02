//! S4: what russh's client does at the places where a server does something rare. Each question is asked once,
//! over a pipe in memory; the answer is a line. Arguments: certificates of hosts, as they are on the wire.
//!
//! Where russh's own server is too polite, the server is raw: it agrees with the client on no encryption at
//! all, which russh has and the product never offers, and then sends packets as they are written here.

use std::borrow::Cow;
use std::error::Error;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKeyOrCertificate};
use russh::server::{self, Auth};
use russh::{Channel, Preferred, cipher, compression, kex, mac};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, copy, duplex, sink, split};
use tokio::time::{sleep, timeout};

type Failed = Box<dyn Error + Send + Sync>;

/// As good as never.
const LONG: Duration = Duration::from_secs(10);

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        // The server of this very program.
        Ok(true)
    }
}

/// The product's numbers (`crates/ssh/src/algorithms.rs`).
fn config() -> client::Config {
    let mut config = client::Config::default();
    config.window_size = 512 * 1024;
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = 1024;
    config.max_channels = 384;
    config
}

// The raw server.

fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

fn packet(payload: &[u8]) -> Vec<u8> {
    let padding = 4 + (8 - (4 + 1 + payload.len() + 4) % 8) % 8;
    string(&[&[padding as u8][..], payload, &vec![0; padding]].concat())
}

fn no_encryption() -> Vec<u8> {
    let mut payload = vec![20];
    payload.extend([0; 16]);
    for names in [
        "none",
        "ssh-ed25519",
        "none",
        "none",
        "none",
        "none",
        "none",
        "none",
        "",
        "",
    ] {
        payload.extend(string(names.as_bytes()));
    }
    payload.extend([0; 5]);
    packet(&payload)
}

/// SERVICE_ACCEPT.
fn service() -> Vec<u8> {
    [&[6][..], &string(b"ssh-userauth")].concat()
}

/// A client whose server sends these packets, one each 50 ms, and then keeps the connection open and says
/// nothing.
async fn raw(packets: Vec<Vec<u8>>) -> Result<Handle<Client>, Failed> {
    let mut config = config();
    config.preferred = Preferred {
        kex: Cow::Borrowed(&[kex::NONE]),
        key: Cow::Owned(vec![Algorithm::Ed25519]),
        host_key_certificates: Cow::Owned(Vec::new()),
        cipher: Cow::Borrowed(&[cipher::NONE]),
        mac: Cow::Borrowed(&[mac::NONE]),
        compression: Cow::Borrowed(&[compression::NONE]),
    };
    let (ours, theirs) = duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut from, mut to) = split(theirs);
        tokio::spawn(async move { copy(&mut from, &mut sink()).await });
        to.write_all(b"SSH-2.0-Raw\r\n").await?;
        to.write_all(&no_encryption()).await?;
        for payload in packets {
            sleep(Duration::from_millis(50)).await;
            to.write_all(&packet(&payload)).await?;
        }
        std::future::pending::<std::io::Result<()>>().await
    });
    Ok(client::connect_stream(Arc::new(config), ours, Client).await?)
}

async fn message_60_after_a_password() -> Result<String, Failed> {
    let too_old = [
        &[60][..],
        &string(b"Your password is too old."),
        &string(b""),
    ]
    .concat();
    let mut handle = raw(vec![service(), too_old]).await?;
    let first = timeout(LONG, handle.authenticate_password("someone", "made up")).await;
    let after = timeout(LONG, handle.authenticate_password("someone", "made up")).await;
    Ok(format!(
        "the sign-in: {}; another one after it: {}",
        ended(&first),
        ended(&after)
    ))
}

async fn a_prompt_that_is_not_utf8() -> Result<String, Failed> {
    let prompt = string(b"Parola \xfe\xff: ");
    let question = [&[60][..], &[0; 12], &[0, 0, 0, 1], &prompt, &[0]].concat();
    let mut handle = raw(vec![service(), question]).await?;
    let said = timeout(
        LONG,
        handle.authenticate_keyboard_interactive_start("someone", None),
    )
    .await;
    Ok(ended(&said))
}

/// What the client says of the lists that OpenSSH 7.4 is known to send.
async fn the_lists_of_openssh_7_4() -> Result<String, Failed> {
    let mut answers = Vec::new();
    for list in [
        "rsa-sha2-256,rsa-sha2-512",
        "ssh-ed25519,ssh-rsa,ssh-dss,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
    ] {
        let extension = [
            &[7, 0, 0, 0, 1][..],
            &string(b"server-sig-algs"),
            &string(list.as_bytes()),
        ]
        .concat();
        let handle = raw(vec![extension, service()]).await?;
        let best = timeout(LONG, handle.best_supported_rsa_hash()).await;
        answers.push(format!("{list}: {}", ended(&best)));
    }
    Ok(answers.join("; "))
}

/// The server gives no window at all, and ends the channel while somebody waits to write.
async fn a_write_without_window() -> Result<String, Failed> {
    let number = 2_u32.to_be_bytes();
    let opened = [&[91][..], &number, &[0; 4], &[0; 4], &[0, 0, 128, 0]].concat();
    let mut packets = vec![service(), vec![52], opened];
    // Time for the write to begin.
    packets.extend(std::iter::repeat_n(vec![2, 0, 0, 0, 0], 20));
    packets.push([&[97][..], &number].concat());
    let mut handle = raw(packets).await?;
    if !handle.authenticate_none("someone").await?.success() {
        return Err("no sign-in".into());
    }
    let channel = timeout(LONG, handle.channel_open_session()).await??;
    let (mut read, write) = channel.split();
    let reading = tokio::spawn(async move { while read.wait().await.is_some() {} });
    let mut writer = write.make_writer();
    let wrote = timeout(LONG, writer.write_all(b"never taken")).await;
    let reading = timeout(LONG, reading).await;
    Ok(format!(
        "the write: {}; reading: {}",
        ended(&wrote),
        if reading.is_ok() {
            "ended"
        } else {
            "still waits"
        }
    ))
}

// The polite server.

struct Server;

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, russh::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        reply.accept().await;
        let handle = session.handle();
        let host = host.to_owned();
        tokio::spawn(async move {
            match host.as_str() {
                "client-ends-first" => {
                    let mut stream = channel.into_stream();
                    let mut all = Vec::new();
                    let _ = stream.read_to_end(&mut all).await;
                    let _ = stream
                        .write_all(format!("{} bytes", all.len()).as_bytes())
                        .await;
                    let _ = stream.shutdown().await;
                }
                "server-ends-first" => {
                    let _ = channel.eof().await;
                    let mut stream = channel.into_stream();
                    let mut all = Vec::new();
                    let _ = stream.read_to_end(&mut all).await;
                    println!("    the server got {} bytes after it had ended", all.len());
                }
                "small-pieces" => {
                    let id = channel.id();
                    // Each is of another kind than the one before, so that no two are joined. As many as the
                    // window lets through.
                    for _ in 0..256 * 1024 {
                        if handle.data(id, vec![b'a']).await.is_err()
                            || handle.extended_data(id, 1, vec![b'b']).await.is_err()
                        {
                            return;
                        }
                    }
                }
                _ => {
                    let mut stream = channel.into_stream();
                    let mut piece = [0; 64];
                    while let Ok(length @ 1..) = stream.read(&mut piece).await {
                        if stream.write_all(&piece[..length]).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Ok(())
    }
}

async fn polite() -> Result<Handle<Client>, Failed> {
    let (ours, theirs) = duplex(64 * 1024);
    let mut server = server::Config::default();
    // Made up, and of this program alone.
    server.keys = vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))];
    let serving = async move {
        let running = server::run_stream(Arc::new(server), theirs, Server).await?;
        running.await
    };
    tokio::spawn(serving);
    let mut handle = connect(ours).await?;
    if !handle.authenticate_none("someone").await?.success() {
        return Err("no sign-in".into());
    }
    Ok(handle)
}

async fn connect(stream: DuplexStream) -> Result<Handle<Client>, Failed> {
    Ok(client::connect_stream(Arc::new(config()), stream, Client).await?)
}

async fn opened(handle: &Handle<Client>, host: &str) -> Result<Channel<client::Msg>, Failed> {
    let opening = handle.channel_open_direct_tcpip(host, 1, "127.0.0.1", 0);
    Ok(timeout(LONG, opening).await??)
}

async fn half_closes() -> Result<String, Failed> {
    let handle = polite().await?;
    let mut stream = opened(&handle, "client-ends-first").await?.into_stream();
    stream.write_all(b"12345").await?;
    stream.shutdown().await?;
    let mut answer = String::new();
    let read = timeout(LONG, stream.read_to_string(&mut answer)).await;
    let first = format!("after our end came {answer:?} ({})", ended(&read));

    let mut stream = opened(&handle, "server-ends-first").await?.into_stream();
    let mut nothing = Vec::new();
    let read = timeout(LONG, stream.read_to_end(&mut nothing)).await;
    let wrote = timeout(LONG, async {
        stream.write_all(b"12345").await?;
        stream.shutdown().await
    })
    .await;
    // The server's line.
    sleep(Duration::from_millis(500)).await;
    Ok(format!(
        "{first}; after the server's end: reading {}, writing {}",
        ended(&read),
        ended(&wrote)
    ))
}

/// Whether one channel that nobody reads holds up another.
async fn small_pieces_that_nobody_reads() -> Result<String, Failed> {
    let handle = polite().await?;
    let mut echo = opened(&handle, "echo").await?.into_stream();
    let unread = opened(&handle, "small-pieces").await?;
    sleep(Duration::from_secs(5)).await;
    let other = timeout(LONG, async {
        echo.write_all(b"still there?").await?;
        echo.read_exact(&mut [0; 12]).await
    })
    .await;
    drop(unread);
    let after = timeout(LONG, async {
        echo.write_all(b"still there?").await?;
        echo.read_exact(&mut [0; 12]).await
    })
    .await;
    Ok(format!(
        "another channel meanwhile: {}; once it is dropped: {}",
        ended(&other),
        ended(&after)
    ))
}

/// What russh makes of a host's certificate: it is read from the wire, and given to `check_server_key`.
fn certificate(path: &Path) -> Result<String, Failed> {
    let came = std::fs::read(path)?;
    let Ok(read) = Certificate::from_bytes(&came) else {
        return Ok("russh can't read it".into());
    };
    Ok(if read.to_bytes()? == came {
        "the same bytes".into()
    } else {
        "OTHER BYTES".into()
    })
}

fn ended<T: std::fmt::Debug, E: std::fmt::Debug>(
    how: &Result<Result<T, E>, tokio::time::error::Elapsed>,
) -> String {
    match how {
        Ok(Ok(value)) => format!("ended with {value:?}"),
        Ok(Err(error)) => format!("failed with {error:?}"),
        Err(_) => format!("STILL WAITS after {} s", LONG.as_secs()),
    }
}

fn tell(what: &str, answer: Result<String, Failed>) {
    match answer {
        Ok(answer) => println!("{what}: {answer}"),
        Err(error) => println!("{what}: NOT ANSWERED, {error}"),
    }
}

// One thread, as a worker has.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    tell(
        "message 60 after a password",
        message_60_after_a_password().await,
    );
    tell(
        "a prompt that is not UTF-8",
        a_prompt_that_is_not_utf8().await,
    );
    tell("OpenSSH 7.4's lists", the_lists_of_openssh_7_4().await);
    tell("a write without window", a_write_without_window().await);
    tell("half closes", half_closes().await);
    tell(
        "small pieces nobody reads",
        small_pieces_that_nobody_reads().await,
    );
    for path in std::env::args_os().skip(1) {
        let path = Path::new(&path);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        tell(&format!("certificate {name}"), certificate(path));
    }
}
