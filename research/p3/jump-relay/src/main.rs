//! S1: throughput and memory through jump hosts, built as the product builds them (docs/SSH.md section 6.1):
//! each connection is a process of its own with russh in it, and between two of them the main process copies,
//! with a stream pair at each side.
//!
//! One server on 127.0.0.1 plays every computer on the way. It works too, so the processor is shared by more
//! than in real life: the numbers compare the lengths of the way with each other, and say what is the least.

use std::collections::HashMap;
use std::error::Error;
use std::os::fd::{AsFd, OwnedFd};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKeyOrCertificate};
use russh::server::{self, Auth};
use russh::{Channel, ChannelId, ChannelMsg, client};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional_with_sizes};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::process::{Child, Command};

type Failed = Box<dyn Error + Send + Sync>;

/// What `broker::Way` copies at a time.
const BLOCK: usize = 64 * 1024;
/// How many jump hosts, in turn.
const HOPS: [usize; 4] = [0, 1, 2, 7];

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

struct Server {
    channels: HashMap<ChannelId, Channel<server::Msg>>,
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, russh::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), russh::Error> {
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    /// The command is a number: so many zeros are sent.
    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let wanted = std::str::from_utf8(command)
            .ok()
            .and_then(|text| text.parse().ok());
        let (Some(wanted), Some(channel)) = (wanted, self.channels.remove(&id)) else {
            return session.channel_failure(id);
        };
        session.channel_success(id)?;
        tokio::spawn(async move {
            let mut writer = channel.make_writer();
            let mut left: usize = wanted;
            let zeros = vec![0; BLOCK];
            while left > 0 {
                let now = left.min(BLOCK);
                if writer.write_all(&zeros[..now]).await.is_err() {
                    return;
                }
                left -= now;
            }
            let _ = channel.eof().await;
            let _ = channel.close().await;
        });
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        _: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), russh::Error> {
        // Whatever host was asked for: everybody on the way is this server.
        let Ok(mut next) = TcpStream::connect(("127.0.0.1", port as u16)).await else {
            return Ok(());
        };
        next.set_nodelay(true)?;
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = copy_bidirectional_with_sizes(&mut stream, &mut next, BLOCK, BLOCK).await;
        });
        Ok(())
    }
}

async fn serve() -> Result<(), Failed> {
    let mut config = server::Config::default();
    // Made up, and for this computer alone.
    config.keys = vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))];
    config.nodelay = true;
    let config = Arc::new(config);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!("{}", listener.local_addr()?.port());
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            let handler = Server {
                channels: HashMap::new(),
            };
            if let Ok(running) = server::run_stream(config, stream, handler).await {
                let _ = running.await;
            }
        });
    }
}

struct Client;

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        // The server of this very program.
        Ok(true)
    }
}

/// The product's numbers (`crates/ssh/src/algorithms.rs`); its algorithms are russh's first ones too.
fn config() -> Arc<client::Config> {
    let mut config = client::Config::default();
    config.window_size = 512 * 1024;
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = 1024;
    config.max_channels = 384;
    Arc::new(config)
}

/// The most memory this process had.
fn memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .map_or("not known on this system".into(), |rest| {
            rest.trim().to_owned()
        })
}

/// A session's process. Its connection is its standard input; what is opened through it is its standard
/// output.
async fn hop(connection: &str, task: &str, number: usize) -> Result<(), Failed> {
    let given = std::io::stdin().as_fd().try_clone_to_owned()?;
    let connection: Box<dyn Stream> = if connection == "tcp" {
        let stream = std::net::TcpStream::from(given);
        stream.set_nonblocking(true)?;
        Box::new(TcpStream::from_std(stream)?)
    } else {
        Box::new(unix(given)?)
    };
    let mut handle = client::connect_stream(config(), connection, Client).await?;
    if !handle.authenticate_none("someone").await?.success() {
        return Err("the server refused".into());
    }
    if task == "way" {
        let way = handle
            .channel_open_direct_tcpip("next", number as u32, "127.0.0.1", 0)
            .await?;
        let mut out = unix(std::io::stdout().as_fd().try_clone_to_owned()?)?;
        let mut way = way.into_stream();
        let _ = copy_bidirectional_with_sizes(&mut way, &mut out, BLOCK, BLOCK).await;
        eprintln!("    a hop: {}", memory());
        return Ok(());
    }
    let mut channel = handle.channel_open_session().await?;
    let began = Instant::now();
    channel.exec(true, number.to_string()).await?;
    let mut came = 0;
    while let Some(message) = channel.wait().await {
        if let ChannelMsg::Data { data } = message {
            came += data.len();
        }
    }
    let seconds = began.elapsed().as_secs_f64();
    if came != number {
        return Err(format!("{came} of {number} bytes came").into());
    }
    let speed = number as f64 / (1024.0 * 1024.0) / seconds;
    eprintln!("    the last: {speed:.0} MiB/s, {}", memory());
    Ok(())
}

fn unix(stream: OwnedFd) -> Result<UnixStream, Failed> {
    let stream = std::os::unix::net::UnixStream::from(stream);
    stream.set_nonblocking(true)?;
    Ok(UnixStream::from_std(stream)?)
}

fn child(words: [&str; 3], input: OwnedFd, output: Stdio) -> Result<Child, Failed> {
    Ok(Command::new(std::env::current_exe()?)
        .arg("hop")
        .args(words)
        .stdin(Stdio::from(input))
        .stdout(output)
        .kill_on_drop(true)
        .spawn()?)
}

/// One way through `hops` jump hosts, and a download at its end.
async fn through(hops: usize, port: u16, bytes: usize) -> Result<(), Failed> {
    let first = std::net::TcpStream::connect(("127.0.0.1", port))?;
    first.set_nodelay(true)?;
    let mut connection = ("tcp", OwnedFd::from(first));
    let mut children = Vec::new();
    for _ in 0..hops {
        let (theirs, mut from_hop) = UnixStream::pair()?;
        let (next, mut to_next) = UnixStream::pair()?;
        let (kind, input) = connection;
        let theirs = Stdio::from(OwnedFd::from(theirs.into_std()?));
        children.push(child([kind, "way", &port.to_string()], input, theirs)?);
        // What the main process does.
        tokio::spawn(async move {
            copy_bidirectional_with_sizes(&mut from_hop, &mut to_next, BLOCK, BLOCK).await
        });
        connection = ("unix", OwnedFd::from(next.into_std()?));
    }
    let (kind, input) = connection;
    let mut last = child([kind, "last", &bytes.to_string()], input, Stdio::null())?;
    let good = tokio::time::timeout(Duration::from_secs(600), last.wait()).await??;
    if !good.success() {
        return Err(format!("{hops} hops: the download failed").into());
    }
    for mut child in children {
        tokio::time::timeout(Duration::from_secs(10), child.wait()).await??;
    }
    Ok(())
}

async fn measure(mebibytes: usize) -> Result<(), Failed> {
    use tokio::io::AsyncBufReadExt as _;
    let mut server = Command::new(std::env::current_exe()?)
        .arg("serve")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let said = server.stdout.take().ok_or("the server has no output")?;
    let port = tokio::io::BufReader::new(said)
        .lines()
        .next_line()
        .await?
        .ok_or("the server said no port")?
        .parse()?;
    for hops in HOPS {
        eprintln!("{hops} jump hosts, {mebibytes} MiB:");
        through(hops, port, mebibytes * 1024 * 1024).await?;
    }
    eprintln!("the main process: {}", memory());
    Ok(())
}

// One thread, as a worker has.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failed> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words[..] {
        ["serve"] => serve().await,
        ["hop", connection, task, number] => hop(connection, task, number.parse()?).await,
        ["measure", mebibytes] => measure(mebibytes.parse()?).await,
        _ => Err("use run.sh".into()),
    }
}
