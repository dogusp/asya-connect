//! S3: a worker with as many channels as it may have, all of them full (docs/SSH.md section 7.3): the server
//! sends without end on each, and nobody here takes it. How much memory that is, how many descriptors, and
//! whether the session still answers.
//!
//! `serve` is the other side, in a process of its own: an SSH server, and a port whose connections are never
//! read. They stand for the local programs at the tunnels' ends, so each channel has its socket here.

use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{PrivateKey, PublicKeyOrCertificate};
use russh::server::{self, Auth};
use russh::{Channel, client};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy, simplex};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

type Failed = Box<dyn Error + Send + Sync>;

/// What waits here for each local program (7.3).
const QUEUE: usize = 256 * 1024;

struct Server;

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, russh::Error> {
        Ok(Auth::Accept)
    }

    /// `echo` says everything back; every other host sends zeros without end.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), russh::Error> {
        reply.accept().await;
        let echoes = host == "echo";
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            if echoes {
                let (mut from, mut to) = tokio::io::split(stream);
                let _ = copy(&mut from, &mut to).await;
                return;
            }
            let zeros = [0; 32 * 1024];
            while stream.write_all(&zeros).await.is_ok() {}
        });
        Ok(())
    }
}

async fn serve() -> Result<(), Failed> {
    let mut config = server::Config::default();
    // Made up, and for this computer alone.
    config.keys = vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))];
    let config = Arc::new(config);
    let ssh = TcpListener::bind(("127.0.0.1", 0)).await?;
    let programs = TcpListener::bind(("127.0.0.1", 0)).await?;
    println!(
        "{} {}",
        ssh.local_addr()?.port(),
        programs.local_addr()?.port()
    );
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((program, _)) = programs.accept().await {
            held.push(program);
        }
    });
    loop {
        let (stream, _) = ssh.accept().await?;
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(config, stream, Server).await {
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

fn status(name: &str) -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .map_or("unknown".into(), |rest| {
            rest.trim_start_matches(':').trim().to_owned()
        })
}

fn say(when: &str) -> Result<(), Failed> {
    // One of them is the folder that is read for it.
    let descriptors = std::fs::read_dir("/proc/self/fd")?.count() - 1;
    println!(
        "{when}: {descriptors} descriptors, {} now, {} at most",
        status("VmRSS"),
        status("VmHWM")
    );
    Ok(())
}

async fn hold(ssh: u16, programs: u16, channels: usize) -> Result<(), Failed> {
    let mut config = client::Config::default();
    // The product's (`crates/ssh/src/algorithms.rs`).
    config.window_size = 512 * 1024;
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = 1024;
    config.max_channels = 384;
    let stream = TcpStream::connect(("127.0.0.1", ssh)).await?;
    let mut handle = client::connect_stream(Arc::new(config), stream, Client).await?;
    if !handle.authenticate_none("someone").await?.success() {
        return Err("the server refused".into());
    }
    say("signed in")?;
    let echo = handle
        .channel_open_direct_tcpip("echo", 1, "127.0.0.1", 0)
        .await?;
    let mut echo = echo.into_stream();
    for number in 1..channels {
        let channel = handle
            .channel_open_direct_tcpip("zeros", 1, "127.0.0.1", 0)
            .await
            .map_err(|error| format!("channel {number}: {error}"))?;
        let mut program = TcpStream::connect(("127.0.0.1", programs))
            .await
            .map_err(|error| format!("the program of channel {number}: {error}"))?;
        let (mut queue, mut into_queue) = simplex(QUEUE);
        tokio::spawn(async move { copy(&mut channel.into_stream(), &mut into_queue).await });
        tokio::spawn(async move { copy(&mut queue, &mut program).await });
    }
    say("all open")?;
    // Until everything is full: nothing moves any more then.
    sleep(Duration::from_secs(20)).await;
    say("all full")?;
    let began = Instant::now();
    echo.write_all(b"still there?").await?;
    let mut answer = [0; 12];
    timeout(Duration::from_secs(10), echo.read_exact(&mut answer))
        .await
        .map_err(|_| "the session stands still")??;
    println!(
        "the session answers after {} ms",
        began.elapsed().as_millis()
    );
    Ok(())
}

// One thread, as a worker has.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Failed> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words[..] {
        ["serve"] => serve().await,
        ["hold", ssh, programs, channels] => {
            hold(ssh.parse()?, programs.parse()?, channels.parse()?).await
        }
        _ => Err("use run.sh".into()),
    }
}
