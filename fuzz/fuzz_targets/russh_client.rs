//! russh's client, set up as `crates/ssh` sets it up, against a server written by the fuzzer. Never a panic,
//! and never a wait that goes on after the server has gone.
//!
//! The first byte chooses. Odd: the rest are the server's bytes from its first line on, so they meet the
//! algorithms the product offers, and there must be no connection, as no signature in them can hold.
//! Even: the fake server and the client first agree on no encryption at all (russh has it, the product never
//! offers it). Then the rest are packets, each after its length in two bytes, which the client reads as
//! everything that comes encrypted from a real server: while it signs in in three ways, opens a terminal and
//! asks for a remote tunnel, and when keys are exchanged anew. Between two packets the client has time to
//! answer; the clock is tokio's paused one, so that takes none.
//!
//! Only russh's own interface is used. Our handler around it (`crates/ssh/src/connection.rs`) does the same as
//! the one here at the places that matter to russh: it refuses what nobody asked for and reads each channel in
//! a task of its own.

#![no_main]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use russh::client::{
    self, ChannelOpenHandle, Config, GexParams, Handle, Handler, KeyboardInteractiveAuthResponse,
    Msg, Session,
};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelReadHalf, Limits, Preferred, SshId, cipher, compression, kex, mac};
use tokio::io::{AsyncWriteExt, duplex, sink, split};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

/// Longer than any script: each packet takes a second, and the longest input is 1 MiB.
const FOR_EVER: Duration = Duration::from_secs(300 * 24 * 60 * 60);
const BETWEEN: Duration = Duration::from_secs(1);

const WINDOW: u32 = 512 * 1024;

/// The product's lists (docs/SSH.md section 2.1).
const KEX: [kex::Name; 13] = [
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G16_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const CIPHERS: [cipher::Name; 3] = [
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_256_CTR,
];
const MACS: [mac::Name; 2] = [mac::HMAC_SHA512_ETM, mac::HMAC_SHA256];
const HOST_KEYS: [Algorithm; 5] = [
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::MlDsa44Ed25519,
    Algorithm::Rsa { hash: None },
];

/// `clear`: no encryption is taken too, and first.
fn config(clear: bool) -> Config {
    let mut kex = KEX.to_vec();
    let mut cipher = CIPHERS.to_vec();
    let mut mac = MACS.to_vec();
    if clear {
        kex.insert(0, kex::NONE);
        cipher.insert(0, cipher::NONE);
        mac.insert(0, mac::NONE);
    }
    let mut config = Config::default();
    config.client_id = SshId::Standard(Cow::Borrowed("SSH-2.0-AsyaConnect"));
    config.limits = Limits::new(1 << 30, 1 << 30, Duration::from_secs(3600));
    config.window_size = WINDOW;
    config.maximum_packet_size = 32 * 1024;
    config.channel_buffer_size = 1024;
    config.max_channels = 384;
    config.preferred = Preferred {
        kex: Cow::Owned(kex),
        key: Cow::Owned(HOST_KEYS.to_vec()),
        host_key_certificates: Cow::Owned(HOST_KEYS.to_vec()),
        cipher: Cow::Owned(cipher),
        mac: Cow::Owned(mac),
        compression: Cow::Borrowed(&[compression::NONE]),
    };
    config.inactivity_timeout = None;
    config.keepalive_interval = None;
    config.gex = GexParams::new(2048, 3072, 8192).expect("the product's bounds");
    config
}

/// The tasks that read channels.
type Readers = Arc<Mutex<Vec<JoinHandle<()>>>>;

fn read_on(readers: &Readers, mut channel: ChannelReadHalf) {
    let task = tokio::spawn(async move { while channel.wait().await.is_some() {} });
    readers.lock().expect("no reader panics").push(task);
}

struct Client {
    readers: Readers,
}

impl Client {
    async fn take(&self, channel: Channel<Msg>, reply: ChannelOpenHandle) {
        reply.accept().await;
        read_on(&self.readers, channel.split().0);
    }
}

// What is not here russh refuses by itself.
impl Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        // Only after a signature that holds.
        panic!("the fuzzer signed with a host key")
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.take(channel, reply).await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.take(channel, reply).await;
        Ok(())
    }
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let length = u32::try_from(bytes.len()).expect("short");
    [&length.to_be_bytes()[..], bytes].concat()
}

/// A packet without encryption (RFC 4253 section 6): whole blocks of 8 bytes, at least 4 of them padding.
fn packet(payload: &[u8]) -> Vec<u8> {
    let padding = 4 + (8 - (4 + 1 + payload.len() + 4) % 8) % 8;
    let padded = [
        &[u8::try_from(padding).expect("at most 11")][..],
        payload,
        &vec![0; padding],
    ];
    string(&padded.concat())
}

/// What the fake server offers: nothing that is encrypted.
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

/// The packets of the script; the last one may be cut short.
fn packets(mut script: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    while let Some((length, rest)) = script.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes(*length)).min(rest.len());
        let (payload, rest) = rest.split_at(length);
        packets.push(packet(payload));
        script = rest;
    }
    packets
}

/// Signs in with one way after the other, until one is enough.
async fn sign_in(handle: &mut Handle<Client>) -> Result<bool, russh::Error> {
    if handle.authenticate_none("someone").await?.success()
        || handle
            .authenticate_password("someone", "made up")
            .await?
            .success()
    {
        return Ok(true);
    }
    let mut said = handle
        .authenticate_keyboard_interactive_start("someone", None)
        .await?;
    loop {
        said = match said {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| "made up".to_owned()).collect();
                handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?
            }
        };
    }
}

async fn use_it(handle: &mut Handle<Client>, readers: &Readers) -> Result<(), russh::Error> {
    if !sign_in(handle).await? {
        return Ok(());
    }
    let (read, write) = handle.channel_open_session().await?.split();
    read_on(readers, read);
    write
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await?;
    write.request_shell(true).await?;
    // A write waits for the server's window, and it is not measured yet whether russh ends that with the channel
    // (research/p3/russh-edges). The product has an end of its own for it, and here it is a limit.
    let _ = timeout(BETWEEN, write.data_bytes(&b"exit\n"[..])).await;
    handle.tcpip_forward("", 0).await?;
    write.close().await
}

async fn run(clear: bool, script: &[u8]) {
    let (ours, theirs) = duplex(64 * 1024);
    let (mut from_client, mut to_client) = split(theirs);
    tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut sink()).await });
    let sends = if clear {
        let hello = [&b"SSH-2.0-Fuzz\r\n"[..], &no_encryption()].concat();
        [vec![hello], packets(script)].concat()
    } else {
        vec![script.to_vec()]
    };
    tokio::spawn(async move {
        for bytes in sends {
            // An error is a client that has gone.
            if to_client.write_all(&bytes).await.is_err() {
                return;
            }
            sleep(BETWEEN).await;
        }
        let _ = to_client.shutdown().await;
    });

    let readers = Readers::default();
    let handler = Client {
        readers: Arc::clone(&readers),
    };
    let connecting = client::connect_stream(Arc::new(config(clear)), ours, handler);
    let connected = timeout(FOR_EVER, connecting)
        .await
        .expect("connecting ends with the server");
    let Ok(mut handle) = connected else {
        return;
    };
    assert!(clear, "a connection that nobody signed");
    // How it ends is the server's affair.
    let _ = timeout(FOR_EVER, use_it(&mut handle, &readers))
        .await
        .expect("nothing waits for a server that has gone");
    let _ = timeout(FOR_EVER, handle)
        .await
        .expect("the connection ends with the server");
    let tasks = std::mem::take(&mut *readers.lock().expect("no reader panics"));
    for task in tasks {
        timeout(FOR_EVER, task)
            .await
            .expect("a channel ends with its connection")
            .expect("reading does not panic");
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Some((first, script)) = bytes.split_first() else {
        return;
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime")
        .block_on(run(first & 1 == 0, script));
});
