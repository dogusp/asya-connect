//! The whole client against a server of russh's own, over pipes in memory, with a clock that jumps to what
//! comes next. The keys are made while the tests run.

#![allow(clippy::unwrap_used, clippy::panic)]

mod channels;
mod connections;

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use asya_connect_ipc::{
    BoundedString, BoundedVec, OutgoingSecret, ReceivedExtra, ReceivedSecret, SocketId,
};
use asya_connect_ssh_wire::{
    Attempt, Binding, Connect, KeepAlive, KeyBlob, Lost, Method, SignatureBlob, SshCommand,
    SshEvent, Step, Tried,
};
use russh::keys::signature::Signer;
use russh::keys::ssh_key::Signature;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Certificate, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, Pty};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::{Gone, Link, Streams, run_on};

/// Longer than every limit of the client's.
const TOO_LONG: Duration = Duration::from_secs(1000);

const USER: &str = "someone";
const PASSWORD: &str = "correct horse";

/// A new key each time.
fn new_key() -> PrivateKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

fn public(key: &PrivateKey) -> KeyBlob {
    KeyBlob::new(key.public_key().to_bytes().unwrap()).unwrap()
}

fn blob(signature: Signature) -> SignatureBlob {
    SignatureBlob::new(Vec::<u8>::try_from(signature).unwrap()).unwrap()
}

/// What the server of a test is like.
#[derive(Clone)]
struct Plan {
    /// Another one than before, if it is changed between two connections.
    host_key: PrivateKey,
    /// The public keys that are taken are not asked for a signature but refused.
    refuses_keys: bool,
    /// A right password is not enough.
    wants_more: bool,
    refuses_pty: bool,
    banner: Option<String>,
}

impl Plan {
    fn new() -> Self {
        Self {
            host_key: new_key(),
            refuses_keys: false,
            wants_more: false,
            refuses_pty: false,
            banner: None,
        }
    }
}

/// The server's side of one connection. It writes down what it is asked.
struct Fake {
    plan: Plan,
    heard: mpsc::UnboundedSender<String>,
}

impl Fake {
    fn hear(&self, what: impl Into<String>) {
        let _ = self.heard.send(what.into());
    }
}

impl server::Handler for Fake {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, russh::Error> {
        self.hear(format!("none {user}"));
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, russh::Error> {
        self.hear(format!("password {user}"));
        Ok(match password == PASSWORD {
            true if self.plan.wants_more => Auth::Reject {
                proceed_with_methods: Some([MethodKind::KeyboardInteractive].as_slice().into()),
                partial_success: true,
            },
            true => Auth::Accept,
            false => Auth::Reject {
                proceed_with_methods: Some(
                    [
                        MethodKind::Password,
                        MethodKind::PublicKey,
                        MethodKind::KeyboardInteractive,
                    ]
                    .as_slice()
                    .into(),
                ),
                partial_success: false,
            },
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, russh::Error> {
        self.hear(format!("offered {user} {}", offer.algorithm.as_str()));
        Ok(if self.plan.refuses_keys {
            Auth::reject()
        } else {
            Auth::Accept
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        // russh has checked the signature by now.
        self.hear(format!("signed {user} {}", key.algorithm.as_str()));
        Ok(Auth::Accept)
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, russh::Error> {
        self.hear(format!("certificate {user} {}", certificate.key_id()));
        Ok(Auth::Accept)
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        let Some(response) = response else {
            self.hear(format!("questions {user}"));
            return Ok(Auth::Partial {
                name: Cow::Borrowed("Made up"),
                instructions: Cow::Borrowed("Two questions."),
                prompts: Cow::Borrowed(&[
                    (Cow::Borrowed("Code: "), false),
                    (Cow::Borrowed("Colour: "), true),
                ]),
            });
        };
        let answers: Vec<Vec<u8>> = response.map(|answer| answer.to_vec()).collect();
        Ok(if answers == [b"123456".to_vec(), b"green".to_vec()] {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn authentication_banner(&mut self) -> Result<Option<String>, russh::Error> {
        Ok(self.plan.banner.clone())
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        from: &str,
        from_port: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear(format!("way {host}:{port} from {from}:{from_port}"));
        if host == "refuses.example" {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        reply.accept().await;
        // The next hop: it says everything back, and something more after the other side's end.
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let mut piece = [0; 1024];
            loop {
                match stream.read(&mut piece).await {
                    Ok(0) => break,
                    Ok(len) => stream.write_all(&piece[..len]).await.unwrap(),
                    Err(_) => return,
                }
            }
            stream.write_all(b"after the end").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        columns: u32,
        rows: u32,
        width: u32,
        height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear(format!(
            "pty {term} {columns}x{rows} {width}x{height} {}",
            modes.contains(&(Pty::IUTF8, 1))
        ));
        if self.plan.refuses_pty {
            session.channel_failure(channel)
        } else {
            session.channel_success(channel)
        }
    }

    async fn env_request(
        &mut self,
        _: ChannelId,
        name: &str,
        value: &str,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear(format!("env {name}={value}"));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear("shell");
        session.channel_success(channel)?;
        session.data(channel, b"welcome\r\n".as_slice())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear(format!("exec {}", String::from_utf8_lossy(command)));
        session.channel_success(channel)
    }

    async fn window_change_request(
        &mut self,
        _: ChannelId,
        columns: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &mut Session,
    ) -> Result<(), russh::Error> {
        self.hear(format!("size {columns}x{rows}"));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        // Ways have a task of their own.
        if data == b"exit" {
            session.data(channel, b"goodbye\r\n".as_slice())?;
            session.exit_status_request(channel, 3)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else if data.starts_with(b"say ") {
            session.data(channel, data.to_vec())?;
        }
        Ok(())
    }
}

/// A server, what it heard, and the wire to it.
struct Server {
    heard: mpsc::UnboundedReceiver<String>,
    handle: server::Handle,
    /// Nothing passes while it is true.
    frozen: watch::Sender<bool>,
    wire: tokio::task::JoinHandle<()>,
}

impl Server {
    /// Everything it was asked until now.
    fn all_heard(&mut self) -> Vec<String> {
        std::iter::from_fn(|| self.heard.try_recv().ok()).collect()
    }

    async fn hears(&mut self, what: &str) {
        loop {
            let heard = timeout(TOO_LONG, self.heard.recv()).await;
            match heard.unwrap_or_else(|_| panic!("the server never heard {what:?}")) {
                Some(heard) if heard == what => return,
                Some(_) => {}
                None => panic!("the server is gone and never heard {what:?}"),
            }
        }
    }
}

/// Passes bytes on, unless frozen.
async fn wire(near: DuplexStream, far: DuplexStream, frozen: watch::Receiver<bool>) {
    async fn one_way(
        mut from: impl AsyncReadExt + Unpin,
        mut to: impl AsyncWriteExt + Unpin,
        mut frozen: watch::Receiver<bool>,
    ) {
        let mut piece = vec![0; 16 * 1024];
        while let Ok(len @ 1..) = from.read(&mut piece).await {
            if frozen.wait_for(|frozen| !*frozen).await.is_err()
                || to.write_all(&piece[..len]).await.is_err()
            {
                return;
            }
        }
    }
    let (near_out, near_in) = tokio::io::split(near);
    let (far_out, far_in) = tokio::io::split(far);
    tokio::select! {
        () = one_way(near_out, far_in, frozen.clone()) => {}
        () = one_way(far_out, near_in, frozen) => {}
    }
}

/// The main process of a test.
struct Main {
    commands: mpsc::Sender<(SshCommand, ReceivedExtra)>,
    events: mpsc::UnboundedReceiver<SshEvent>,
    streams: Streams<DuplexStream>,
    /// Everything that was said, in order.
    said: Vec<SshEvent>,
}

struct ToTest(mpsc::UnboundedSender<SshEvent>);

impl Link for ToTest {
    async fn send(&self, event: SshEvent) -> Result<(), Gone> {
        // What the main process could not get is a fault.
        event.encode().unwrap();
        self.0.send(event).map_err(|_| Gone)
    }
}

impl Main {
    fn start() -> Self {
        let (commands, taken) = mpsc::channel(64);
        let (say, events) = mpsc::unbounded_channel();
        let streams = Streams::new();
        tokio::spawn(run_on(ToTest(say), taken, streams.clone()));
        Self {
            commands,
            events,
            streams,
            said: Vec::new(),
        }
    }

    async fn send(&self, command: SshCommand) {
        self.send_with(command, ReceivedExtra::Nothing).await;
    }

    async fn send_with(&self, command: SshCommand, extra: ReceivedExtra) {
        // As the worker does.
        command.check_companion(extra.carries()).unwrap();
        self.commands.send((command, extra)).await.unwrap();
    }

    /// The first event from now on that `is` gives something for.
    async fn next<T>(&mut self, mut is: impl FnMut(&SshEvent) -> Option<T>) -> T {
        loop {
            let Ok(Some(event)) = timeout(TOO_LONG, self.events.recv()).await else {
                panic!("it never came; said was {:?}", self.said);
            };
            let found = is(&event);
            self.said.push(event);
            if let Some(found) = found {
                return found;
            }
        }
    }

    async fn lost(&mut self, attempt: Attempt) -> Lost {
        self.next(|event| match event {
            SshEvent::Lost { attempt: of, why } if *of == attempt => Some(why.clone()),
            _ => None,
        })
        .await
    }

    async fn tried(&mut self, step: Step) -> Tried {
        self.next(|event| match event {
            SshEvent::Tried {
                step: of, outcome, ..
            } if *of == step => Some(*outcome),
            _ => None,
        })
        .await
    }

    /// Gives `stream` and has SSH begin on it.
    async fn connect_over(&self, attempt: Attempt, stream: DuplexStream) {
        let id = SocketId(1000 + attempt);
        self.streams.put(id, stream).unwrap();
        let connect = Connect {
            attempt,
            stream: id,
            host_keys: BoundedVec::new(vec![BoundedString::new("ssh-ed25519").unwrap()]).unwrap(),
            certificates: BoundedVec::default(),
            keep_alive: Some(KeepAlive {
                every_seconds: 30,
                missed: 3,
            }),
            handshake_seconds: 15,
        };
        self.send(SshCommand::Connect(connect)).await;
    }

    /// A server as `plan` says, and SSH to it up to its host key.
    async fn meet(&mut self, attempt: Attempt, plan: &Plan) -> Server {
        let (client, near) = duplex(64 * 1024);
        let (far, end) = duplex(64 * 1024);
        let (frozen, is_frozen) = watch::channel(false);
        let wire = tokio::spawn(wire(near, far, is_frozen));
        let mut config = server::Config::default();
        config.keys = vec![plan.host_key.clone()];
        config.inactivity_timeout = None;
        let (hear, heard) = mpsc::unbounded_channel();
        let fake = Fake {
            plan: plan.clone(),
            heard: hear,
        };
        self.connect_over(attempt, client).await;
        let session = server::run_stream(Arc::new(config), end, fake)
            .await
            .unwrap();
        let handle = session.handle();
        let presented = self
            .next(|event| match event {
                SshEvent::HostKey { presented, .. } => Some(presented.clone()),
                _ => None,
            })
            .await;
        assert_eq!(presented, public(&plan.host_key));
        Server {
            heard,
            handle,
            frozen,
            wire,
        }
    }

    /// Accepts the host key; gives the proof that came with the keys.
    async fn accept(&mut self, attempt: Attempt) -> Binding {
        self.send(SshCommand::HostKey {
            attempt,
            accepted: true,
        })
        .await;
        self.next(|event| match event {
            SshEvent::Secured { binding, .. } => Some(binding.clone()),
            _ => None,
        })
        .await
    }

    async fn sign_in(&self, attempt: Attempt, step: Step, method: Method, secret: Option<&str>) {
        let extra = secret.map_or(ReceivedExtra::Nothing, beside);
        let command = SshCommand::SignIn {
            attempt,
            step,
            user: BoundedString::new(USER).unwrap(),
            method,
        };
        self.send_with(command, extra).await;
    }

    /// Everything up to the sign-in with the password.
    async fn signed_in(&mut self, attempt: Attempt, plan: &Plan) -> Server {
        let server = self.meet(attempt, plan).await;
        self.accept(attempt).await;
        self.sign_in(attempt, 1, Method::Password, Some(PASSWORD))
            .await;
        assert_eq!(self.tried(1).await, Tried::SignedIn);
        server
    }
}

/// A secret, as it comes beside a message.
fn beside(secret: &str) -> ReceivedExtra {
    let sent = OutgoingSecret::holding(secret.as_bytes()).unwrap();
    let handle = sent.handle().unwrap();
    ReceivedExtra::Secret(ReceivedSecret::receive(handle, secret.len()).unwrap())
}

/// Signs as the main process does: over bytes it puts together itself (RFC 4252 section 7).
fn sign(key: &PrivateKey, session_id: &[u8], algorithm: &str, public: &[u8]) -> SignatureBlob {
    let mut bytes = Vec::new();
    let put = |bytes: &mut Vec<u8>, part: &[u8]| {
        bytes.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(part);
    };
    put(&mut bytes, session_id);
    bytes.push(50);
    for part in [USER, "ssh-connection", "publickey"] {
        put(&mut bytes, part.as_bytes());
    }
    bytes.push(1);
    put(&mut bytes, algorithm.as_bytes());
    put(&mut bytes, public);
    blob(key.try_sign(&bytes).unwrap())
}
