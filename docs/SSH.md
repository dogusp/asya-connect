# SSH in Asya Connect: terminal, files and tunnels

The design of M3 and M4 (ROADMAP): SSH sessions with their terminal, SFTP, and tunnels (local, remote, SOCKS,
agent and X11 forwarding) on Linux, Windows and macOS. Written and reviewed by reading 2027-01-02. **Nothing in here is built.** What was
looked up names its source in square brackets (list at the end). What could not be confirmed is marked
**[measure: X]**; section 13 says what X has to answer. Those programs run in the build round with everything else
(CLAUDE.md, "Write first, build once"), so each assumption sits behind one function, and a measurement that says
otherwise changes one file.

It continues docs/PORT.md (sockets, handles, folders, per system) and ARCHITECTURE 2, 3, 4.1 and 4.4. What it changed
there, section 15 lists. Signatures here are the contract between the parts: whoever needs another one asks the
main session, and the change is made here first.

## 1. The decisions

| # | Question | Decision |
| --- | --- | --- |
| D1 | SSH library | **russh =0.67.1**, in the worker only, without compression, 3DES, CBC and DSA (2.1) |
| D2 | SFTP library | **Our own SFTP version 3 client**, `crates/sftp`. Not russh-sftp (2.3) |
| D3 | Who decides | The main process decides every step (which host key, which sign-in, which tunnel). The worker carries out one step and reports it (3) |
| D4 | Who signs | The main process. It **builds** the bytes that are signed itself and never signs bytes a worker sent (5.3) |
| D5 | Jump hosts | **One worker per hop.** The main process carries the bytes from one to the next, unread. Tabs with the same way share it (6.1) |
| D6 | `ProxyCommand` | A child of the main process, without a shell, not confined, after approval (6.2) |
| D7 | Terminals | A split and a duplicated tab are further channels on the same connection, at most 4 on one (7.1) |
| D8 | A lost connection | The worker stays, with its terminal and scrollback, and is given a new connection, unless the server behaved like an attacker. Everything is checked and signed in anew (7.4) |
| D9 | Local files | **The main process opens each file, on every system**, and hands over that one handle. An SSH session gets no folder (9.2) |
| D10 | SOCKS | Parsed in the worker; the main process only accepts (10.3) |
| D11 | X11 | Untrusted; full access is a power of its own. The worker checks the made-up cookie; the main process opens the display with the real one, which the worker never sees (10.6) |
| D12 | Agent forwarding | The worker takes the protocol apart; the main process asks the user for each signature (10.5) |
| D13 | `UpdateHostKeys` | A proven key is only **remembered as announced**. It is trusted when the server later shows it and the user says so (4.4) |
| D14 | Keyboard protocols | xterm's keys. Kitty's and `modifyOtherKeys` stay off (8.4) |
| D15 | Password methods | A stored password is sent by `password`; where only `keyboard-interactive` is offered, to its first hidden prompt, once (5.5) |
| D16 | No fallback | A refused key never turns into a password question. Only a server that accepted one part and wants another makes us ask for it, and quick connect, where nothing was saved (5.2) |
| D17 | `ssh-rsa` host keys | Refused. A connection may accept them: a power, and a lasting warning in the header (4.3) |
| D18 | Permissions of files | A file is never open to more people than it was where it came from, nor while it is on its way. Downloads can't be run (9.2, 9.3) |

## 2. Libraries

### 2.1 russh 0.67.1

Released 2026-12-22 (0.67.0 was withdrawn). M0 measured 0.66.2. What 0.67 changed for us [russh-log]:

- Three advisories that concern a client were fixed in 0.67.0: GHSA-2g9f-8rqf-xc75 (the host key was not checked again
  when keys are exchanged anew), GHSA-m769-ww2m-fh88 (memory through channels the server opens), GHSA-m368-c43x-645j
  (GSSAPI replies without bound). Five more concern servers, one `russh-config`, which we do not use. The repository lists 49
  advisories in all; for russh-sftp and ssh-key there is none.
- `check_server_key_rekey` refuses a changed key by default. We keep that: a key that changes during a connection ends it.
- `max_channels` is 1,024; a channel's queue is bounded by its window.

**Features**: `default-features = false`, with `aws-lc-rs`, `cipher-aes-gcm`, `cipher-aes-ctr`, `kex-mlkem`, `kex-sntrup`, `kex-ecdh`,
`kex-dh`, `key-ecdsa`, `key-rsa`, `key-mldsa`. Left out: `flate2` (compression: OpenSSH 10.7 calls it deprecated [ossh-107], and it is
attack surface before sign-in), `cipher-aes-cbc`, `cipher-3des`, `dsa`, `hash-sha1`, `key-encryption` (keys are read in the main process), `ring`.
`ssh-key` stays `=0.7.1`, which russh asks for (`0.7`); russh's `key-rsa` turns on its feature `sha1`. `crates/hostkeys` checks RSA with the `rsa` crate itself and its own `sha1`, as `ssh-key` stops at 8,192 bits and takes no signature that is shorter than its key. Cargo joins the features of a crate over the whole workspace, so no code relies on `sha1` being off: what may not be SHA-1 is refused by the name of its algorithm. russh is a dependency of `crates/ssh` alone; **the main process does
not link it**. russh writes debug lines about what it sends through `log`; the worker connects `log` to nothing (ARCHITECTURE 4.4).

**Algorithms**, in this order, fixed in `crates/ssh/src/algorithms.rs`:

| | |
| --- | --- |
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (and its `@openssh.com` name), `curve25519-sha256` (and `@libssh.org`), `ecdh-sha2-nistp256`, `-nistp384`, `-nistp521`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `-group18-sha512`, `-group14-sha256`, `ext-info-c`, `kex-strict-c-v00@openssh.com` |
| Host keys | what `Snapshot::order_host_key_algorithms` says, from: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `rsa-sha2-512`, `rsa-sha2-256`, `ssh-mldsa44-ed25519`. `ssh-rsa` (SHA-1) last, and only where the connection accepts it (4.3). Not `ssh-mldsa87-p384`, which `crates/hostkeys` can't read |
| Ciphers | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr` |
| MAC | `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512`, `hmac-sha2-256` |
| Compression | `none` |

`Preferred::host_key_certificates` is empty by default in russh; without setting it no server ever shows a certificate. We fill it
only if the snapshot holds a `@cert-authority` line for this host, as a certificate we cannot judge only hides the key that we know. russh always names certificates
before plain keys (`negotiation.rs`), whatever order the snapshot gives; the order holds within each of the two.
The NIST and the two large groups are not in russh's `SAFE_KEX_ORDER`, so the list is written out here; OpenSSH offers them too [ossh-proposal]. They are for servers that are only allowed these.
A connection without a post-quantum key exchange works and is noted in the log ("Everything"), not on the screen: the user can't change it.

**What it lacks, and what becomes of it:**

| Gap | What we do |
| --- | --- |
| Host certificates are only checked for their type | ours already: `crates/hostkeys` |
| No time limits for connect, key exchange, sign-in, channel opens | ours, 7.2 |
| The client stands still when one channel's queue is full (#882); a writer on a window of zero never wakes when the channel closes (#866, #867, #888); a close that is not delivered (#865, #878, #887) | Ours: every channel has its own reading task (7.3), and each write waits for the channel's end too. Fixes are followed upstream |
| While a signature or an answer is awaited, its loop reads nothing and sends no keep-alive [russh-auth] | Accepted: the server's own limit (`LoginGraceTime`, 120 s in OpenSSH) ends it. A connection that ended while the user was answering is made again by itself, once (5.6) |
| A password that has expired (`SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`, RFC 4252 section 8) is dropped and nothing ever comes back | Our limit of 60 s ends it with words that name the likely reason (11). **Upstream: the message as its own reply**; changing the password in Asya Connect comes with it. **[measure: S4]** |
| A prompt that is not UTF-8 ends the connection (#900) | Accepted until the pull request is released; RFC 4256 section 3.2 demands UTF-8 |
| `publickey-hostbound-v00@openssh.com` | Not offered. An agent's key that is restricted to certain hosts (`ssh-add -h`) is then refused by the agent; we say so (11). **Upstream** |
| A server that offers no method at all ends the session (`NoAuthMethod`) | Ours: words for it |
| A connection that ended looks like a refusal with no methods left (`wait_recv_reply` gives `Failure` with an empty set) | After each answer we look at what `Handler::disconnected` was told. If the connection is gone, it is `Lost`, never `Tried` |
| `server-sig-algs` is private. What is public is `Handle::best_supported_rsa_hash()`, which says what the server takes of RSA and waits up to 1 s for the message | Enough for RSA (5.3). For other kinds of keys we don't know it and offer them. **Upstream: the list** |
| One receive window for all channels (`Config::window_size`) | 512 KiB for all (7.3). **Upstream: a window for each channel** |
| `Handle::data()` with a window of zero leaves the data in the session, which then takes nothing more from any channel (`has_any_pending_data`, `can_receive_outbound`) | We never call it. A channel's own writer waits for the window before it gives the session anything (7.3) |
| Keep-alives end the connection one interval late: `alive_timeouts > keepalive_max`. It doesn't tell when something last came | Off in russh. Ours, from a counter around the stream (7.5) |
| The host key comes as a parsed key, without its bytes | We encode it again. For a certificate the main process compares the key inside with the one in `Binding` |
| A goodbye with a code that russh doesn't know (RFC 4253 section 11.1 names 15) is an error, and its text is lost | Accepted: "web-01 closed the connection." **Upstream** |
| `sk-*` keys | The signature is made outside russh anyway (5.3), and the `Signer` takes any signature blob. Nothing is missing |
| `ext-info-in-auth`, `hostkeys-00`, strict key exchange, `session-bind`, streamlocal, X11 and agent channels | there |
| Copies of the password in its write buffer (#792, #885) | Accepted: in the worker that has the password anyway, until the buffer is used again (ARCHITECTURE 10.5) |

Anything sent upstream is never waited for: what we ship is the exact released version.

### 2.2 The agent's protocol

Ours, `crates/credentials/src/agent.rs`, 250 lines: list, sign, `session-bind@openssh.com` [ossh-agent]. russh's client
would bring russh into the main process, and its client code logs what it sends. Limits: an answer of at most 256 KiB,
2,048 keys read, 10 s for a list and 120 s for a signature, as many agents ask the user.

### 2.3 SFTP: our own client

russh-sftp 4.0.0 (2026-11-21) was read from end to end. It does what is needed (names as bytes, 16 requests in flight, `limits@`,
`posix-rename@`, `fsync@`), and was not chosen:

- its `read_dir` collects a whole listing before it returns: a server that never says "end" fills the worker's memory;
- requests go into a queue without bound; there is no way to stop a request, to hold back, or to go on at an offset;
- each of its major versions changed the interface; it has no fuzzing; it brings `dashmap`, `tokio-util` and more.

What is left to write is small: version 3 has 20 kinds of requests and 7 of answers, extensions included [sftp-02], and everything hard (resume, windows,
atomic replacement, hostile names) lies above any library and would be ours in any case. About 3,800 lines with unit tests. Versions 4 to 6 are not
spoken by OpenSSH and not by us.

`crates/sftp` has two layers: `wire` (bytes to types and back, no I/O, fuzzed) and `client` (over any `AsyncRead + AsyncWrite`).
Live it is compared with OpenSSH's `sftp-server`.

### 2.4 Other dependencies

New in the tree: `russh` with what it brings (most of it is there through `ssh-key` and `rustls`). For key files: `pkcs1` 0.8, `pkcs8` 0.11 with `encryption` and `sec1` 0.8, all
RustCrypto, all already used by russh or ssh-key; and ssh-key's features `encryption` and `ppk` (main process). The main session adds them to
`Cargo.toml`; `cargo-deny` has to agree with them in the build round.

## 3. Who does what

```
 main process                                                      worker (confined, one per hop)
 ------------                                                      -----------------------------
 route, approvals, host keys, questions, signing,                  SSH transport, sign-in steps as told,
 listeners, files of the user, agent, X display, log               terminal, SFTP, SOCKS, agent and X11 protocol
        │  ToWorker::Protocol(SshCommand)  ───────────────────────►  │
        │  ◄───────────────────────  FromWorker::Protocol(SshEvent)  │
```

**The worker is told one step at a time.** It never decides which key to try, whether a host is trusted or what may be listened on.
All of that is ordinary code in the main process, tested without a server.

| Bytes | Parsed by |
| --- | --- |
| Everything the server sends | the worker |
| The server's host key or certificate | both; the main process with `HostKey::from_wire`, its one exception (ARCHITECTURE 2.1) |
| The bytes of a program that uses a tunnel, SOCKS, X11 programs, agent requests from the server | the worker |
| The user's agent, the user's X server, key files | the main process: they are the user's own |
| A `ProxyCommand`'s output | the worker of the first hop: it is the connection |

### 3.1 How the messages travel

`asya-connect-terminal-wire` depends on `asya-connect-ipc`, so `ipc` cannot name its types. Both, and RDP and VNC later, go
through one pair of variants that `ipc` does not look into:

```rust
// crates/ipc/src/message.rs; PROTOCOL_VERSION 4. New variants come last.
pub enum ToWorker {
    // ...
    /// A message of the session's protocol, in the encoding of that protocol's own crate.
    Protocol { carries: Carries, message: ProtocolBytes },
}
pub enum FromWorker { /* ... */ Protocol { message: ProtocolBytes } }

/// What travels beside it. `handle_count()` is 0, 1, 1. A secret of no bytes does not exist (`ipc/src/secret.rs`): what is empty travels as `Nothing`.
pub enum Carries { Nothing, Secret { len: u32 }, File }
pub const MAX_PROTOCOL_BYTES: usize = 60 * 1024;
pub type ProtocolBytes = BoundedBytes<MAX_PROTOCOL_BYTES>;   // new in bounded.rs: serialize_bytes, a Vec<u8> with a bound

// ToWorker::Stream gets a field. Relayed: an AF_UNIX stream pair on Linux and macOS (6.1); the two
// pipes on Windows as ever. `ServerStream` takes an AF_UNIX socket only for Relayed.
Stream { id: SocketId, kind: StreamKind }
pub enum StreamKind { Server, Relayed }

pub enum Extra { Nothing, Secret(OutgoingSecret), File(OwnedRaw) }
impl AsyncMainEndpoint  { pub fn send_protocol(&mut self, message: ProtocolBytes, extra: Extra) -> Result<(), Error>; }
impl AsyncWorkerEndpoint { pub async fn protocol(&mut self, message: ProtocolBytes) -> Result<(), Error>; }
// MainCommand::Protocol { message, extra: ReceivedExtra }, WorkerEvent::Protocol { message }
pub enum ReceivedExtra { Nothing, Secret(ReceivedSecret), File(File) }
```

- `BoundedBytes` wipes itself when dropped, and the endpoint wipes its packet buffer after sending a `Protocol`: what the user types into a
  terminal can be a password. Passwords that Asya Connect itself sends go as `Secret`, never in a message (ARCHITECTURE 2.5).
- A secret beside a `Protocol` message is kept by the main process until the worker answers `TookSecret`, which it does as soon as it has
  copied it; at most 8 are unanswered, each at most 512 KiB. What is empty is sent as `Carries::Nothing`. `send_stream` takes the
  `StreamKind`: on Linux and macOS a `Server` must be a TCP socket and a `Relayed` one a Unix socket, on Windows both are two pipes.
- A file handle is checked where it arrives (Linux and macOS: a regular file; Windows: `GetFileType` is a disk).
- **Back-pressure.** To the worker: the main process never waits, and a worker that does not read is ended (`PeerBacklogged`), so the main process
  itself bounds what it sends: 32 MiB of a paste that the server does not take end that shell, as a part left out could make another command of the rest, files go through handles, at most 64 connections are on their way.
  From the worker: `core/session.rs` reads nothing while nobody takes its events, as today.
- A secret beside a message has at least one byte. A missing one is a mistake and is never read as an empty secret. Only where the message itself gives the length (`SecretOf`) does 0 mean that nothing comes.
- A key or a signature of no bytes is refused in every message; that there is none is said with `None`.
- The SSH side's decoder refuses trailing bytes. A message that decodes but breaks a rule of this document ends the session as `ProtocolViolation`.

### 3.2 `crates/ssh-wire`: every message

New crate, plain data, used by both sides; depends on `ipc` (bounded types) and `terminal-wire`. Text of a server is always
`Plain<N>`, a type of its own over `BoundedString`, made by `terminal_wire::text::plain` in the worker; decoding makes it plain again, and a
line break is shown as `␤`. Control characters become pictures of themselves. Characters that draw nothing become U+FFFD, and so do joiners
and variation selectors where no script and no emoji needs them. Characters that turn the direction around are removed. `Agreed.mac` is empty where the cipher guards the packet itself. `Limits` holds no 0: the worker puts its own
value where the server states none. What a type can't say (numbers over their limit, names of algorithms, names with a slash) is refused
when encoding and when decoding.

```rust
pub type Attempt = u32;       // one connection of this session; rises with each reconnect. An answer to an older one is dropped
pub type Step = u32;          // one sign-in step in an attempt
#[serde(transparent)] pub struct TerminalId(pub u8);     // 0..MAX_TERMINALS
#[serde(transparent)] pub struct TunnelKey(pub u16);     // given by the main process, 0..MAX_TUNNELS
#[serde(transparent)] pub struct JobId(pub u32);         // a listing, a transfer, a change; given by the main process
pub type KeyBlob = BoundedBytes<{32 * 1024}>;            // a public key or certificate, RFC 4253 section 6.6
pub type SignatureBlob = BoundedBytes<{8 * 1024}>;       // ML-DSA-87 with P-384 needs about 4.8 KiB, RSA 16384 2 KiB
pub type Algorithm = BoundedString<64>;                  // RFC 4251 section 6
pub type RemotePath = BoundedBytes<4096>;                // the server's bytes, never text
pub type RemoteName = BoundedBytes<1024>;

pub enum SshCommand {
    /// Runs SSH on the stream given just before. Whom to sign in as comes only after the host key was accepted.
    Connect(Connect),
    HostKey { attempt: Attempt, accepted: bool },
    SignIn { attempt: Attempt, step: Step, user: BoundedString<256>, method: Method },     // Password carries Secret; one user for an attempt
    Signed { attempt: Attempt, step: Step, signature: Option<SignatureBlob> },
    /// All answers in one Secret, one after the other; `lengths` says where each ends. Nothing is carried when all are 0:
    /// a round without prompts, or Enter at a push question.
    Answers { attempt: Attempt, step: Step, lengths: BoundedVec<u16, MAX_PROMPTS> },
    /// Which RSA signatures the server takes; answered by `RsaHash`. Sent before the first RSA key only, as it can take a second.
    AskRsaHash { attempt: Attempt },
    ProveHostKey { key: KeyBlob },                                    // one at a time, so that it fits a packet
    /// Sends a keep-alive now; if no byte came after `seconds`, the connection is `Silent` (after sleep).
    Probe { seconds: u8 },
    Disconnect,

    OpenTerminal { terminal: TerminalId, options: TerminalOptions },
    Terminal { terminal: TerminalId, command: TerminalCommand },
    SaveOutput { terminal: TerminalId },                              // carries File, for writing
    CloseTerminal { terminal: TerminalId },

    OpenWay { stream: SocketId, host: BoundedString<255>, port: u16 },      // the next hop: direct-tcpip
    /// A program connected to a listener of ours.
    TunnelConnection { tunnel: TunnelKey, stream: SocketId, from: BoundedString<64>, from_port: u16, to: TunnelTo },
    OpenRemote { tunnel: TunnelKey, host: BoundedString<255>, port: u16 },
    CloseRemote { tunnel: TunnelKey },
    /// The answer to `SshEvent::Wants`. `None`: not allowed, or not reachable.
    Given { request: u32, stream: Option<SocketId> },
    AgentAnswer { request: u32, answer: AgentAnswer },

    Files(FileCommand),                                               // section 9.1
}

pub struct Connect {
    pub attempt: Attempt,
    pub stream: SocketId,
    pub host_keys: BoundedVec<Algorithm, 32>,       // plain keys, in order
    pub certificates: BoundedVec<Algorithm, 32>,    // the same for certificates; empty without an authority for this host
    pub keep_alive: Option<KeepAlive>,              // { every_seconds: u16, missed: u8 }
    pub handshake_seconds: u16,
}
pub enum Method {
    None,
    /// The worker asks the server whether it takes the key, and wants a signature only then.
    PublicKey { algorithm: Algorithm, key: KeyBlob },         // `key` is the certificate where it is one
    Password,
    KeyboardInteractive,
}
pub struct TerminalOptions {
    pub size: TerminalSize, pub scrollback_lines: u32, pub palette: Palette,
    pub terminal_type: BoundedString<64>,
    pub environment: BoundedVec<Variable, 16>,      // { name: BoundedString<64>, value: BoundedString<1024> }; only from ~/.ssh/config (7.6)
    pub command: Option<BoundedString<4096>>,       // RemoteCommand, in place of the shell; the same
    pub forward_agent: bool,
    pub forward_x11: Option<[u8; 16]>,              // the made-up cookie
}
pub enum TunnelTo { Fixed { host: BoundedString<255>, port: u16 }, Socks }

pub enum SshEvent {
    /// The server's first line, for the log.
    Server { attempt: Attempt, version: Plain<255> },
    HostKey { attempt: Attempt, presented: KeyBlob },
    /// The keys are agreed on. `binding` proves that this session id belongs to the host key (session-bind@openssh.com).
    Secured { attempt: Attempt, algorithms: Agreed, binding: Binding },
    Banner { attempt: Attempt, text: Plain<8192> },                   // at most 4; later ones are dropped
    Tried { attempt: Attempt, step: Step, outcome: Tried },
    SignatureWanted { attempt: Attempt, step: Step },
    Asked { attempt: Attempt, step: Step, questions: Questions },
    RsaHash { attempt: Attempt, best: RsaBest },                      // the answer to AskRsaHash, from server-sig-algs (RFC 8308 section 3.1)
    HostKeysOffered { keys_left: u8, key: KeyBlob },                  // one each; at most 16
    HostKeyProof { key: KeyBlob, signature: Option<SignatureBlob> },   // None: the server refused
    Quiet { seconds: u16 },                                           // 7.5; 0 when something came again
    /// The connection is over. The worker lives on, with its terminals.
    Lost { attempt: Attempt, why: Lost },

    TerminalOpened { terminal: TerminalId },
    TerminalFailed { terminal: TerminalId, why: ChannelRefused },
    Terminal { terminal: TerminalId, output: TerminalOutput },
    OutputSaved { terminal: TerminalId, result: Result<u64, FileFailure> },
    TerminalClosed { terminal: TerminalId, exit: Exit },

    WayOpen { stream: SocketId }, WayFailed { stream: SocketId, why: ChannelRefused },
    TunnelFailed { tunnel: TunnelKey, why: ChannelRefused },          // one connection; at most one a second for each tunnel
    Remote { tunnel: TunnelKey, open: bool },
    Traffic { tunnel: TunnelKey, connections: u16, bytes: u64 },      // when it changed, once a second at most
    Wants { request: u32, what: Wanted },
    AgentAsked { request: u32, channel: u16, ask: AgentAsk },

    Files(FileEvent),
    Note { code: NoteCode },                                          // for the log's "Everything": an enum, never text
}
pub struct Agreed { pub kex: Algorithm, pub host_key: Algorithm, pub cipher: Algorithm, pub mac: Algorithm }
/// `Unknown`: the server sent no list, or one without any RSA.
pub enum RsaBest { Unknown, Sha512, Sha256, Sha1Only }
/// `host_key` is the plain key, also where a certificate was shown. `session_id` has 20 to 64 bytes (`SESSION_ID`: a hash from SHA-1 to
/// SHA-512, RFC 4253 section 7.2); another length is refused, in `AgentAsk::Bind` too.
pub struct Binding { pub host_key: KeyBlob, pub session_id: BoundedBytes<64>, pub signature: SignatureBlob }
pub enum Tried {
    SignedIn,
    /// RFC 4252 section 5.1. `partial`: this step was accepted, and more is needed.
    Refused { partial: bool, left: MethodSet },                       // MethodSet: bit flags of the methods named in 5.2
    NoAnswer,
}
pub struct Questions { pub name: Plain<256>, pub text: Plain<4096>, pub prompts: BoundedVec<Prompt, MAX_PROMPTS>, pub more: bool }
pub struct Prompt { pub text: Plain<512>, pub shown: bool }
pub enum Lost { Closed, Reset, TimedOut, Silent, Handshake(HandshakeProblem), ByServer { code: u32, text: Plain<512> }, Protocol }
pub enum HandshakeProblem { NotSsh, NoCommonAlgorithm(AlgorithmKind), TooSlow, HostKeyRefused, BadSignature }
pub enum ChannelRefused { Prohibited, ConnectFailed, UnknownType, Shortage, TooSlow, NoConnection, Other }   // RFC 4254 section 5.1
pub enum Exit { Status(u32), Signal(Plain<32>), Unknown }
pub enum Wanted { RemoteTarget { tunnel: TunnelKey }, Display { big_endian: bool, major: u16, minor: u16 } }

pub const MAX_PROMPTS: usize = 8;  pub const MAX_TERMINALS: u8 = 4;  pub const MAX_TUNNELS: u16 = 64;
```

`Terminal` messages are packed so that `TerminalOutput`'s largest (48 KiB and its frame) still fits 60 KiB; a test says so, as `tests/wire.rs`
does today. `Binding`'s two blobs and the session id fit one packet for the same reason.

**The state the main process holds the worker to** (`core/src/ssh/peer.rs`), anything else ends the session: no `SignatureWanted` except for the
running `PublicKey` step and once in it; no `Secured` whose `Binding` doesn't hold (5.3); no `RsaHash` that was not asked for; no `Tried` for a step that does not run; no terminal output before `TerminalOpened`; `Wants` only for a remote tunnel
that is open, or a display when X11 was given; `AgentAsked` only when the agent was given; job ids only ones that run. Messages of an older attempt are dropped.

## 4. Host keys

### 4.1 At every connection and every hop

1. **Before anything is opened**: `KnownHosts::snapshot()` with the connection's own files (`HostKeySettings`, paths through `to_open(home)`). A revocation file that
   cannot be read stops here. For each hop its own settings and its own `Target::new(host, port).with_alias(alias)`.
2. `Snapshot::order_host_key_algorithms` gives the order, so that a host whose key is known is asked for that kind of key first.
3. `SshEvent::HostKey` → `HostKey::from_wire` → `Snapshot::check(target, key, now)` → the table below → `SshCommand::HostKey`.
4. `SshEvent::Secured` → its `Binding` is checked (5.3). Only then the first `SignIn`.

Nothing of a sign-in is sent before both. The worker has nothing it could send: the name of the user and the methods come after.

| `Verdict` | What happens | Screen |
| --- | --- | --- |
| `Known` | goes on; the header says how it was checked ("host key ED25519 verified", "certificate from *comment of the authority*") | `connecting` |
| `Unknown` | question | `host-key-new` |
| `Changed`, and the key was announced (4.4) | question | `host-key-announced`, **to be drawn** (14) |
| `Changed` | the connection stops; replacing needs the host's name typed | `host-key-changed` |
| `Revoked` | the connection stops, and there is no way on | `host-key-revoked` |
| `OwnFileDamaged` | the connection stops; the lines are shown, **Repair** | `known-hosts-damaged` |
| a certificate that does not hold (`CertificateOutcome`) | The key inside is then looked at as a plain key, as OpenSSH does (`check_host_cert`, `sshconnect.c` [ossh-connect]); the reason goes into the question and the log | `host-key-new` with one line more |

- **Trust and connect**: `KnownHosts::trust`. `Saved::Unconfirmed` and every `KnownHostsError` are shown (11); the connection goes on, as the user trusted this key now.
- **Trust once**: kept in the tab's `SshSession` in memory: (target, fingerprint). It holds for reconnects of this tab and its duplicates, and is gone with it.
- **Close, Cancel**: `accepted: false`, and the worker ends the connection.
- The question is about the connection that waits. The server may end it meanwhile (`LoginGraceTime`): section 5.6.

A key exchanged anew during a session must be the same (russh's default, kept). If not: `Lost::Handshake(HostKeyRefused)`, no reconnect by itself.

### 4.2 Hops

Each hop is a target of its own, and the question names it: "First connection to **bastion-01**", with "on the way to web-01" in the second line (`host-key-states`). `localhost` behind a jump host is looked up under its own name as any other: two machines' `localhost` then clash, which the changed-key screen
explains by proposing a host-key alias.

### 4.3 Servers that only have `ssh-rsa`

A server that only has `ssh-rsa` host keys signs them with SHA-1, for which two different texts with one signature can be made. It is not connected to by default: "web-01 only offers outdated
host keys." That is OpenSSH before 7.2 (2016) and many network devices that get no update.

**A connection may accept them**, "Accept older host keys (ssh-rsa)", off. What it means:

- it is a power and in the digest, of a hop too; whoever writes a shared source can't turn it on unseen;
- `ssh-rsa` is offered last, so that a server that has anything better uses that. RSA of 2,048 bits or more. **Never DSA**;
- the host key is checked like every other. Only the hash of its signature is weaker, and `verify` is told so (below);
- **the header keeps a warning** for as long as the session lasts: "older host key";
- nothing that we sign ever uses SHA-1: an RSA key isn't offered to a server that takes nothing else (5.3). To such a server one signs in with a password, or an Ed25519 or ECDSA key if it takes one;
- it changes nothing about key exchange, ciphers and MACs. A device that only has `diffie-hellman-group1-sha1`, `-group14-sha1` or CBC stays out of reach; the guide says to go through a jump host that reaches it.

| | |
| --- | --- |
| Key in the source | `[ssh]` `accept_ssh_rsa`, boolean, `false`. One of the host-key keys: it belongs to this connection alone |
| Model | `HostKeySettings::accept_ssh_rsa: bool`; `is_default` looks at it; `PowerKind::OlderHostKeys` |
| Digest | the record `0x19`, no value, when on; after `0x0E`, among the connection's own host-key settings and in each hop's. Full X11 access is the record `0x18`, after `0x03`. Both are in the encoding `asya-connect-powers-v4` |

```rust
// crates/hostkeys/src/key.rs (A5). `blob` is RFC 4253's `string algorithm, string signature`. The algorithm has to be one of the key's; RSA below 2,048 bits never holds.
// The same minimum holds for a certificate's authority (`WeakAuthority`), which is stricter than OpenSSH: that accepts 1,024 bits, and `RequiredRSASize` does not look at the authority. The plain key is then asked about.
pub enum RsaHashes { Sha2, Sha1Too }
pub fn verify(key: &PublicKey, message: &[u8], blob: &[u8], rsa: RsaHashes) -> Result<(), SignatureProblem>;
pub enum SignatureProblem { Malformed, WrongAlgorithm, WeakKey, DoesNotHold }
```

`Sha1Too` is for `Binding` in a connection that accepts older keys, and for nothing else: there the exchange itself was signed that way, and `Binding` could never hold otherwise. Tested with signatures made by OpenSSH for each kind of key, and fuzzed (`host_signature`).

Ed25519 keys and `R` of small order never hold, as in OpenSSH 10.7.

### 4.4 `UpdateHostKeys`

Yes, as OpenSSH's default is [ossh-client]. Without it every planned change of a server's key becomes the "someone may be listening" screen, and people learn to type the name without thinking.

**But what it says is only remembered.** The proof shows that whoever holds the new key signed for this session, and not that it is the same server. Who takes a server over for an hour could announce a key of their own, and OpenSSH would then trust
it for good. So a proven key goes into local state as *announced*, and not into the known hosts.

After sign-in a server may send `hostkeys-00@openssh.com` [hostkeys-draft]. Conditions, all of OpenSSH's (`client_input_hostkeys`) and stricter in the last two:

- only if the verdict was `Known` by a plain line of **our own file**, not once-trusted, not by an authority, not by an alias;
- only if no line for this host has a marker, a pattern or is in the user's or the system's file alone;
- certificates and kinds we do not offer are passed over; the same key twice, or more than 16, ends it without a change;
- new keys are proven with `hostkeys-prove-00@openssh.com`, one key at a time. The worker sends the request with russh's `Handle::send_global_request` (not `hostkeys_prove`, which keeps the signature to itself) and passes
  the signature on. **The main process checks it** with `verify` and `RsaHashes::Sha2`: over the request's name, the session id of `Secured` and the key's bytes (`client_global_hostkeys_prove_confirm` [ossh-client]);
- a key that is known under another name already is not remembered;
- nothing is asked and nothing remembered in a connection whose own host key was `ssh-rsa`;
- **nothing is ever removed.** OpenSSH removes keys the server no longer names; we list them in the log. A server that was taken over for an hour could otherwise throw out the true key.

Each one is a line in the log: "web-01 announced another key, ED25519 `SHA256:…`. It will be asked about when web-01 uses it."

**When the server then shows it in place of the known one**, the verdict is `Changed`, and the offered key is among the announced ones of this target: the mild question `host-key-announced` in place of the alarm.
"**web-01 has a new key**" · "It announced it on 3 January, when its old key was verified." · the fingerprint · **Cancel** (focus) · **Use the new key**. Only that saves it (`add_proven`). The old key stays beside it, as several machines can answer under one name; it is taken
away under "Server keys" in `settings-allowed`. Without an answer, or with Cancel, the next connection asks again. A certificate's key is never looked up among the announced ones.
What is left: somebody who held the server for an hour and comes back later as somebody in between gets this card and not the alarm. It still saves nothing by itself, and its date tells an administrator whether a change was planned then (ARCHITECTURE 10.5).

```rust
// crates/hostkeys/src/store/update.rs. Only a checked signature makes a `ProvenKey`: of the proof a server gave, or of the exchange of the later connection.
pub struct ProvenKey(/* private */);
pub fn verify_proof(key: &PublicKey, session_id: &[u8], blob: &[u8]) -> Result<ProvenKey, SignatureProblem>;
pub fn verify_exchange(key: &PublicKey, session_id: &[u8], blob: &[u8]) -> Result<ProvenKey, SignatureProblem>;       // the first exchange, SHA-2 only
// A line with a pattern or several hosts ends it; a name followed by its address does not.
impl Snapshot {
    /// The offered keys that are new and may be remembered; empty when one of the conditions does not hold, with the reason for the log.
    pub fn news(&self, target: &Target, known: &PublicKey, offered: &[PublicKey]) -> Result<Vec<PublicKey>, NotUpdated>;
}
impl KnownHosts {
    /// "Use the new key": adds it if `known` is still saved for `target` in our own file. Every condition of `news` is asked again under the file's lock.
    pub fn add_proven(&self, target: &Target, known: &PublicKey, proven: &ProvenKey, now: SystemTime) -> Result<Saved, KnownHostsError>;
}
// crates/state: keyed by (Target::lookup_name(), fingerprint)
pub struct AnnouncedKey { pub target: String, pub fingerprint: [u8; 32], pub known: [u8; 32], pub announced: SystemTime }
impl Store {
    pub fn announce(&self, target: &Target, known: &PublicKey, proven: &ProvenKey, at: SystemTime) -> Result<(), StateError>;                                   // the first date stays; at most 16 for a target, the oldest goes
    pub fn announced(&self, target: &Target, key: &PublicKey, saved: &[SavedKey]) -> Result<Option<AnnouncedKey>, StateError>;
    pub fn forget_announced(&self, target: &str) -> Result<(), StateError>;                                 // with the target's saved key forgotten or replaced, and after add_proven
}
```

An entry counts only while `known`, the key that was verified when it was announced, is still saved for the target: `announced` compares it with the saved keys of our own file itself.

## 5. Signing in

### 5.1 Before the first packet

In this order (to-draw B), for the **whole way**, before any worker starts: the route (`ConnectionIndex::route`), the approvals
(`Effective::approvals(..).missing(..)`, one question for all), the vault if a credential of the way is in it, HashiCorp Vault's sign-in if a certificate is needed. So
nobody unlocks a vault after three hops were opened. Then hop by hop: connect, host key, sign-in.

Names in the questions are always the connection's own name, never what a server says of itself.

### 5.2 Which methods, in which order

OpenSSH's order [ossh-connect2] is `gssapi-with-mic`, `hostbased`, `publickey`, `keyboard-interactive`, `password`. We have the last three: a saved connection names one way to sign in, and we use that one.
GSSAPI is not in v1.0.0 (not in ROADMAP); hostbased never.

`core/src/ssh/plan.rs` is a pure state machine: `fn next(&mut self, got: &Tried) -> Next`, with `enum Next { Try(Way), Ask(Ask), SignedIn, Refused(Refusal) }`.

1. `Method::None` first, as OpenSSH: it tells the methods. A server that accepts it lets everybody in: signed in.
   **If the connection names a way to sign in and it was never asked for, the header says so until the tab is closed**: "Signed in without your key", or "without your password", "without your certificate". The same when `keyboard-interactive`
   let the user in without one question. A server can do this to show its own made-up "Passphrase for key:" in the terminal, where the user takes it for ours (CVE-2021-36367, PuTTY).
   With `Ask` nothing was named; the log has the line.
2. By `SignIn`:

| `sign_in` | Steps |
| --- | --- |
| `Credential` with a key, `KeyFile` | the key with its certificate if it has one, then the key alone |
| `VaultCertificate` | a fresh key pair and its certificate (5.4) |
| `Agent` | the agent's keys, 5.3 |
| `Credential` with a password | `password`, or else `keyboard-interactive` (5.5) |
| `Ask` | `keyboard-interactive` if offered, or else `password`: OpenSSH's order |
| quick connect through `~/.ssh/config` (`AsOpenSsh`, 7.6) | keys in OpenSSH's order [ossh-connect2, `pubkey_prepare`]: certificates named in the file, the agent's keys that the file names, the agent's others, keys that are only in files; then as `Ask` |

3. **Partial success** (`Refused { partial: true, left }`): the list starts again with the methods in `left` [RFC 4252 section 5.1]. What succeeded is not used again. For `keyboard-interactive` and
   `password` the user is now asked; a one-time code arrives this way. For `publickey` another configured key is tried if there is one.
4. Anything else that is refused ends with `auth-failed`. No password question after a refused key (D16): the connection says how it signs in, and a password typed into an unexpected question goes to whoever runs that server.
   The one exception is quick connect, where nothing was saved and `ssh` would ask too.
   If `left` has nothing we have: "web-01 asks for another sign-in" (to-draw I3).

Limits: 3 tries for a typed password or passphrase (`NumberOfPasswordPrompts`), 10 rounds of `keyboard-interactive`, 16 keys of an agent, 24 steps in all.

### 5.3 Keys, and who signs

**The main process makes the bytes.** A signature for publickey is over (RFC 4252 section 7): the session id, `50`, the user, `ssh-connection`, `publickey`, `TRUE`, the
algorithm, the key. The worker sends nothing but "the server takes this key" (`SignatureWanted`). The main process puts the bytes together from what it knows itself: the user and key of the running step, and the session id of
`Secured`. So nothing a worker writes is ever signed but the 64 bytes of the session id. In the worker, our `auth::Signer` waits for `Signed` and appends the blob to
russh's own `to_sign` [russh-auth]; if the two sides built different bytes, the server refuses.

**`Binding` is checked as soon as `Secured` arrives**, before the first `SignIn` and so before every signature, password and question: `hostkeys::verify(host_key, session_id, signature)` holds, and `host_key` is the key it accepted (for a certificate, the
key in it). If it doesn't hold, the session ends as `ProtocolViolation`. An agent is bound with the same three values.

**What `Binding` proves** is that this session id belongs to an exchange which the accepted host key signed. It does not prove that the exchange is the one our worker is in. So two things remain, and both are in ARCHITECTURE 10.5:

1. **Another server.** The server the user signs in to is the attacker, or was taken over. It signs any session id with its own host key, so also that of a connection it opened itself to another server. Our signature then lets it in there as the same user, if that server
   takes the same key. Only `publickey-hostbound-v00` at the other server prevents this, as the signed bytes then name the host key (2.1).
2. **The same server.** Somebody on the network, or on a bastion, takes the worker over **before the sign-in**, by a fault in what reads the server's first packets. They open a connection of their own to the real server and pass on its host key, session id and signature. All three are
   true. The main process then signs for **their** connection to that server, or hands over the password. `publickey-hostbound` doesn't help, as it is the right server. What stands against it is that what reads before this point is small, memory safe and fuzzed (`russh_client`), and nothing else.

Each lasts as long as the sign-in does and gives one signature for each key that is tried. The log shows each. OpenSSH is no better off: there the process that is taken over holds the key itself, or the way to the agent.

`crates/credentials` (main process; `Places` in it, which says where a name leads, is there already; `resolve` begins with it):

```rust
Credentials::new(CredentialParts { choices, own, hashicorp, home, agent_variable })
  .resolve(&SignInWith, &dyn AskUser).await -> Result<SignIn { user, with, notes, keep }, CredentialError>
  .unlock(&SigningKey, &dyn AskUser).await -> Result<(Vec<Note>, Vec<ToKeep>), CredentialError>
  .users_agent() -> UsersAgent
/// The effective sign-in of one connection with its user, service, host and port, and the key that worked last.
SignInWith { sign_in, user, service, host, port, last: Option<[u8; 32]>, forwards: Forwards { agent, x11 } }
/// Secrets inside are wiped when it is dropped, which is right after the sign-in.
Resolved  { Password(SecretBytes), Keys(Vec<SigningKey>), Agent(AgentKeys), Ask }

ProvenSession::check(accepted: &PublicKey, &Binding, RsaHashes) -> Result<Self, NotProven>     // as soon as `Secured` arrives
AgentKeys::open(&ProvenSession).await -> Result<Offer { keys, held, notes }, AgentProblem>
SigningKey::{label, public, certificate, offered, is_locked, algorithms(RsaBest)}              // no algorithms: it isn't offered
SigningKey::sign(&ProvenSession, user, algorithm, &Arc<dyn Touch>).await -> Result<Vec<u8>, SignError>

trait Touch { window, show(Step), ask_pin(PinPrompt), pin_answer(Duration) -> PinAnswer }      // never blocks
// The application's: Choices, OwnVault, HashiCorpVault, AskUser
```

**A signature needs a `ProvenSession`**, which only the check of `Binding` makes; `sign` takes the parts and builds the bytes itself, and looks at every signature before it gives it on. An agent's keys are listed only after that, as it is bound first.
A locked key is offered locked and unlocked (`unlock`) once the server takes it, with the passphrase stored with it or for its file, or the one the user types. One exception: an encrypted PKCS#8 key says nowhere which key it is. Without a `.pub` beside it, or a public key in its vault entry, there is nothing to offer, so `resolve` opens it first. If what stood beside it is another key's, it is not used. A key that can't be opened (cancelled, three wrong passphrases, damaged) doesn't end the sign-in when it is one of `~/.ssh/config`: it is noted and the next one is tried, as in OpenSSH. Only one key is opened at a time in the whole program, as each may take 1 GiB; who stops waiting leaves the queue.
This crate writes nothing: what the user wants kept comes back as `ToKeep`, and is put into the vault only after `SignedIn`. Dropping `sign` cancels a security key.

- **RSA**: before the first RSA key the main process sends `AskRsaHash`. `Sha512`: `rsa-sha2-512`. `Sha256`: `rsa-sha2-256`. `Unknown`: 512 first, then 256. `Sha1Only`: no RSA key is offered, and if that leaves none, the words of 11 say so. Never `ssh-rsa`.
  russh tells the best one only. OpenSSH 7.4 names an incomplete list (`SSH_BUG_SIGTYPE74`) **[measure: S4]**: what it makes of it is looked at, and `Sha1Only` from a server that calls itself `OpenSSH_7.4` is taken for `Unknown`.
  RSA below 2,048 bits signs nothing.
- **Key files** (`key.rs`): read by the main process with `fs::read_file`, at most 64 KiB, regular file only, only after approval (a power). The 64 KiB hold for keys and certificates from a vault too. Formats: OpenSSH's; PKCS#1, PKCS#8 (plain and
  encrypted), SEC1, as cloud providers hand them out; PuTTY's `.ppk` 2 and 3. Refused with words: a key encrypted the old way (`Proc-Type: 4,ENCRYPTED`, MD5), DSA, a `.pub` file. bcrypt and Argon2 run on a blocking thread, with their cost bounded: bcrypt 1,024 rounds, Argon2 1 GiB and 16 GiB of memory times passes (PuTTY's own files take more than 16 passes), PBKDF2 10 million rounds, scrypt 1 GiB.
  RSA above 8,192 bits and EC keys without their public half are refused.
  OpenSSH refuses a file others can read; we go on and write it into the log: the connection would not become safer by failing, and Windows' lists say yes to administrators.
  A certificate beside it (`<key>-cert.pub`) is used if it is for this key and valid; for a key that doesn't say which one it is, that is compared once it is open.
- **Agent** (`agent.rs`): `platform::agent::connect`; `session-bind@openssh.com` first (an agent that does not know it answers FAILURE, which is fine [ossh-agent]) **[measure: S5]**; then the list. Certificates first, then keys, in the agent's order; the one that worked last time
  for this host comes first. That is remembered as a fingerprint in local state: most servers count six tries, and people with many keys fail for no visible reason. For kinds other than RSA russh doesn't tell what the server takes (2.1), so they are offered and cost a try.
- **Security keys** (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) [ossh-u2f]: through an agent they work as any key. From a key file, or an OpenSSH key in the vault, the private part is the key handle, and `crates/fido` signs:

```rust
// crates/fido/src/lib.rs, new. An assertion (CTAP 2.1, section 6.2) without hmac-secret.
pub struct SshSign<'a> { pub application: &'a str, pub key_handle: &'a [u8], pub message: &'a [u8], pub verify_user: bool, pub algorithm: SkAlgorithm }
pub struct SkSignature { pub signature: Vec<u8>, pub flags: u8, pub counter: u32 }
pub fn sign(request: &SshSign<'_>, window: Window, ask: &mut dyn Conversation, cancel: &Cancel) -> Result<SkSignature, FidoError>;
```

  The blob is `string algorithm, string signature, byte flags, uint32 counter`; `message` is the bytes of 5.3, and the key signs over their SHA-256. They are given whole because `webauthn.dll` makes the hash itself, of what it calls `clientDataJSON`; whether it takes
  any bytes there is **[measure: S6]**. `verify_user` is the flag 0x04 in the key. Screen H1.
  With several security keys plugged in, the user touches one to choose it and again to sign. A key that only speaks U2F can't sign.
  Only applications that begin with `ssh:` are signed for; a key file that names another, such as a website's or our vault's, is refused.

### 5.4 A certificate from HashiCorp Vault

A new ed25519 key pair for each connection, in memory only, signed by `VaultClient::ssh_sign` with the user as principal and `DEFAULT_SIGN_TTL` (10 minutes). Extensions: `permit-pty` and `permit-port-forwarding` as
`SignRequest::new` has them, plus `permit-agent-forwarding` and `permit-X11-forwarding` if the connection forwards them. Critical options (`force-command`, `source-address`) are shown before connecting, once for each set (I3). A reconnect
makes a new one. If Vault's sign-in has ended: question 5 of B3.

### 5.5 Passwords and questions

- **Stored password**: `password` if offered. If only `keyboard-interactive` is: the first round with exactly one prompt whose answer is hidden gets the stored password, once in an attempt; every other round goes to the user.
  Most servers with PAM and `PasswordAuthentication no` ask just that, and the same server would have got the password anyway.
- **Nothing to send** is an answer too: a round without prompts, or Enter where a push to the phone is waited for. Shared memory of 0 bytes does not exist, so `Answers` then goes with `Extra::Nothing` (3.2). For `password` an empty text makes no sense: the window keeps Connect
  unavailable, and an entry of the vault that is empty is "no password saved".
- The password goes as `Extra::Secret` the moment the step starts, and is dropped here at once. It is never kept for a reconnect if the user typed it: it is asked for again. One from the vault is read again.
- **Questions of the server**: `Questions` with `more: true` (over 8 prompts, or a text over its bound) ends the connection: "web-01 asks too much at once." A round with no prompt is answered at once (RFC 4256 section 3.2 asks for it) and its text shown in the log.
  The title is ours, the text is the server's, in a box that says so; no link in it can be pressed.
- **Banner**: shown in the log and, if the sign-in then fails or asks, folded under "web-01 says" in that card. Not on every connection: banners are legal notices, and the terminal shows the real greeting.
- "Keep it in my vault": stored only after `SignedIn`.
- **No answer within the limit** (`Tried::NoAnswer`) ends the connection. russh still waits for that answer, so nothing else could be sent.

### 5.6 When the server did not wait

If the connection ended while a question was open, and the user answered yes, the main process connects again by itself, **once**, and goes on with what was decided (the host key is saved or trusted once; the password just typed is used once and then dropped).
A second time it is an error: "web-01 closed the connection while it waited."

## 6. The way to the server

### 6.1 Jump hosts: a worker for each

ARCHITECTURE 2.2 had all hops in one worker. Then a bastion that takes its worker over reads the next server's password, and everything after it. With OpenSSH's `-J` each hop is a process of its own, and so it is here:

```
server A ◄─tcp─► worker A ── direct-tcpip to B ──► relay (main) ──► worker B ◄─ SSH to B, inside ─►
```

- The main process starts worker A, signs in there, makes a **way** and sends `OpenWay` to A and `Stream` with `Connect` to B. What A sees is B's encrypted connection; what B's worker sees of A is nothing.
- The way is two stream pairs with a copy between them (`broker::Way`), on Linux and macOS too: the workers share no socket, so no handle can pass from one to the other. The cost is one copy; **[measure: S1]**.
- A worker gets its own credential only, and its approvals are its own. A hop opens no terminal, no files and no tunnels, whatever its connection's settings say: those belong to a session with it.
- At most 8 hops (`MAX_JUMP_HOPS`), so at most 9 workers for a tab. What one takes is measured in S1. A hop's worker is started as `SessionKind::SshHop` and keeps the limit of 128 open files (10.1).
- **Tabs share a hop** (`core/src/ssh/hops.rs`), so a bastion asks for its code from the phone once. Two hops are the same when the whole way to them, the host, the port, the effective user, the sign-in (which credential, key file, role or `Ask`) and the host-key settings are the same, and the
  proxy command of the first. A new tab is then one more `OpenWay`. The hop ends with its last user; 32 ways at most, the next one makes a second hop. A second tab that comes while the first is still signing in waits for it and sees its steps.
  - Nothing is asked less: the tab's own connection and every hop on its way need their approvals, and each credential its allowance (5.1), also where the hop is there already.
  - A hop whose key was trusted **once** is shared only with duplicates of the tab that trusted it.
  - When a shared hop is lost, every tab behind it is; each reconnects by itself (7.4), and the first makes the new hop for all.
  - What a tab behind it can do to another: fill the shared connection, and no more. What the hop's server sees is as before, one encrypted connection more.
  - The setting **Share jump hosts between tabs**, on, in Settings › Sessions (`[sessions] share_jump_hosts`). Off, each tab makes its own. A change counts for connections made after it.
- An end of a hop ends what is behind it: the reason shown is the first hop's ("bastion-01 closed the connection").
- **RDP and VNC** with a jump host use the same: `SshRoute::open(target)` gives their worker a relayed stream.

```rust
// crates/broker/src/way.rs
pub struct Way { /* both ends of a worker-to-worker stream, and the copy */ }
impl Way {
    pub fn new() -> io::Result<(Handover, Handover, Way)>;
    /// Between a worker and something of this process (a program, the X display).
    pub fn to(other: impl AsyncRead + AsyncWrite + Send + Unpin + 'static) -> io::Result<(Handover, Way)>;
    /// Half closes are passed on. At most 64 KiB wait in each direction.
    pub async fn run(self);
}
// Handover gains `kind: StreamKind`. Ways count in `Relays` (`MAX_RELAYS`, 10.1).
```

### 6.2 `ProxyCommand`

- **Run by the main process**, in the broker, after the approval that shows the command. It is the user's own program (`nc`, `cloudflared`, `aws`), which needs the user's network, files and sign-ins. Confined it could do nothing; it is as free as if the user had typed it, and the approval says "Runs a command on this computer".
- **Without a shell.** The command is split into words by the rules of `crates/ssh-config` (quotes `'`, `"`, backslash; on Windows the backslash is an ordinary character outside quotes). Then the tokens are replaced **inside** their word, and a word is never split again. OpenSSH gives the line to `$SHELL -c "exec …"` (`sshconnect.c`); so a command with
  `|`, `>`, `$(`, `&&` or `~` at the start of a word does not work here, and the editor says so when it is typed: "Asya Connect runs this without a shell. Put a script around it."
- **The tokens** are those of OpenSSH's `expand_proxy_command` [ossh-connect]: `%h` the host, `%n` the host as given, `%p`, `%r` the user, `%k` the host-key alias or else `%n` (its manual leaves that one out), `%%`. Any other is refused, `%u` too, as there.
  For a saved connection `%n` is the same as `%h`: its `host`. **Never the connection's own name**: that is not in the digest of its powers, so whoever may write a shared source could rename it to an option and change an approved command. In quick connect through `~/.ssh/config` it is what the user typed.
- **A value that begins with `-` is refused**, wherever in its word it stands, as the program could read it as an option (CVE-2023-51385 was of this kind). The user, the host and the alias are checked when they are read, too; this does not rely on it. A value that is empty or holds a control character is refused too, and on Windows one that begins with `/`. The program's own name may have no token but `%%`.
- **Which program**: the first word is made into a full path before anything starts, and that path is what is started. A word with a divider must be a full path; any other is looked for in the folders of `PATH` that are full paths, **never in the current folder** and never, on Windows, beside our program.
  On Windows the name that was found is looked at again as the disk has it: without the dots and spaces at its end, which Windows ignores, it must end in `.exe` or `.com`. **Never `.bat` or `.cmd`**, whose arguments `cmd.exe` reads a second time (CVE-2024-24576, and CVE-2024-43402 for `x.bat. `). A word without an ending gets `.exe`. It starts in the home folder.
  It is looked for only after the approval, in `run_proxy`. On Windows a program of another computer (`\\server\share`) is refused by its name, as only to look at it signs in there.
- It gets the limit of open files that Asya Connect was started with. Its environment is the main process's without `ASYA_CONNECT_*`, the activation tokens and `LD_PRELOAD`-like variables of our package. None has to be put back, as our packages set none that the user had; the AppImage's own (`APPIMAGE`, `APPDIR`, `ARGV0`, `OWD`) are left out. In a Flatpak it runs inside the sandbox of the package, where most such programs do not exist: the error says so.
- Standard input and output go through `Way::to`; standard error line by line into the log, 200 lines of 500 bytes, made plain.
- It ends when the connection does: its input is closed, after 2 s its group is ended (Linux and macOS: own process group, `SIGTERM`, then `SIGKILL` after 2 s; Windows: a job with kill-on-close, which also holds when we die). On Windows nothing can be asked to end, so the job is ended after the first 2 s. A program that leaves its process group (`setsid`) is not ended.
- `jump` and `proxy_command` exclude each other (source-format). A hop may have one: only the first of a way, as all others are reached through a channel.

```rust
// crates/broker/src/program.rs, program/{unix,windows}.rs
// As written it has `check` for the editor, and `run_proxy` may be called only for the very command the user approved: the broker does not ask.
pub struct Tokens<'a> { pub host: &'a str, pub typed: &'a str, pub port: u16, pub user: &'a str, pub alias: Option<&'a str> }
pub struct ProxyCommand { program: String, arguments: Vec<OsString> }
impl ProxyCommand { pub fn new(command: &str, tokens: &Tokens<'_>) -> Result<Self, ProxyCommandError>; }      // looks at nothing; `run_proxy` finds the program
pub struct RunningProxy { /* ends the program when dropped */ }
impl RunningProxy { pub async fn exited(&mut self) -> ProgramExit; pub async fn next_line(&mut self) -> Option<String>; }
pub fn run_proxy(command: &ProxyCommand, home: &Path) -> Result<(Handover, Way, RunningProxy), ProxyCommandError>;
```

## 7. The life of a session

### 7.1 One connection, several channels

Terminal, files and tunnels share one connection and one worker. SFTP is opened when Files is first shown.

- **Split** and **Duplicate session** open another terminal on the same connection: no new sign-in, no second code from the phone. At most 4. **They share one bound of cells**, `MAX_SCROLLBACK_CELLS` (549 MiB): each may have that divided by their number, so 24, 12, 8 or 6 million, and 10,000 lines at 600 columns fit in the least. When one is opened the others lose their oldest lines beyond it; when one is closed they may grow again. The fifth, or a server that refuses another (`MaxSessions`, 10 in
  OpenSSH), gives a new connection by itself. **Connect as someone else…** always does.
- A tab shows terminals; the connection ends when its last terminal is closed. Closing a tab asks only if a file is being sent or a tunnel is in use (I1).
- The shell ended by itself (`TerminalClosed`): with status 0 its tab closes as in every terminal; otherwise the output stays under a line "Ended with status 127" and Enter closes it. A connection without terminals but with a transfer in progress stays until that is done.
- A server without a shell (a tunnel-only account): `TerminalFailed(Prohibited)` is shown in the terminal's place; files and tunnels go on.

Requests for a terminal (RFC 4254 section 6.2): `pty-req` with the type (default `xterm-256color`), size in cells and pixels, no terminal modes but `VERASE` 127 and `IUTF8` 1; `env` `LANG` is not sent (OpenSSH sends it only by configuration, `SendEnv`), only `COLORTERM=truecolor`; then
`auth-agent-req@openssh.com` and `x11-req` if given; then `shell`. With `want_reply` on all but `env`; a refused `pty-req` is an error, and its answer is waited for before the shell or command starts, which could otherwise run without its terminal.

### 7.2 Limits of time

| What | Limit | Where |
| --- | --- | --- |
| Name and TCP connection | the setting, 15 s (5 to 120) | `Timeouts::connect` and `attempt` of the broker |
| First byte to the host key | the same value again | worker, `handshake_seconds` |
| A sign-in step without a question to the user | 60 s (PAM waits seconds after a wrong password; a directory can be slow) | worker |
| A question to the user | none of ours; the server ends it. An agent's use: 30 s | |
| A signature | 120 s: agent or touch | main |
| A channel | 15 s | worker |
| SFTP, one request | 30 s from when it was **sent**, and anew with each answer to one sent before it; flushing and closing 5 minutes. A late answer is accepted. More than 128 late requests, or a server that takes nothing for 30 s, end the file service | `crates/sftp` |
| Goodbye | 2 s | session's grace |

### 7.3 Tasks and memory in the worker

`current_thread` runtime, as today. One task for russh's own loop; **one reading task for each channel**, as russh's loop waits for a channel whose queue of messages is full and then stands still for all.

- What is no data (window changes, requests, end, close) the task takes at once. **Data it takes only while its own queue has room**: a piece it has taken it holds until there is room **or** the channel ends. russh gives window back only as data is read (since 0.67), so this channel's window runs dry and the others go on.
- While it holds a piece, what lies behind it waits too, as russh has one queue for a channel, and that one is bounded by its number of entries. Data that follows data is joined into one entry, and a window change that finds no place is dropped (`try_send`), which does no harm. But data behind a window change needs an entry of its own, and when there is none left
  russh stands still for everybody. A program that sends much and reads nothing could bring that about. So `channel_buffer_size` is 1,024 and not 100: 512 KiB of window can't fill it that way unless the server sends pieces of a few hundred bytes. **[measure: S4]**
- **Writing** is done with the channel's own writer (`Channel::make_writer`), which waits for window before it gives the session anything. `Handle::data()` is never used: data without window stays in russh's session, which then takes nothing from any channel until the server makes room.
- Queues: terminal 1 MiB, every other 256 KiB. **The window is 512 KiB for every channel**, as russh has one for all (2.1). What it costs: a download gets at most 512 KiB for each round trip, 25 MB/s at 20 ms and 5 MB/s at 100 ms; OpenSSH's 2 MiB is four times that. Uploads depend on the server's window.
  With a window for each channel upstream, terminals, SFTP and ways get 2 MiB, and the others 256 KiB.
- The terminal is fed in steps with a deadline of 5 ms between which the loop serves the others. **Only one terminal changes its width at a time**: the next waits until the first is finished (8.1).
- **Files** are read and written on one thread of their own (`std::thread`, started in `warm_up`), never in the loop: a slow disk or a network folder would hold up the terminal and the answer to the liveness check. Its queue holds 8 MiB or 256 pieces; when it is full, no more is asked of the server.
  `Progress` counts what was written, and `Done` comes after the file was flushed and **closed**.

**The sum**, in `crates/sandbox/src/memory.rs` as `HEAVIEST_SSH` beside the session with pictures, and with the same check when building:

| MiB | |
| --- | --- |
| 1,975 | all terminals together, while one changes its width (`memory_estimate`, 24 million cells) |
| 240 | 301 channels (256 connections, 32 of X11, 8 of the agent, 4 terminals, SFTP), each 512 KiB of window and 256 KiB of queue, and the terminals' larger ones |
| 301 | what the server may send on top while keys are exchanged anew (russh: twice the windows) |
| 24 | two transfers with 4 MiB under way each, the file thread's queue, a page of a listing |
| 130 | the file thread: its stack (2), and what glibc reserves for its first allocation (128 for a moment) |
| 512 | everything else, as in the other sum |
| **3,182** | of 4,096 |

It is for an honest server. A hostile one can make its channels cost more (russh counts up to 33 times the window for data that changes its kind with every byte); then the worker reaches its limit and ends, and with it that server's own session.

### 7.4 Reconnecting

What ended decides:

| What | By itself? |
| --- | --- |
| `Lost`: `Closed`, `Reset`, `TimedOut`, `Silent`, after a successful sign-in | yes, if the setting is on |
| The server said goodbye (`ByServer`) with code 11, or the shell ended | no: somebody did that |
| Sign-in refused, host key refused, changed or revoked, approval withdrawn | no |
| Stopped by the sandbox, ended unexpectedly | no (I3); Reconnect starts a **new worker** |

- Waits: 2, 8, 15, 30, 60 s; five tries, then `disconnected` stays with Reconnect. "Reconnect now" tries at once. The count starts anew after a connection that lived a minute.
- **The worker stays** after `Closed`, `Reset`, `TimedOut`, `Silent` and `TooSlow`: terminal, scrollback, selection and search go on working on what is there. It is given a new stream and a new `Attempt`. The host key is checked and the sign-in made as at first.
- **It gets no further stream** after `HostKeyRefused`, `BadSignature`, `NotSsh`, `Protocol`, and when the verdict was `Changed` or `Revoked`: something that isn't the server talked to it, and a fault in it may have been used. Its terminals stay to be read, copied and saved.
  Reconnect opens a **new worker in a new tab** beside it; the old tab keeps its text until it is closed.
  What is left: somebody who took a worker over and then only closes the connection is still in it at the next attempt (10.5 of ARCHITECTURE). Starting anew each time would lose the scrollback at every loss of the network.
- **Nothing pops up.** A try that needs the user (password, code, passphrase, locked vault, touch) stops with the banner: "web-01 is there again. Sign in." and the question opens when the tab is in front or its button pressed.
- All hops before the lost one that still stand are used again; the ones behind it are new. A hop has no terminal to keep, so a lost hop always gets a new worker.
- After signing in, every terminal gets a new shell. `Terminal::restart` (8.6) leaves the other screen, switches every mode off, and writes a line: `── Connection lost · connected again after 45 s ──` (the worker knows no time zone). What ran on the server has ended; `tmux` is the answer to that, and the guide says so.
- Tunnels that were open open again under the same ports: their listeners stay open during the tries, and a program that connects meanwhile is closed at once. Transfers go on (9.4).
- An added tunnel, "trust once" and the split stay, as they belong to the tab.

### 7.5 Silence, sleep and another network

- **When something last came** is counted by ourselves: the stream given to `russh::client::connect_stream` is wrapped (`crates/ssh/src/counted.rs`), and the wrapper keeps the bytes and the time of the last one, each way. russh doesn't tell (2.1).
- **Keep-alive** 30 s × 3 (the connection's fields): after every 30 s in which nothing came, `Handle::send_keepalive(true)` sends `keepalive@openssh.com`, and **after 90 s without a byte the connection is `Silent`**: `every × missed`, what ssh_config(5) says and DESIGN shows. russh's own is off
  (`keepalive_interval: None`): it ends one interval later, at 120 s, as OpenSSH's own code does. With `missed` 1 the question goes out after half the time. 0 switches it off. Only from the sign-in on. Sending is never waited for: during a new key exchange russh takes nothing.
- **Typing into nothing**: if the user typed or pasted and nothing came for 5 s, one keep-alive is sent at once; while nothing comes, `Quiet { seconds }` at 10 s and then every 5 s. The header then says "No answer for 20 s" (`session-panels`). The connection is not ended for it.
- **Sleep**: the main process looks every 5 s at the wall clock and the steady clock. If they moved apart by more than 15 s, or the look itself came more than 15 s late (Windows' steady clock goes on during sleep), the computer slept: `Probe { seconds: 10 }` to every session: a keep-alive, and if the counter stands still for 10 s it is `Silent`, and it reconnects. **[measure: S8]**
- **Another network** is not watched: a changed address makes the old connection silent, which the two rules above find while the user works. Watching would need a part for each system and says nothing sure (a VPN that comes up breaks some connections and not others).

### 7.6 The main side

```rust
// crates/core/src/ssh/mod.rs
pub struct SshService { /* sessions, broker, known hosts, credentials, state, preferences */ }
impl SshService {
    pub fn new(parts: SshParts) -> Self;
    /// Everything of section 5.1, then the hops. Returns at once; everything else comes as events.
    pub fn open(&self, what: OpenSsh) -> (SshSession, SshEvents);
    /// For RDP and VNC: the way through a connection's jump hosts to `target`, as a stream for another worker.
    pub fn route(&self, hops: RouteRequest, target: broker::Target) -> (SshRoute, RouteEvents);
    /// "Test connection" (E5): everything up to signed in, then it ends. It asks as `open` does and remembers no approval. No hop is shared. The connection need not be saved.
    pub fn test(&self, connection: Arc<ResolvedConnection>) -> (TestRun, TestEvents);      // dropping TestRun stops it
}
pub struct SshParts { pub sessions: SessionManager, pub broker: Broker, pub known_hosts: KnownHosts, pub credentials: Arc<Credentials>, pub state: Arc<state::Store>, pub preferences: watch::Receiver<SshPreferences> }
pub struct OpenSsh { pub connection: Arc<ResolvedConnection>, pub size: TerminalSize, pub as_other: bool, pub without: Vec<PowerKind> }      // `without`: after "Connect without them"
pub struct RouteRequest { pub hops: Vec<ResolvedHop> }
/// Values, given by whoever has the settings (`crates/settings`) and the overrides of `crates/state`.
pub struct SshPreferences { pub connect: Duration, pub reconnect: bool, pub share_hops: bool, pub downloads: DownloadFolder, pub name_clash: NameClash,
    pub scrollback: u32, pub palette: Palette, pub ask_agent_use: bool }

#[derive(Clone)] pub struct SshSession { /* dropping the last one ends it */ }
impl SshSession {
    pub fn answer(&self, question: QuestionId, answer: Answer);
    pub fn terminal(&self, id: TerminalId, command: TerminalCommand) -> Result<(), NotNow>;
    pub fn new_terminal(&self, size: TerminalSize) -> TerminalId;
    pub fn close_terminal(&self, id: TerminalId);
    pub fn frame(&self, id: TerminalId) -> Option<Arc<GridModel>>;
    pub fn save_output(&self, id: TerminalId, to: PathBuf);
    pub fn files(&self) -> Files;            // 9
    pub fn tunnels(&self) -> Tunnels;        // 10
    pub fn log(&self) -> SessionLog;
    pub fn reconnect(&self);  pub fn stop_trying(&self);  pub fn close(&self);
}
pub enum SshChange {
    Step(ConnectStep),                       // for the connecting card: hop, what, state
    Question(QuestionId, Question),
    QuestionGone(QuestionId),
    Connected(Identity),                     // for the header; again when one of its warnings changes
    Terminal(TerminalId, SessionEvent),
    TerminalEnded(TerminalId, Exit),
    Lost(LostState),
    Files(FilesChange), Tunnel(TunnelKey, TunnelState),
    Quiet(Option<Duration>), Log(u64),
    Ended(SshEnd),
}
```

Files: `mod.rs` (service), `resolved.rs`, `types.rs` (the types below), `session.rs` (the task of one session), `hop.rs` (one worker from `Connect` to signed in), `hops.rs` (sharing them, 6.1), `peer.rs` (3.2's rules), `plan.rs`, `hostkey.rs`, `reconnect.rs`, `log.rs`, `words.rs` (11), `tunnels.rs`,
`forwarding.rs`, `files.rs`, `transfers.rs`, `local.rs`. `core/session.rs` gains `Session::send(ProtocolBytes, Extra)`, `Session::give_relayed(Handover)` and `SessionEvent::Protocol(ProtocolBytes)`; the pings and the end stay as they are.

**What a connection came to** (`resolved.rs`). Owned, so that a session needs neither the index nor a source, and a file that changes meanwhile changes nothing in it:

```rust
pub struct ResolvedConnection {
    pub name: String,                     // as every question and card calls it; for quick connect what was typed
    pub from: CameFrom,
    pub hops: Vec<ResolvedHop>,           // outermost first, MAX_JUMP_HOPS at most
    pub end: ResolvedHop,
    pub terminal_type: TerminalType, pub environment: Vec<(String, String)>, pub command: Option<String>,
    pub start_folder: Option<ServerFolder>,
    pub forward_agent: bool, pub x11: Option<X11Access>,      // Untrusted, Full
    pub tunnels: Vec<Tunnel>,
    pub powers: Vec<ConnectionPowers>, pub sends: Vec<AllowedCredential>,      // what has to be allowed (`Effective::approvals`), owned
    pub config_powers: Vec<ssh_config::Power>,       // quick connect: what ~/.ssh/config does on this computer
    pub notes: Vec<NotUsed>,              // settings of ~/.ssh/config that are not followed (`not_used` and `unevaluated` of every host on the way), for the log and the card
}
pub struct ResolvedHop { pub of: Option<ConnectionRef>, pub name: String, pub target: broker::Target, pub typed: String, pub user: Option<UserName>, pub sign_in: SignInBy,
    pub host_keys: HostKeySettings, pub keep_alive: KeepAlive, pub proxy_command: Option<model::ProxyCommand> }      // the command only in the first
pub enum CameFrom { Saved(ConnectionRef), Typed, UsersConfig }
/// `model::SignIn`, owned, and OpenSSH's way for quick connect.
pub enum SignInBy { Credential(CredentialName), VaultCertificate(VaultCertificate), Agent, KeyFile(KeyPath), Ask,
    AsOpenSsh { files: Vec<PathBuf>, certificates: Vec<PathBuf>, agent: WhichAgent, only_these: bool } }      // lives in crates/credentials
pub enum WhichAgent { Users, At(AgentAddress), None }

pub fn of_saved(at: ConnectionRef, index: &ConnectionIndex<'_>) -> Result<ResolvedConnection, CannotResolve>;
/// `user@host:port` as typed, looked up in ~/.ssh/config if that is there.
pub fn of_typed(typed: &QuickConnect, config: Option<&SshConfig>) -> Result<ResolvedConnection, CannotResolve>;
pub enum CannotResolve { Jump(JumpError), NotCurrent, Config(ConfigError), Undecided(&'static str), Refused(&'static str) }
```

**What the user is asked and answers** (`types.rs`):

```rust
pub enum Question {
    Approve(ApproveAsk),                  // B1: each connection of the way with its powers, what changed, the credentials to send; `optional`: the powers it can do without
    HostKeyNew(HostKeyAsk), HostKeyAnnounced { ask: HostKeyAsk, announced: SystemTime }, HostKeyChanged { ask: HostKeyAsk, saved: Vec<SavedKey> },
    Password { hop: String, user: Option<String>, again: bool, can_keep: bool },
    Server { hop: String, questions: Questions, again: bool },
    Passphrase { hop: String, key: KeyLabel, again: bool }, Unlock { hop: String, name: CredentialName }, SetUp { name: CredentialName }, VaultSignIn { server: String },
    CertificateLimits { hop: String, limits: Vec<CertificateLimit> }, Touch(fido::Step), Pin(fido::PinPrompt),
    AgentUse { hop: String, key: KeyLabel, purpose: Purpose },                    // 10.5
    FileThere { job: TransferId, name: String, here: FileFacts, coming: FileFacts, others: u32, upload: bool },
    Download { name: String, files: u64, bytes: u64, complete: bool },            // a folder: 9.3
}
pub struct HostKeyAsk { pub hop: String, pub on_the_way_to: Option<String>, pub target: String, pub alias: Option<String>, pub key: PublicKey, pub certificate: Option<CertificateOutcome>, pub older: bool }
pub enum Answer {
    Cancel,                               // fits every question; each has it as its safe answer
    Yes,                                  // HostKeyAnnounced, CertificateLimits, AgentUse, Unlock, SetUp and VaultSignIn (done elsewhere, go on)
    Approve, ConnectWithout,
    Trust, TrustOnce, Replace { typed: String },
    Password { user: Option<String>, password: SecretBytes, keep: Option<KeepAs> }, Server(Vec<SecretBytes>), Passphrase(Typed), Pin(fido::Pin),
    File { what: Existing, for_the_rest: bool },      // Skip, KeepBoth, Replace
    Download { keep_permissions: bool },
}
```

An answer that doesn't fit its question, or comes for one that is gone, does nothing and is logged. `Replace` is compared here, and not in the window.

**What the window shows**:

```rust
pub struct ConnectStep { pub hop: u8, pub hops: u8, pub name: String, pub what: StepKind, pub state: StepState }      // StepKind: Resolve, Connect, HostKey, SignIn, Terminal; StepState: Running, Done, Waiting, Failed
pub struct Identity { pub user: String, pub server: Plain<255>, pub host_key: HowChecked, pub signed_in: HowSignedIn, pub algorithms: Agreed, pub warnings: Vec<HeaderWarning> }
pub enum HeaderWarning { SignedInWithout(Named), OlderHostKey, FullX11, WeakerIsolation }          // Named: Key, Password, Certificate
pub struct LostState { pub why: SshProblem, pub since: SystemTime, pub tries: u8, pub next: Option<Instant>, pub waits_for_user: bool, pub new_tab: bool }   // next: None after the last try; new_tab: 7.4
pub enum SshEnd { ByUser, ShellEnded(Exit), ByServer { code: u32, text: Plain<512> }, NotConnected(SshProblem), Stopped(EndCause) }
pub struct TunnelRow { pub key: TunnelKey, pub tunnel: Tunnel, pub state: TunnelState, pub added_here: bool, pub network: bool }      // network: others can reach it, 10.7's hint
pub struct NewTunnel { pub listen: Endpoint, pub forward: Forward, pub description: Option<Description> }
pub enum TunnelRefusal { NotAllowedThere, TargetRefused, TargetNotFound, TargetSilent, PortNotGiven, NoRight, AddressNotHere }
pub enum TunnelProblem { TooMany, SamePlace(TunnelKey), Name }                // a name other than localhost to listen on
/// What went wrong, with its values; 11 has the words. Everything a card, a banner or a row can say.
pub enum SshProblem {
    Broker(ConnectError), Handshake(HandshakeProblem), NotSsh, ClosedAtOnce, OnlyOlderHostKeys, OnlyOlderRsa,
    HostKey(HostKeyProblem),              // Cancelled, Changed, Revoked, RevocationUnreadable, OwnFileDamaged, NotSaved(KnownHostsError), ChangedDuring
    Hop { name: String, what: Box<SshProblem> }, WayRefused { hop: String, why: ChannelRefused },
    Proxy(ProxyCommandError), ProxyEnded { exit: ProgramExit, last: Option<String> },
    Refused { how: HowSignedIn, left: MethodSet }, TooManyKeys { held: u16 }, OtherMethod { left: MethodSet }, NoAnswer, AsksTooMuch, ClosedWhileAsking,
    Credential(CredentialError), Certificate(CertificateError), SecurityKey(FidoError), Agent(AgentError),
    Lost(Lost), NoTerminal(ChannelRefused), NoSftp(NoSftp), File { name: String, what: FileFailure }, Local { name: String, what: LocalError },
    Tunnel(TunnelRefusal), PortTaken { port: u16 }, Display(DisplayError), TooManyConnections, Resolve(CannotResolve), Worker(EndCause),
}
/// For the log's "Everything". The worker says only that; names and numbers are added by the main process.
pub enum NoteCode { NoPostQuantum, StrictKex, KeysExchangedAnew, KeepAliveSent, KeepAliveAnswered, BannerDropped, PtyRefused, EnvironmentRefused, ShellRefused, AgentRefused, X11Refused,
    ChannelRefusedByUs(ChannelKind), ForwardWithoutTunnel, SftpVersion(u32), LinksNotRead, ListingCut, MessageTooLong, WindowsFull }      // in ssh-wire
```

**`~/.ssh/config` in quick connect.** The user typed a name that `ssh` knows, so it should do what `ssh` does, and say where it doesn't. What changes the computer or opens a port is a power and is asked about (B1, "Your ~/.ssh/config…"); the answer is kept in local state by a digest over the host, port, user and powers of the whole way (`ResolvedHost::approval_digest`, A8; `Store::approve_config`, `is_config_approved`, A3), so a change asks again. Each list of files that is set is one power, an empty one for `none`; the digest is `asya-connect-ssh-config-v2`. Each keyword is **used**, **noted** (the log, and "3 settings of your
~/.ssh/config aren't used here" on the connecting card) or **refused** (no connection, as it would go another way than the user thinks):

| Keyword | Quick connect | Import into a source |
| --- | --- | --- |
| `HostName`, `Port`, `User`, `ProxyJump`, `ProxyCommand`, `HostKeyAlias`, the known-hosts files, `RevokedHostKeys`, `ServerAlive…` | used | used, as today |
| `IdentityFile` | used; without one OpenSSH's default files | the first one |
| **`IdentitiesOnly yes`** | used: only the keys and certificates of the files; the agent is asked only to sign with one of those. Without this an agent with many keys uses up the server's tries, which is why people set it | nothing to do: a saved connection that names a key uses that one alone. Without `IdentityFile` it is noted |
| `CertificateFile` | used, before the plain keys; one that no key fits is noted | noted, unless it is `<key>-cert.pub` beside the key, which is used by itself |
| `IdentityAgent` | used if it is a path or `SSH_AUTH_SOCK`; `none`: no agent. A refused path (`ResolvedHost::refused_agents`): no agent, noted | noted |
| `AddKeysToAgent` | noted. We add no key to an agent | noted |
| `PKCS11Provider`, `SecurityKeyProvider` | noted. They load somebody's library, and into the process with the vault; such keys work through an agent | noted |
| `GSSAPIAuthentication` and its kind, `HostbasedAuthentication` | noted | noted |
| `PreferredAuthentications`, `PubkeyAuthentication no`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` | noted | noted |
| `SetEnv` | used: `env` requests, 16 at most | noted |
| `SendEnv` | used for `LANG` and `LC_*` only, if it names them (Fedora and Debian do); any other is noted, as we don't send what is in our environment | noted |
| `RemoteCommand` | used: `exec` in place of the shell, in a terminal. Its tokens are replaced as `ssh` does. `RequestTTY no` is noted | noted |
| `LocalForward`, `RemoteForward`, `DynamicForward` with ports | used, as tunnels that start with the session | noted |
| the same **to or from a socket path** | noted: tunnels here are TCP | noted |
| `ForwardAgent` | `yes`: used, a power. A path or a variable: noted, off | noted |
| `ForwardX11`, `ForwardX11Trusted` | `ForwardX11 yes`: used, untrusted. `ForwardX11Trusted yes` is noted: full access is given in a saved connection only | noted |
| `StrictHostKeyChecking`, `UpdateHostKeys`, `VerifyHostKeyDNS`, `CheckHostIP`, `HashKnownHosts`, `KnownHostsCommand` | noted: keys are always checked and asked about (4) | noted |
| `HostKeyAlgorithms`, `CASignatureAlgorithms` (`ssh-rsa` too), `Ciphers`, `MACs`, `KexAlgorithms`, `Compression`, `RekeyLimit` | noted | noted |
| `ControlMaster`, `ControlPath`, `LocalCommand`, `EscapeChar`, `Tunnel`, `ConnectTimeout`, and every other of `NOT_CARRIED` | noted | noted |
| `Match` with `host`, `originalhost`, `user`, `localuser`, `final`, `all`, `tagged`, `command`, `sessiontype` | used | used |
| **`Match exec`, `localnetwork`, `version`, and `CanonicalizeHostname`** | not evaluated, and the block doesn't apply: noted. If it holds a `ProxyJump`, `ProxyCommand` or `RevokedHostKeys` that could apply (`ResolvedHost::undecided`): **refused**, with the keyword | the same: no connection is made of it |
| `RefuseConnection` | refused, with its text | left out |

`crates/ssh-config` has to carry what is new here: `identities_only`, `set_env`, `send_env`, `remote_command`, `forward_agent`, `forward_x11` and the three forwardings (part A8).

**The log** is a ring of 2,000 entries in memory: time, level (`Plain`, `Everything`, `Failed`), an enum with its values, written in words by `words.rs`. Host, user and file names are in it; passwords, keys, terminal content and answers cannot be, as no variant takes them. It goes to disk only by "Save as…".

## 8. The terminal

### 8.1 The path of a byte

```
channel ─► queue 1 MiB ─► Terminal::feed (5 ms steps) ─► take_frame ─► TerminalOutput ─► TerminalSession/GridModel ─► drawn surface
keys, paste, mouse ─► TerminalCommand ─► Terminal::handle ─► Outbox.to_remote ─► channel
```

Nothing new is decided about `crates/terminal` and `crates/terminal-wire` (ARCHITECTURE 4.4): the grid and the scrollback are in the worker, the window holds one checked screen, at most two frames are on their way, the scrollback is bound by cells. The
worker's part is the loop in `crates/ssh/src/terminal.rs`:

- feed while there are bytes **or** `output_pending` says so, with no bytes if there are none; between two calls the channel is answered, always, also when `feed` took nothing; send `take_replies` before the next input; a frame when the window has shown the last but one, at most every 8 ms;
- **Ctrl+C stays quick under `yes`**: input is looked at between steps, and what is queued is at most the channel's window (512 KiB) and the 1 MiB queue, under 50 ms of work at the 41 to 100 MB/s of M0. **[measure: S7]**
- a resize: `Terminal::resize` at once, then `window-change` (RFC 4254 section 6.7), the last size only, at most every 50 ms while the window is dragged. `window-change` does not wait for the terminal. With little scrollback the resize is finished when the call returns. With more (`RESIZE_NOW_CELLS`, 1,000,000 cells read and written) it is carried out by `Terminal::feed`, one step for each call whose deadline has passed, and `output_pending` stays true until it is finished. A step goes over the whole scrollback, an estimated 1 s at most **[measure: `step_costs`]**, so the worker answers its liveness check between two. Another `resize` meanwhile only changes the size it goes to. Until it is finished:
  - `feed` takes no output (it returns 0), so the queue fills and the server waits;
  - no frame and no title is made, and the window keeps the last picture. The next frame has the newest size and counts every resize;
  - a search is answered from the whole text; its match is let go by the next step, and the marks come with the next frame;
  - there is no selection and no link: a copy is answered with `NoSelection`, a link with none;
  - keys, text, pastes, the mouse and scrolling work.
- The window may have 64 resizes without a frame (`MAX_PENDING_RESIZES`), which is 3.2 s at one every 50 ms. When `TooManyResizes` comes, it keeps the newest size and sends it after the next frame.

### 8.2 The surface

`app/cpp/terminalsurface.{h,cpp}`, a `QQuickItem` with scene graph nodes, never QPainter (CLAUDE.md). It gets the `GridModel` of `SshSession::frame` through the bridge, as rows that changed.

- **Glyphs**: rasterised once by `QRawFont` from Ubuntu Sans Mono (bundled: regular, bold, italic, bold italic) into an atlas of 2,048 × 2,048 alpha textures, at most 4, the least used one emptied; emoji and missing signs by the system's fonts through `QTextLayout`, colour glyphs in an RGBA atlas. A sign is scaled down to its cells, never drawn outside them. No ligatures: they move what the grid says.
- **Layers**: backgrounds (one rectangle for each run), selection and search, glyphs, lines (underline, double, curly, struck through), cursor. Box drawing, block and braille characters are drawn as geometry, so that they meet without gaps at any size.
- **Sizes**: a cell is the font's advance and line height, rounded to physical pixels at the screen's scale. Columns and rows follow the item; the rest is margin. The font's size is in logical pixels as every size in DESIGN, 6 to 72, 13 at first (`settings::FontSize`); it isn't a size in points.
- **Cursor**: shape and blink from the user; a hollow box without focus.
- **Accessible**: role Terminal, the visible screen as text through `QAccessibleTextInterface`, output announced at most once a second; the same as what a screen reader gets from other terminals. **[measure: S7]** with Orca, NVDA, VoiceOver.

### 8.3 Colours

`Palette` in `terminal-wire` carries them; "Automatic" follows the window's light or dark. The schemes and their values are in DESIGN, "The terminal's colour schemes", which the owner may still change: two of our own, *Graphite dark* and *Graphite light* (the names `settings.toml` already has), each text colour at least 4.5:1 on its background except for black and bright black; *High contrast*, on black, each at least 7:1 but for black, which is offered while the window is in high contrast;
plus Solarized, Gruvbox, Nord and Tango. Their values were compared with each project's own file. They live in `crates/terminal-wire/src/palette.rs`, by name; a name that isn't there any more gives Graphite and says so, and the name is kept. A server may ask for colours (OSC 10, 11, 4) and is answered from the palette; it may change them for its own terminal.

### 8.4 Keys and input methods

- While a terminal has the focus every key goes to it, but for Asya Connect's own (Ctrl+Shift, on a Mac ⌘). `crates/terminal/src/input/keys.rs` encodes as xterm does.
- **Kitty's protocol and `modifyOtherKeys` stay off** (decided 2026-12-22): `alacritty_terminal` only keeps the mode, and an encoder of our own would need key releases and base layouts that Qt does not give alike on three systems. A program that asks gets no answer and uses xterm's keys, as in Terminal.app and PuTTY. Costs: Ctrl+Enter and Shift+Enter look like Enter.
- Input methods: the surface takes `QInputMethodEvent`; the text being composed is drawn at the cursor by the window and never sent; what is committed goes as `TerminalCommand::Text`. Dead keys and AltGr come the same way. AltGr is never taken for Ctrl+Alt (Windows, the Turkish layout). Option on a Mac types its characters; "Option is Alt" is a setting of `settings-keyboard`.

### 8.5 Mouse, copy, paste, links, bell

- **Mouse**: reported when the server asks; Shift keeps it for selecting. Double click a word, triple a line, Alt a block. The wheel scrolls, or is arrow keys on the other screen.
- **Copy**: Ctrl+Shift+C or ⌘C; "copy on select" is off; X11's and Wayland's primary selection is set on Linux when something is selected. **Copy everything** is `SelectionCommand::All` and `Copy`: over 16 MiB it says "That is 23 MB, too much for the clipboard. Save the output instead."
- **Paste**: the rule of 4.4 and board I1, as built in `terminal-wire::paste`.
- **OSC 52** stays refused, with the notice at most once a second. tmux on a server cannot reach the clipboard; the guide says to hold Shift.
- **Links**: OSC 8 as built. Plain addresses in the text are not made into links in v1.0.0. Ctrl (⌘) and a click opens; the target is shown under the pointer first.
- **Title**: shown in the tab's tooltip and the session header's second line, never in place of the connection's name.
- **Bell**: once a second, the mark on the tab; a sound only if set.

### 8.6 What `crates/terminal` got for it

Written as part A6 (2027-01-02), not built:

```rust
impl Terminal {
    /// For a new shell after a lost connection: ends what sequence is open, leaves the other screen, resets every mode, margins, character sets, colours and the
    /// keypad, keeps the scrollback, moves below the last line that holds something and writes `line`, made plain.
    pub fn restart(&mut self, line: &str);
    /// Scrollback and screen as UTF-8 text, wrapped lines joined, with an end after each line. Concealed text as in a copy. Called in pieces until it says 0.
    pub fn text(&mut self, from: &mut TextPosition, out: &mut Vec<u8>, most: usize) -> Result<usize, TextChanged>;
    /// The most cells of scrollback from now on, when the connection's terminals share `MAX_SCROLLBACK_CELLS` (7.1). The oldest lines beyond it go, in steps of `feed` as for a resize.
    pub fn set_cell_limit(&mut self, cells: usize);
    /// Whether a change of width is under way: the worker starts the next terminal's only after it.
    pub fn is_resizing(&self) -> bool;
}
pub enum TerminalCommand { /* … */ ClearScrollback }     // last variant; what CSI 3 J does, by the user
```

- `text` fails with `TextChanged` when output, a resize, trimming, a clear or a restart came between two pieces, which would give a wrong file: the worker feeds
  nothing meanwhile, and begins again on the error. With the alternate screen open it gives the primary screen and its scrollback.
- `restart` drops an open paste (its rest gets `PasteNotStarted`), waiting replies and saved titles. `is_resizing` is about the width only; trimming shows in
  `output_pending`.

"Save the output…" asks for a place with the file dialog; the main process makes the file and gives it with `SaveOutput`.

## 9. Files

### 9.1 The worker's part

The approved `sftp.png` is one list of the server's files beside the terminal with transfers below; there is no second list of local files. Local files come by drop, by **Upload** (file dialog) and go to the downloads folder. That holds.

```rust
// crates/ssh-wire/src/files.rs
pub enum FileCommand {
    Open,                                                     // the subsystem; answered by Ready
    List { job: JobId, path: RemotePath }, More { job: JobId },           // the next page only when asked for
    Look { job: JobId, path: RemotePath, follow: bool },
    Real { job: JobId, path: RemotePath },                    // SSH_FXP_REALPATH; "." is the home folder
    MakeFolder { job: JobId, path: RemotePath, mode: u32 },
    Rename { job: JobId, from: RemotePath, to: RemotePath, replace: bool },
    Remove { job: JobId, path: RemotePath, folder: bool },    // one thing; a tree is taken apart by the main process
    Set { job: JobId, path: RemotePath, follow: bool, mode: Option<u32>, modified: Option<u32> },
    /// From the server into the File it carries, beginning at `offset`.
    Get { job: JobId, path: RemotePath, offset: u64, expected: Option<Mark> },
    /// From the File it carries into a new file, or on into what an earlier one left. A new one is made 0600; `mode` and
    /// `modified` are the final ones, set by the open file (`FSETSTAT`) after the last byte and before the close. `Done` says with
    /// `mode_refused` and `modified_refused` what the server did not take.
    Put { job: JobId, path: RemotePath, partial: Option<Partial>, mode: u32, modified: Option<u32> },
    Stop { job: JobId },
}
pub enum FileEvent {
    Ready { version: u32, limits: Limits, can: Extensions, home: RemotePath },
    Failed { why: NoSftp },                  
    Page { job: JobId, entries: BoundedVec<RemoteEntry, 256>, last: bool },
    Found { job: JobId, entry: RemoteEntry }, RealPath { job: JobId, path: RemotePath },
    Progress { job: JobId, bytes: u64 },                      // all before it has arrived, without a gap; 4 a second at most
    Done { job: JobId, bytes: u64, mode_refused: bool, modified_refused: bool, left_behind: Option<RemotePath> },      // left_behind: the replaced file, if it could not be removed; the local file is flushed and closed by now
    Trouble { job: JobId, what: FileFailure, bytes: u64, partial: Option<Partial> },
}
/// What an upload left: `offset` bytes arrived without a gap, `sent` were on their way; offset > 0 and sent >= offset.
pub struct Partial { pub offset: u64, pub sent: u64, pub owner: Option<(u32, u32)>, pub modified: Option<u32> }
pub struct RemoteEntry { pub name: RemoteName, pub kind: RemoteKind, pub size: Option<u64>, pub mode: Option<u32>, pub uid: Option<u32>, pub gid: Option<u32>, pub modified: Option<u32>, pub link: Option<RemotePath> }
/// A page holds as many entries as fit one message.
pub enum RemoteKind { File, Folder, Link { to: LinkTo }, Other }      // LinkTo: File, Folder, Nothing, Unknown: what STAT says
pub struct Limits { pub packet: u32, pub read: u32, pub write: u32, pub handles: Option<u32> }
pub struct Extensions { pub posix_rename: bool, pub fsync: bool, pub hardlink: bool, pub statvfs: bool }
pub enum NoSftp { Refused, NotSftp { text: bool }, TooOld { version: u32 }, Ended, NoAnswer }
pub struct Mark { pub size: u64, pub modified: Option<u32> }
pub enum FileFailure { NotFound, Denied, Exists, NoSpace, NotSupported, Changed, LocalDisk(i32), Timeout, Lost, Server { code: u32, text: Plain<256> },
    NotAFile, TooLarge { most: u64 }, Busy, BadPath, Nonsense, Displaced { at: RemotePath }, Short { stated: u64, arrived: u64 } }      // Displaced: not replaced, and the old file lies at `at`
```

Version 3 follows links when it opens a file and has no flag against it. So an upload goes on only in a file that `LSTAT` shows as a regular one with the remembered owner, a possible size and a possible time, and that `FSTAT` on the open handle shows as
the same. Nothing is written before. Every difference is `Changed`. `Set` follows a link only with `follow`, for a link the user chose as one. Without it, `lsetstat@openssh.com` is used where the server has it (OpenSSH since 8.0). Where it is missing, or fails without a reason (old C libraries can't change rights that way), the thing is looked at
again and `SETSTAT` is used. Rights and time of an upload go by the open file, the time after everything that changes it. What a server refuses there is tried by the path once the file is closed, without following a link and only on a regular file of the same length and owner. The three steps of a replacement follow no link, but have only names.

```rust
// crates/sftp: no russh, no tokio runtime of its own
pub mod wire { pub fn decode(packet: &[u8], expects: Expects) -> Result<Answer<'_>, WireError>; pub fn encode(request: &Request<'_>, id: u32, out: &mut Vec<u8>); }
pub struct Client<S> { /* … */ }
impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub async fn start(stream: S, limits: ClientLimits) -> Result<(Self, ServerInfo), SftpError>;       // INIT, VERSION, limits@openssh.com
    pub async fn run(self, requests: mpsc::Receiver<Job>) -> SftpError;                                  // one task owns the stream
}
pub struct Files { /* clone: a handle to the task */ }     // list, look, real_path, make_folder, rename, remove, set, get, put
```

Before a file is opened, STAT says whether it is one: opening a pipe would stop the server. Two transfers run and a third waits; eight folders can be open. A download
is given out in the file's order. An upload from the start makes a new file and never writes into one that is there, so what a lost transfer left is removed first.
Without `posix-rename@openssh.com` the old file is first moved aside as `.name.N.old`; if it can't be put back or removed, the answer says where it lies.

Limits: a packet of at most 256 KiB (OpenSSH's own); 32 KiB a read or write, or `limits@openssh.com` up to 255 KiB; **64 requests or 4 MiB in flight** for a transfer, whichever is less, beginning with 4 and doubled while answers come (an old server with slow disks is not flooded); two transfers at a time; a handle the server makes longer than 256 bytes is refused (draft section 6.2).
An answer with an unknown id, a longer read than asked for or a name with `/`, NUL or nothing in it ends SFTP ("web-01's file service sent something that isn't SFTP"); the terminal goes on. Text that a shell's start file writes into the SFTP channel is the usual cause: if the first four bytes are
letters, the message says so.

**Where Files opens**: in the connection's `start_folder`, else the home folder. The main process asks `Real` and `Look` for it (a path that doesn't begin with `/` counts from the home folder). If it isn't there, isn't a folder or may not be read, the home folder opens and a line above the list says
"/srv/www isn't there. This is your home folder." (`FilesChange::OpenedHome { wanted }`).

**Hidden files**: names that begin with a dot come with the page like any other. The window leaves them out while "Show hidden files" is off (the setting, or this connection's own choice) and says how many: "12 hidden". "Show hidden files" in the list's menu turns it over for this tab.

`.` and `..` are left out of pages. Links are looked at with one `READLINK` and one `STAT` each, 32 at a time, for the page being shown only.

### 9.2 The main process's part: local files

**An SSH session's worker gets no folder** (`session.start(vec![])`), on any system. PORT 3.3's folders are for RDP, where the server browses. SFTP never lets a server browse: every transfer is the user's own act, so the main process knows each file before the worker needs it. What that gives:

- a taken-over worker reaches exactly the files that are being transferred, for as long as they are, and each only one way;
- a file dropped on the window later is no problem: a lock that is already taken would not let its folder in;
- the same code on three systems, and no dependence of a download's name on the worker.

`core/src/ssh/local.rs`, on a thread that may wait, over `crates/fs` (`Folder` with `Privacy::AsTheFolder`; no name follows a link):

```rust
pub struct Arriving { /* a file being downloaded: its folder, its temporary name, our own handle */ }
impl Arriving {
    /// Makes `<name>.<8 hex>.part` in `folder`, 0600, marks it as downloaded, gives the worker's handle (write only, on Windows without DELETE).
    pub fn new(folder: &fs::Folder, name: &FileName) -> Result<(Self, OwnedRaw), LocalError>;
    /// What the file really has by now, asked of the system and not of the worker.
    pub fn size(&self) -> Result<u64, LocalError>;
    /// After `Done`: given back (Windows), length checked, rights and time set, flushed, renamed. `New` gives Exists if somebody took the name meanwhile.
    /// `NotGivenBack`: the file is discarded, and the caller ends the session.
    pub async fn finish(self, name: &FileName, arrived: Arrived, place: fs::Replace) -> Result<PathBuf, LocalError>;
    pub fn discard(self);
}
pub struct Arrived { pub length: u64, pub modified: Option<SystemTime>, pub server_mode: Option<u32>, pub keep_execute: bool }
pub struct Leaving { pub size: u64, pub modified: SystemTime, pub mode: u32 }
pub fn open_to_send(folder: &fs::Folder, name: &FileName) -> Result<(Leaving, OwnedRaw), LocalError>;     // read only; a regular file
pub fn walk(roots: Vec<PathBuf>, most: WalkLimits) -> impl Iterator<Item = Result<LocalItem, LocalError>>;
/// The name a server's file gets here.
pub fn local_name(name: &[u8]) -> LocalName;     // { name: FileName, changed: bool }
```

- **The mark** of a download is set before the worker has the file, by `crates/fs/src/mark.rs` (new): `Zone.Identifier` with `ZoneId=3` on Windows, the code of `broker/src/folder/mark.rs` moved there; `com.apple.quarantine` on a Mac, as the worker does for folders (PORT 10). On Linux there is none that anything looks at. Neither holds a server's address. A disk that cannot
  keep a mark is used all the same and noted in the log.
- **Nobody gets to read more here than there.** On Linux and macOS the partial file is 0600 while it arrives. At the end it gets what a new file gets here (0666 without the umask), and of that the group and others keep only what the server's mode gives them: `id_ed25519` with 0600 arrives with 0600, and not with 0644. If the server told no
  mode it stays 0600. Never special bits. On Windows it has the access list of the folder, which for Downloads is the user's alone; the guide says so for other folders.
- **No download can be run as it is**: the execute bits of the server are not taken over, and the transfer's line says "not executable" where the server's file was. `deploy.sh` needs a `chmod +x`; going back up, its mode on the server stays (9.3). For a folder, the question has "Keep permissions" (9.3): then a file that its owner may run there may be run **by its owner** here, and by nobody else.
- **When a file is done, Windows and the others differ.** The worker closes its handle before it says `Done`.
  - Linux and macOS: nothing takes a handle back. A taken-over worker may keep it and change the file after the rename. So "arrived" means that the file holds what its server sent, then or a moment later, and that is no more than the server could have sent at once. The name is safe: the handle can't make a link of it.
  - Windows: the right to write is also the right to make a reparse point of the file (PORT 3.3), and a kept handle could do it after the rename. So `finish` **waits until only our handle is left**, 5 s at most, looks at what the file is now, takes a tag off by the rules of PORT 3.3, and only then renames. Anything that isn't an ordinary file afterwards is discarded. If the handle isn't
    given back, the file is discarded and the session ends. A worker that mapped the file can go on changing its **content** there too, as no count shows a mapping; but making a reparse point needs the handle.

```rust
// crates/broker/src/handed.rs (A4): what broker/src/folder/windows.rs does today, for one file, and callable from core. On Unix `given_back` is there at once and `as_it_is` always says Ordinary.
pub struct Handed { /* the same opening as the worker's */ }
impl Handed {
    pub fn new(file: File) -> io::Result<(Self, OwnedRaw)>;
    pub async fn given_back(&self, at_most: Duration) -> Result<(), NotGivenBack>;
    pub fn as_it_is(&self) -> io::Result<FileNow>;           // takes off what names another place; Ordinary, or SomethingElse
}
```

- **How large it gets** is not believed from the worker: the main process looks at the file's real size once a second and at `Done`. Over the limit of 9.3, or another length than `Done` says, the session ends and the file is discarded. A worker that was taken over can so fill a disk for a second, not for an hour.

**Names** (`local_name`): bytes that are not UTF-8 become `_xx` (two hex digits); control characters, direction controls and `/` become `_`. On Windows also `\ : * ? " < > |`, a dot or space at the end, and the devices (`CON` → `_CON`). Names over 255 units are cut before the ending. If the name had to be changed, the transfer's line says "saved as…". Two names that become
one, or differ only in case where the disk does not tell: the second gets ` (2)`. A name that begins with a dot is kept: it lands in the folder the user chose, never above.
In the list every name is shown with `terminal_wire::text::plain`, and everything done with it uses its bytes.

### 9.3 Transfers

`core/src/ssh/transfers.rs`: a queue for each session; two run at once; each is one file, or a tree whose files follow one after the other.

- **Upload**: into `.<name>.<8 hex>.part` in the same folder, then renamed: without Replace by `SSH_FXP_RENAME`, which fails on OpenSSH if the name is there; with Replace by `posix-rename@openssh.com`. A server without that extension: the old file is renamed aside, the new one put in place, the old one removed; if the second step fails, the first is undone.
  `fsync@openssh.com` before the rename where there is one. If `Replace` meets a link, its target is replaced (`REALPATH`).
  - **Its rights.** The `.part` file is made with **0600**, whatever the umask, so that nobody on the server reads it while it arrives. Before the rename it gets the final mode: when replacing, the old file's mode & 0777; otherwise the local file's mode & 0777, and from Windows 0644. Never special bits (set-user-id and its kind). The owner of a replaced file becomes the one who signs in, as with every
    tool that does not write in place.
  - If the server refuses to set it, the file stays 0600 and the line says "Only deploy can read it: web-01 didn't let its permissions be set."
- **Download**: 9.2. What the server says of the size is only for the progress line: the file is read to its end, and stops with an error at 16 TiB or at ten times the stated size and 1 GiB more, whichever comes first. The worker stops there, and the main process looks itself (9.2).
- **Times** are kept both ways, in whole seconds (version 3 has no finer ones; 1970 to 2106). If the server does not take the time of an upload, the file keeps the time its last byte came. That is no error.
- **A folder is asked about before it is downloaded**: "**Download releases?**" · "214 files, 1.2 GB, into Downloads." (counted for 2 s at most, then "more than 4,000 files") · check box "Keep permissions", off, "Files you can run there can be run here, by you alone." · Cancel · **Download** (focus). On Windows without the check box. An upload of a folder isn't asked about.
- **Trees**: the main process lists folder by folder and makes the folders. On the server: 0700 first, and the local folder's mode & 0777 (Windows: 0755) when everything in it is there; one that was there before keeps its own. Here: as the files, 0700 while they arrive, then 0777 without the umask and, for the group and others, what the server's folder gives. At most 64 deep and 1,000,000 entries; then it stops and says so. **Links inside a tree are left out**, in both directions, and counted: "3 links were left out". A link chosen by itself is followed. Devices, pipes and sockets are left out.
  After an error in one file the others go on, and the end says "211 of 214 files arrived" with the three and **Try again**.
- **The name is there already** (I1): the setting Ask, Keep both or Skip; Replace only in the question. Asked for one file at a time while the others go on; "Do the same for the other 11" holds for that one transfer. "Keep both" makes `report (2).pdf`. Folders are joined without a question, the files in them each ask.
- **Deleting** on the server cannot be undone and asks first, with the number of things in a folder as far as they were counted in 2 s (`delete-remote`). Links are removed, never what they point to: **each folder is looked at with `LSTAT` right before it is entered**, and its files are removed by the names of a listing made after that. Version 3 has only paths, so somebody else who may write on the server can still put a link in the folder's place between the look and the removal (ARCHITECTURE 10.5); `rm -r` over the same protocol does no better.
- **Progress**: bytes that arrived without a gap; speed over the last 5 s.
- **Cancel**: `Stop`, the partial file is removed on both sides; if the connection is gone, the server's one stays and the log says its name.

### 9.4 Going on after a loss

Within one tab, by itself after reconnecting, and by **Try again** after an error:

- the partial file stays, with size and time of the source as `Mark` and the last `Progress` without a gap. Requests are answered out of order, so what lies behind that point may have holes and is sent again;
- before going on, the source is looked at: another size or time → `Changed`, and the transfer starts anew and says so; the partial file must be what `Trouble` described (`Partial`). On `Changed` the upload starts again under a new name, and what lies at the old one is not touched or removed, as it is somebody else's. Without a `Partial` it starts again too. The worker closed its handle with the loss and gets a new one; on Windows `given_back` is asked before (9.2);
- Nothing goes on after Asya Connect was ended. Partial files of an earlier run are left alone: they have a name that says what they are.

### 9.5 Drop, and the file's way in and out

- **Drop on the list**: `QMimeData::urls()`, only `file:`. The window hands paths to `walk`; nothing is opened by the window. Dropped on a folder's row, it goes into that folder. A Mac gives file URLs with its permission for the process that got the drop, which is ours. In a Flatpak the path lies outside what we may read; the document portal
  (`application/vnd.portal.filetransfer`) gives one that works **[measure: S9]**. Until it is measured, the drop says in a Flatpak what to do: use Upload, whose portal works.
- Dropping on the **terminal** pastes the quoted path, through the paste rule.
- **Dragging out** to the desktop is not in v1.0.0: three systems want the file after the drop in three ways. Download is one key away.
- **Show** opens the folder by `crates/platform`, never the file.

## 10. Tunnels and forwarding

### 10.1 Common

```rust
// crates/core/src/ssh/tunnels.rs
pub enum TunnelState { Off, NeedsAllow, Opening, Open { connections: u16, bytes: u64 }, PortTaken { free: Option<u16> }, Refused(TunnelRefusal), Waiting /* the connection is being made again */ }
pub struct Tunnels { /* of one session */ }
impl Tunnels {
    pub fn list(&self) -> Vec<TunnelRow>;  pub fn set(&self, tunnel: TunnelKey, on: bool);
    pub fn use_port(&self, tunnel: TunnelKey, port: u16);      // for this session
    pub fn add(&self, tunnel: NewTunnel) -> Result<TunnelKey, TunnelProblem>;      // lasts for the session; typed by the user, so allowed
    /// "Save in the connection": what to add to the file's `[[ssh.tunnels]]`. The window's side writes it as the editor does (`TypedChange`, with the conflict rules of the source) and then
    /// calls `saved`. The user's own change approves the new digest, as in the editor. Not for quick connect and not in a read-only source.
    pub fn to_save(&self, tunnel: TunnelKey) -> Option<Tunnel>;  pub fn saved(&self, tunnel: TunnelKey, id: TunnelId);
}
```

With the session start those that are enabled, `with-session` and approved. A tunnel that fails never ends the session (OpenSSH's `ExitOnForwardFailure no`); the panel and the log say it. At most 64 in a session, **256 connections at once** in all of them, 64 on their way. Above it a new one waits in the system's queue (`BACKLOG` 16).

**The worker's open files.** 256 connections need as many descriptors on Linux and macOS, and a session had 128 until now. ARCHITECTURE 10.5 says why that was low: on Linux a worker that was taken over can send handles to its own socket pairs, and the system counts handles on their way for the whole **user** and compares that with the **sender's** own limit (`unix(7)`, `ETOOMANYREFS`).
Once the count is above a program's own limit, that program can send none: browsers and the compositor do so all the time. So:

| `SessionKind` | Open files | Why |
| --- | --- | --- |
| `Ssh`, the end of a way | **384** | 256 connections, 32 of X11, and what a worker has anyway. Workers that were taken over can bring the count to 384, and past it by what one more message holds (253); not 384 each, as the count is the same for all. The usual limit of a program is 1,024, so there is room. Nothing can be read by it. `Lockdown.session` and `WorkerCommand::session` carry the kind; `inspect` checks it on Linux |
| `SshHop` | 128 | 32 ways (6.1) |
| `Remote` (RDP, VNC) | 128 | as before |

The session's kind is the worker's role on its command line: `ssh`, `ssh-hop` or `session` (a remote screen). Both sides take `SessionKind` from `Role::session_kind()`. ARCHITECTURE 2.2 and 10.5 and PORT 5.3 and 10 say the same. The rustdoc of `policy.rs`, `lock.rs` and `macos/hygiene.rs`, and `memory.rs`, which counts its threads "by the 128 open files", follow with A6. **[measure: S3]**

**Windows** has relays in the place of descriptors: `MAX_RELAYS` (`broker/src/relay.rs`) becomes **320** for a session: 256 connections, 32 of X11, the server, 31 to spare. Each holds 256 KiB at most in the main process, so 80 MiB for a session that uses all.

### 10.2 Local

The main process listens and accepts, as PORT D8 says; `listen_loopback` becomes one case of:

```rust
// crates/broker/src/listen.rs
pub enum ListenOn { Loopback(LoopbackHost), Address(IpAddr), AllIpv4, All }          // from the tunnel's `listen_host`; a name other than localhost is refused
pub fn listen(on: ListenOn, port: u16, limits: Limits) -> Result<Listeners, ListenError>;      // Listeners: today's LoopbackListeners
/// The next free port after `port`, at most 20 tried; for "Use 5434".
pub fn free_port_after(on: ListenOn, port: u16) -> Option<u16>;
```

Windows: `SO_EXCLUSIVEADDRUSE`, as the sign-in's listener has. Ports under 1024 need rights on Linux; macOS gives them on all addresses only. The error says it. On macOS a tunnel on every address also listens on the loopback addresses, as another program could otherwise take them (to be measured); for a port under 1024 these are left out, as they take rights. `listen_host` with a name: resolved it could mean anything, so the editor only takes addresses and `localhost`; `0.0.0.0` is every IPv4 address and `::` every address, as in docs/source-format.md.

Each connection: `Accepted` → `hand_over` → `TunnelConnection`, and the worker opens `direct-tcpip` (RFC 4254 section 7.2). The target is a name that the **server** resolves. If the server refuses, the program's connection is closed, and the row says why, at most once a second. Half closes are passed on both ways.

**Who may connect?** Every program of every user of this computer, as with `ssh -L`. The approval says "a program here". The guide names the case that matters: **on a computer that several people use at the same time** (a terminal server, a shared workstation), everybody signed in there can use the tunnel.

### 10.3 SOCKS

`crates/ssh/src/socks.rs`, a pure parser over bytes: SOCKS 4, 4a and 5 (RFC 1928) with CONNECT only; no user and password; names up to 255 bytes that are passed on, never looked up here (no DNS leak); 10 s for the greeting, 512 bytes at most. Unlike OpenSSH, success is answered only when the channel is open (it says yes at once, [ossh-channels]), so that a browser sees
"refused" and not an empty answer: reply 5 for `ConnectFailed`, 2 for `Prohibited`, 1 else. What begins like HTTP gets a short 400 that says this is a SOCKS proxy.

### 10.4 Remote

- `tcpip-forward` with the tunnel's address and port (RFC 4254 section 7.1); russh gives the connections with address and port, and `tunnels.rs` in the worker finds the tunnel: by the port, then the address; servers answer with the address as asked, or their own spelling if only one tunnel has the port. No match: rejected.
- For each: `Wants(RemoteTarget { tunnel })`. **The message names only the tunnel.** The main process opens the target that the user wrote and approved, with the broker, 10 s, and hands it over with `Given`. So a server can reach what is configured and nothing else, however much of the worker it has. At most 32 such requests wait.
- The approval was given for the whole list; "Connection ended" and refusals of the target are shown in the row.
- A server with `GatewayPorts no` listens on its loopback whatever we ask; it does not tell. The editor's hint says so.

### 10.5 Agent forwarding

`forward_agent` and its approval; then each channel `auth-agent@openssh.com` is taken apart **in the worker** (`crates/ssh/src/agent.rs`), and only this reaches the main process:

```rust
pub enum AgentAsk {
    List,
    Sign { key: KeyBlob, data: BoundedBytes<{24 * 1024}>, flags: u32 },
    Bind(Binding, bool),                      // the next hop's session-bind; the bool is is_forwarding
    Closed,
}
pub struct AgentKeyLine { pub key: KeyBlob, pub comment: Plain<256> }
/// `Keys` holds as many as fit one message; what is left out is noted in the log.
pub enum AgentAnswer { Keys(BoundedVec<AgentKeyLine, 128>), Signature(SignatureBlob), Done, Failed }
```

Everything else (adding, removing, locking, other extensions) is answered with FAILURE in the worker. A message over 64 KiB ends the channel; 8 channels at once, 32 signatures a minute.

The main process opens **a connection to the agent for each channel**, binds it with this session's `Binding` and `is_forwarding = true`, as OpenSSH does (`ssh_agent_bind_hostkey`), and passes on what follows. Keys restricted with `ssh-add -h` are so refused by the agent itself where they should be.

An RSA request without exactly one of the SHA-2 flags is refused. A `Bind` whose signature doesn't hold is not passed on.

**Each signature is asked for** (to-draw B3, 7): the key's kind and fingerprint, Refuse in front, 30 s. A switch for this user alone, "Ask each time", is on until it is switched off (`state::Switch::AgentUseQuestion`). One question at a time; five more wait, the rest fail.

**What it is for is said as far as it is certain.** An agent signs exactly the bytes it gets, so what they are can be read out of them, and the server can't claim one thing and get another. A small strict parser in the main process does it, which takes a text only if it is whole and nothing is left over:

```rust
// crates/credentials/src/signed_data.rs (A3)
pub enum Purpose {
    /// RFC 4252 section 7, `publickey` or `publickey-hostbound-v00@openssh.com`, for the very key that is asked for.
    SignIn { user: Plain<128>, session_id: Vec<u8>, host_key: Option<PublicKey> },
    /// OpenSSH's PROTOCOL.sshsig: `SSHSIG`, namespace, reserved, hash, and the hash of the text.
    File { namespace: Plain<64> },
    Unknown,
}
pub fn purpose(data: &[u8], key: &PublicKey) -> Purpose;
```

| | The question says |
| --- | --- |
| `SignIn`, and the signed bytes name the host key (`publickey-hostbound-v00`) | "to sign in as **root** on the server with the key `SHA256:…`", and its name if our known hosts have that key |
| `SignIn`, and one host key signed this session id in a `Bind` on this channel | "to sign in as **root** on a server that showed the key `SHA256:…` (not proven)". Never a name, also when our known hosts have that key |
| `SignIn` otherwise, also when different keys signed the same session id | "to sign in as **root** somewhere" |
| `File` | "to sign a file (**git**)" |
| `Unknown` | "to sign something Asya Connect doesn't know" |

User and namespace are shown as text from the server's side. A `Bind` doesn't prove whose session an id is: whoever holds a host key can sign any id with it, so a server can sign the one of its own connection to another server (5.3). Only the signed bytes name a server for certain, as the signature is good at no other. So `AgentRequest::server()` comes from them alone, and what a `Bind` showed is a type of its own (`ShownKey`) that is only text.

Only the user's own agent is forwarded; keys of our vault are not in it (the guide says how to have them there).

### 10.6 X11

- **Untrusted, unless the connection has full access.** The sentence the user approves for `forward_x11` says "open windows here, and see what you type **into them**". That is true of an untrusted client and not of a trusted one, which reads every key of every X11 window. Fedora's and Debian's `ssh` trust by default, so some programs that work there fail here (3D, some clipboards).
- **Full access is a power of its own**, `x11_full_access` in `[ssh]`, only with `forward_x11`: "**Full access to your screen and keyboard**" · "Programs on web-01 can read everything you type in any window." Record `0x18` in the digest, no value, after `0x03`; `PowerKind::FullX11`. It is never a step that is taken by itself: a display without SECURITY doesn't lead to it, nor
  does a program that fails. With it the main process makes no authorization and sets up with the user's own cookie, which still never leaves it. The header says "full access to your screen" while the session lasts. Under Wayland "any window" is the X11 ones only; the sentence stays, as it isn't wrong on every desktop.
- **No `xauth`.** OpenSSH runs `xauth generate` [ossh-client]. We ask the user's own X server ourselves, in `crates/platform/src/display.rs`: connection setup, `QueryExtension("SECURITY")`, `SecurityGenerateAuthorization` (untrusted, timeout 60 s, which counts from when nobody uses it [x-security]), with the user's cookie from `XAUTHORITY` or `~/.Xauthority`. About 400
  lines, the same on three systems, no program needed and no cookie in a file. **One authorization for each X11 connection**, so that OpenSSH's rule "no new windows after 20 minutes" falls away. **[measure: S2]**
- **If the display cannot tell untrusted programs apart** (no SECURITY extension): no X11, with the reason. There is no silent step down; OpenSSH has none either.
- **That a server made a cookie does not say that it uses it**: one that lets this user in by a host rule (`xhost +si:localuser`) takes an unknown cookie for a trusted program. So each untrusted connection is proven by a second one with the same cookie, from which the server must hide SECURITY. Without that proof there is no connection.
- A cookie for any display (`FamilyWild`) is never sent to another computer, which is stricter than libXau. At a port of this computer only an entry with exactly this display's number is sent. A port of this computer is one at a loopback address or at any of its own addresses, as its name in `DISPLAY` may lead to: both ends of the connection then have the same address. On Linux the listener must belong to the user or root (`/proc/self/net/tcp`), otherwise nothing is sent; macOS and Windows do not ask. The specification's request layout puts the value mask after the method's name; `securproto.h` and the server have it before, and so do we. The time limit is 15 s, as Xwayland and XQuartz start on demand.
- **The cookie**: the server gets 16 made-up random bytes with `x11-req`, as 32 hex digits (one cookie for each terminal). For each `x11` channel the worker reads the setup request (at most 12 + 64 + 64 bytes of names, 10 s), checks byte order, `MIT-MAGIC-COOKIE-1` and the made-up bytes in constant time (`x11_open_helper` [ossh-channels]), and cuts it off. It sends
  `Wants(Display { big_endian, major, minor })`. The main process connects, writes the setup request **itself** with the real cookie, and gives the worker the rest of the stream through `Way::to`. So neither server nor worker ever learns a real cookie, and the main process parses nothing of theirs. The way is a copy, so X's own passing of descriptors ends there.
- At most 32 X11 connections.

| | Which X server |
| --- | --- |
| Linux | `DISPLAY` (`:0`, `unix:0`, `host:0`), also under Wayland through Xwayland. In the Flatpak on Wayland there is none (`fallback-x11`): "This package can't reach an X display." |
| macOS | XQuartz if installed: `DISPLAY` is a path of launchd (`/private/tmp/com.apple.launchd.…/org.xquartz:0`); a program started from the Finder has it from launchd **[measure: S2]**. That socket lets everybody in without a cookie, so it is only for full access; untrusted programs go to `/tmp/.X11-unix/X<n>`. Without XQuartz: "Programs with windows need XQuartz on this Mac." |
| Windows | `DISPLAY`, or else `127.0.0.1:6000`: VcXsrv, X410, Xming. A cookie is sent only if the user has one (`XAUTHORITY`): **whatever program listens there gets it**, as no such port shows whose it is (ARCHITECTURE 10.5). Without one: "Programs with windows need an X server on this computer, such as VcXsrv." |

```rust
// crates/platform/src/display.rs, display/{linux,macos,windows}.rs and what they share
pub enum X11Access { Untrusted, Full }
pub struct Display { /* where it is, and the user's own cookie */ }
impl Display {
    pub async fn find(variables: &DisplayVariables) -> Result<Self, DisplayError>;       // { display, xauthority, home }; also tries SECURITY once
    pub fn tells_untrusted_apart(&self) -> bool;
    pub async fn open(&self, access: X11Access, setup: SetupAs) -> Result<DisplayStream, DisplayError>;      // SetupAs { big_endian, major, minor }
}
```

### 10.7 What the systems' firewalls ask

| | Loopback tunnel | "Everyone on your network" |
| --- | --- | --- |
| Windows | nothing | Defender asks once for the program; without administrator rights it then blocks it. It asks about `asya-connect.exe`, as the main process listens. The tunnel is "Open" and nobody gets in: the row says "If others can't reach it, allow Asya Connect in Windows' firewall." |
| macOS | nothing | The application firewall, if it is on, asks for an app without a paid signature. Since macOS 15 connections **to** the local network ask too ("find devices on your local network"); that concerns every connection to a server at home and is the same question for the whole app |
| Linux | nothing | firewalld blocks most ports by default without a word: the same hint |

**[measure: S10]**: what is asked, when, and under which name. `Info.plist` needs `NSLocalNetworkUsageDescription`: "Asya Connect connects to the computers you choose, also in your own network." (release-engineer).

## 11. What can go wrong, and the words for it

One function, `core/src/ssh/words.rs`: `fn words(problem: &SshProblem, names: &Names) -> Words { title, body, actions }`. Everything below is a variant of `SshProblem`. Card: `unreachable`, `auth-failed`, `session-stopped` or the banner `disconnected`. A server's text is only ever behind "web-01 says".

| What happened | Title · body |
| --- | --- |
| Name not found | web-01 wasn't found · There is no computer called web-01.example.internal. Check the name, or the network you are in. |
| No answer in time | web-01 doesn't answer · Nothing came back in 15 seconds. It may be off, or a firewall is in between. |
| Refused | web-01 refused the connection · The computer is there, but nothing listens on port 22. |
| No route | web-01 can't be reached · This computer has no way to its network. Is the VPN on? |
| First byte is not SSH | That isn't an SSH server · Something else answers on port 22. |
| Closed before its first line | web-01 closed the connection at once · It may be limiting who can connect, or how often. |
| Key exchange takes too long | web-01 stopped answering · It took the connection and then said nothing for 15 seconds. |
| No common algorithm | web-01 is too old, or too new · It has no *key exchange* that Asya Connect considers safe. |
| Only `ssh-rsa` host keys | web-01 only offers outdated host keys · Its keys use SHA-1, which can be forged. Update its SSH server, or allow older host keys for this connection. · **Edit connection** |
| Only DSA, or RSA under 2,048 | web-01 only offers outdated host keys · They can be forged. Its SSH server needs an update. |
| RSA key, and the server takes only SHA-1 | web-01 only takes RSA keys in an outdated way · Use an Ed25519 key, or its password. |
| Host key signature wrong | web-01 couldn't prove who it is · Someone may be listening. Nothing was sent. |
| Host key new, changed | the two approved screens |
| A new key that was announced | web-01 has a new key · It announced it on 3 January, when its old key was verified. · *fingerprint* · **Cancel** · **Use the new key** |
| Host key revoked | web-01's key was withdrawn · It is listed in *file* as no longer to be trusted. Nothing was sent. |
| Revocation file unreadable | The list of withdrawn keys can't be read · *file*. Without it web-01 can't be checked. |
| Our own file damaged | Your saved host keys are damaged · 2 lines can't be read, and web-01 could be in them. · **Show them** · **Repair** |
| Trusted, not saved | web-01's key wasn't saved · *reason*. You will be asked again. (message) |
| Jump host fails | bastion-01: *its own title* · web-01 is reached through it. |
| Hop may not go on | bastion-01 doesn't let you through · It refused the way to web-01.example.internal:22. |
| Hop cannot reach | bastion-01 can't reach web-01 |
| Proxy command not found, ended | The proxy command didn't start · "nc" wasn't found. / The proxy command ended with status 1 · *last line it wrote* |
| A value begins with `-` | The proxy command wasn't started · The user name begins with "-", and a program could take it for an option. |
| `.bat`, shell signs | A batch file can't be a proxy command. / This command needs a shell, and Asya Connect uses none. Put it into a script. |
| Password refused three times | web-01 refused the sign-in · It didn't accept this user name and password. |
| Key refused | web-01 refused the sign-in · It doesn't know this key for the user deploy. |
| Certificate refused | as in `auth-failed` |
| Too many tries (`ByServer` 2, or closed after 6) | web-01 stopped after too many keys · Your agent holds 9. Choose the one for web-01 in the connection. |
| Other method wanted | web-01 asks for another sign-in · It takes *a key or a certificate*, no password. |
| No answer to the password | web-01 didn't say whether the password is right · It may want a new one. Sign in from another program and change it. |
| Asks too much | web-01 asks too much at once. |
| Closed while asking | web-01 closed the connection while it waited · Servers often wait two minutes. |
| Key file missing, unreadable | Your key ~/.ssh/id_ed25519 isn't there. / …can't be read. |
| Key in an old form | This key is encrypted in an old way · Change it with `ssh-keygen -p -f …`. |
| DSA, RSA under 2,048 | This key is too weak to use. |
| No agent, empty, refuses | No SSH agent is running. / Your SSH agent holds no keys. / Your SSH agent didn't sign. / Your agent keeps this key for other servers. |
| Security key | `crates/fido`'s errors, board H1 |
| Vault locked and cancelled, name unknown | as B3 |
| HashiCorp Vault refuses, can't be reached | HashiCorp Vault didn't sign · The role *ssh-ops* doesn't allow the user deploy. / HashiCorp Vault doesn't answer. |
| Lost | Connection lost · web-01 stopped answering. / web-01 closed the connection. / The network went away. |
| Server says goodbye | web-01 ended the connection · web-01 says: "…" |
| Signed in without the credential (header) | Signed in without your key · web-01 let you in without asking for it. If it now asks for a password or passphrase in the terminal, that is the server asking. |
| Older host key (header) | Older host key · web-01 proves who it is with SHA-1. |
| Full X11 (header) | Full access to your screen · Programs on web-01 can read everything you type. |
| No terminal, no shell | web-01 gives no terminal · This account may be for files or tunnels only. |
| No SFTP | web-01 has no file service · Its SSH server doesn't offer SFTP. |
| Noise in SFTP | web-01's file service sent something that isn't SFTP · Often a line in `.bashrc` that prints text. |
| File: denied, exists, no space, read-only, name, changed | You may not write in /etc. / *report.pdf* is already there. / web-01 has no space left. / Downloads is full. / This disk can't keep files over 4 GB. / *release.tar.gz* changed meanwhile; it was started again. |
| Start folder missing | *~/projects* isn't there. This is your home folder. |
| Permissions not set | Only deploy can read it: web-01 didn't let its permissions be set. |
| A downloaded program (line) | not executable |
| File not given back (Windows) | The download was stopped · The part that talks to web-01 didn't let go of the file. |
| Port taken, no right, refused | as I2. / Ports under 1024 need administrator rights. |
| Target of a tunnel | *db-primary* refused the connection, says web-01. / web-01 doesn't allow tunnels. |
| X11 | the four sentences of 10.6 / web-01 doesn't allow programs with windows. |
| Too many connections | This tunnel has 256 connections open. New ones wait. |
| Test connection | Works · Signed in as deploy in 0.8 s. / Stopped at the sign-in · *its own words* (E5) |
| Notifications (desktop) | as to-draw, "Notifications": web-01: connection lost · Trying again. / *release.tar.gz* was sent · To web-01. / 3 files arrived · In Downloads. / A connection waits for you. An upload's name is the user's own; a download's comes from the server and is only counted |
| Worker ended, stopped, broke the rules | I3; a broken rule is shown as "stopped" |
| A file on the server ended early | *name* ended early: 1,024 of 4,096 bytes came · It may have been cut while it was read. Some system files always end like this. |

## 12. Parsers, limits and tests

### 12.1 Everything hostile, and its test

| Input | From | Where | Fuzz target |
| --- | --- | --- | --- |
| `SshEvent` | worker | main | `ssh_events` (decode, every text of a server plain, then `peer.rs` with any order of messages) |
| `SshCommand` | main | worker | `ssh_commands` |
| SFTP answers | server | worker | `sftp_answers` (one packet), `sftp_session` (a whole server of bytes against `Client`, going on with a partial upload, the numbers of `Short`) |
| SOCKS | local programs | worker | `socks_greeting` |
| Agent requests | server | worker | `agent_requests` |
| Agent answers | agent | main | `agent_answers` |
| X11 setup | server | worker | `x11_setup` |
| X server's replies, `.Xauthority` | user's own | main | `x11_display` |
| Key files | user | main | `key_file` |
| Host keys' signatures | server, through the worker | main | `host_signature` (`verify`) |
| What an agent shall sign | server, through the worker | main | `signed_data` |
| Proxy command line | source file | main | `proxy_command` (never more words than were written; no word begins with `-` that did not before) |
| Server names | server | main | property test: `local_name` gives one name that `FileName::new` takes |
| SSH packets | server | russh | `russh_client`: our handler and `connect_stream` against bytes, with key exchange first done by a fake server |

Property tests: `plan.rs` ends for every sequence of answers within its limits; a secret is asked for only after an accepted host key and a `Binding` that holds; a downloaded file never gives group and others a right the server's mode doesn't; the cells of all terminals together stay under the bound; `userauth_bytes` equals what russh built (in `crates/ssh`'s tests, where both are there); SFTP answers in any order give the same file; an interrupted transfer that goes on gives the same file, whatever was lost; `Way` keeps bytes and half closes.

### 12.2 Hostile servers, in the process

`crates/ssh/tests/hostile/`, on russh's **server** side and, where that is too polite, on raw packets: silence after connecting, after the key exchange, in a sign-in, in a channel; a banner without end; 10,000 prompts; 1 MiB prompt; `PASSWD_CHANGEREQ`; success for a step that was not sent; channels it opens itself, of every kind; forwarded connections nobody asked for; a window of zero for ever; a changed key when keys
are exchanged anew; the same key offered twice in `hostkeys-00`; 1 GiB of output; exit before output; SFTP: listing without end, names `../../x`, `a/b`, `NUL`, 64 KiB long, a size that lies, answers to requests that were not made, a file that grows.

Hostile **workers** against the main process: a test worker that asks for signatures twice, for another key, for remote targets that do not exist, sends terminal output before opening, 1,000 questions, `Done` with a wrong length, a `Binding` whose signature is of another session, a file larger than `Progress` says; on Windows, one that keeps its handle after `Done`, and one that makes a reparse point of the file. Each ends that session and nothing else.

### 12.3 Live

`tools/live/ssh/` (from `research/m0/protocols/tools`, made ready for the product): rootless podman, throwaway keys.

| Server | What for |
| --- | --- |
| OpenSSH 10.7p2 (Alpine edge, or built from source in the image) | everything; `hostkeys-00`, ML-DSA |
| OpenSSH 10.6p2, 8.8p1, 8.3p1, 7.9p1 (as in M0) | sign-in, terminal, SFTP; RSA rules |
| OpenSSH 7.4p1 (CentOS 7's) | `server-sig-algs` fault, no `limits@` |
| The same with only an `ssh-rsa` host key offered (`HostKeyAlgorithms ssh-rsa`) | refused by default; connects with the power, with the warning |
| Dropbear 2026.95, with OpenSSH's `sftp-server` and without | no SFTP, other limits |
| OpenSSH with PAM | two factors (password, then code), expired password, `MaxAuthTries` 2, `MaxSessions` 1, `AllowTcpForwarding no`, an `sftp-only` account |
| Three in a row, each in a network of its own | jump hosts, and one in the middle that goes away |
| OpenSSH for Windows, in the Windows VM | SFTP names and paths (`/C:/Users`), console |
| HashiCorp Vault and OpenBao | signed certificates end to end |
| `sftp-server` alone, without SSH: OpenSSH 7.4, 7.9, 8.3, 8.8, 10.2, 10.6 (Alpine, pinned), over `podman exec`, by `tools/live/sftp/servers.py` | `crates/sftp` |

Each live test runs from Linux, Windows and macOS against the containers of the Linux computer. Agents: OpenSSH's on all three, Pageant and the service on Windows. With a security key: the owner touches it (`ASYA_CONNECT_KEY=1`).

On the screen (the `testing` skill): each card of `connecting` to `disconnected`, vim, tmux, `htop`, a Turkish and a Japanese input method, split, search, a transfer, a tunnel, light and dark, keyboard alone.

**No leaks**: `no_leaks.rs` gets a marker as password, passphrase and answer, goes through sign-in, loss, reconnect and a forced crash, and looks for it in everything written.

## 13. To be measured

In `research/p3/<name>/`, written with the parts, run in the build round before the parts they concern are mended.

| | Program | Question | If not |
| --- | --- | --- | --- |
| S1 | `jump-relay` | Throughput and memory through 1, 2 and 7 hops; a worker's memory without a terminal | larger blocks in `Way`; fewer hops allowed |
| S2 | `x11-untrusted` | `SecurityGenerateAuthorization` on Xorg, Xwayland of GNOME and KDE, XQuartz, VcXsrv, X410; many authorizations at once; `DISPLAY` for a program from the Finder; whether XQuartz makes `/tmp/.X11-unix/X0` when launchd starts it; whether VcXsrv and X410 pass the proof by a second connection | that server: "can't tell untrusted programs apart" |
| S3 | `session-limits` | 256 tunnel connections with 384 descriptors, and their memory against 7.3's sum; how many of the user's in-flight descriptors a worker can use up | 128 and 64 connections at once |
| S4 | `russh-edges` | Message 60 after a password; a prompt that is not UTF-8; a write on a zero window when the channel closes; half closes; what `best_supported_rsa_hash` makes of OpenSSH 7.4's list; a server that sends small pieces into a channel nobody reads; whether a certificate's bytes come back unchanged from `check_server_key` | upstream first; words as in 11 |
| S5 | `agents` | `session-bind` and the list with OpenSSH's, Apple's, gpg-agent, GNOME's (gcr), KeePassXC, 1Password, Pageant | that agent without bind |
| S6 | `sk-sign` | An OpenSSH `sk-*` key signed for by `webauthn.dll`, and by our client on Linux and macOS | on Windows only through the agent |
| S7 | `terminal-surface` | `yes`, a 100 MB file, vim at 240 × 67 and 4K: frames, time from Ctrl+C to the prompt, processor time; what screen readers read | frame rate under load |
| S8 | `sleep` | The two clocks through sleep on each system | the system's own message in `platform` |
| S9 | `drop` | URLs of a drop from Files, Dolphin, Explorer, Finder; in the Flatpak | the message of 9.5 |
| S10 | `listen-prompts` | What Windows and macOS ask for listeners and for local networks, under which name | words only |

## 14. Screens

Most of what was missing here is drawn (to-draw J1 to J8, 2027-01-02). The owner approved the screens that were still to be drawn beforehand (2027-01-02), sees them when they are done and may still change them. **No interface code for a screen before it is drawn.** Still to draw:

1. **`host-key-announced`** (4.4): the mild card. Title, two sentences, the fingerprint, Cancel (focus), Use the new key. No `neg` colour and no typing of the name.
2. **Approval (B1)**: "Full access to your screen and keyboard" and "Older host keys" as powers of their own, also for a jump host; what "Connect without them" leaves out.
3. **Editor, Advanced**: "Accept older host keys (ssh-rsa)", with its hint. **Editor, X11**: "Full access to your screen and keyboard" under the switch for X11.
4. **The header's warnings** (`HeaderWarning`, 7.6), and where they go when the tab is narrow.
5. **Settings, Sessions**: "Share jump hosts between tabs". **What you allowed**: "Ask each time a server uses your SSH agent", and "Server keys" with the announced ones.
6. **The agent's question** (B3, 7) in its four forms (10.5).
7. **Files**: "not executable" and "Only deploy can read it…" in the transfers; the question before a folder is downloaded (9.3); "Show hidden files" and "12 hidden".
8. **Tunnels**: "Save in the connection" on an added one.
9. **Quick connect**: "3 settings of your ~/.ssh/config aren't used here", and their list.
10. **Reconnect after a server that wasn't one** (7.4): the card says that it opens in a new tab.

All ten are drawn (2027-01-02, docs/DESIGN.md), and an unanswered connection is lost "after about 90 seconds" there, too.

## 15. What this changed elsewhere

Entered on 2027-01-02:

| Where | What |
| --- | --- |
| ARCHITECTURE 2.2 | A worker for each jump host; no folder for SFTP; 384 open files for an SSH session; the proxy command as a child of the main process |
| 2.4, 2.5 | Protocol version 4 and its envelope; what the main process signs, and what it checks before |
| 3.4 | The font's size in pixels; announced host keys; the agent key that worked |
| 4.1 | russh =0.67.1, our own SFTP client, 90 seconds, X11, `ssh-rsa`; `Match exec` is never run |
| 8, 9 | `ssh-wire`, `sftp`, `credentials`; `russh`, `pkcs1`, `pkcs8`, `sec1` |
| 10.3, 10.5 | What is left: signatures during a sign-in, a worker that is kept, downloads, loopback tunnels, X11, the proxy command, 384 descriptors, deleting a tree |
| 11 | D1 to D18 |
| PORT 4.4, 5.1, 5.3, 6.1, 10 | SFTP uses no shared folder; 384 open files; 320 relays |
| `docs/source-format.md` | `x11_full_access`, `accept_ssh_rsa`, both as powers; the proxy command's tokens, without a shell; where a tunnel may listen |
| The `protocols` skill | A section on SSH |

**In the code**, for the parts of 16: `crates/model/src/text.rs` (`ProxyCommand`) and `error.rs` name `%r`/`%u`; `%u` isn't one of OpenSSH's tokens for it and goes from both, `%n` and `%%` come in. The sentence in terminal-wire's rustdoc about `ToWorker::Terminal` goes.

## 16. The order of work

At most five write at once. No file belongs to two parts that run together. `Cargo.toml` of the workspace, lock files, `docs/` and CI belong to the main session; each of the three new crates (`ssh`, `ssh-wire`, `sftp`) is made with its `Cargo.toml` by the part that writes it first. The main session enters each fuzz target (one file in `fuzz/fuzz_targets/`, written by its part) into `fuzz/Cargo.toml`. All parts are written against the signatures above, so a part of stage 2 need not wait for stage 1 to be reviewed.

**Stage 1: the ground.**

| Part | Writes | Needs | Agent |
| --- | --- | --- | --- |
| A1 | `crates/ssh-wire/**`; `crates/ipc/**` (3.1), its fuzz targets and `ssh_events`, `ssh_commands` | – | rust-core |
| A2 | `crates/sftp/**`, its two fuzz targets, live tests against `sftp-server` | – | protocol-engineer |
| A3 | `crates/credentials/**`, beside `places.rs` (where a name leads, written): `SigningKey`, agents, key files, `SignInBy`, `signed_data.rs`; `key_file`, `agent_answers`, `signed_data`. The state's parts (announced keys, the agent key that worked, approvals of `~/.ssh/config`) are written. Then `crates/fido`: `sign` | A1, A8 | vault |
| A4 | `crates/broker/**`: `way.rs`, `program.rs` with 6.2's rules, `listen.rs`, `handover.rs`, `handed.rs` and what `folder/` shares with it, `MAX_RELAYS`; `crates/fs/src/mark.rs`; `proxy_command` | the `StreamKind` of A1 (text above) | protocol-engineer |
| A5 | `crates/hostkeys/**`: `verify` with its `sha1` and `host_signature`, `store/update.rs`, `ssh-rsa` in the order of algorithms. `crates/platform/src/display*`, `x11_display` | – | platform-integration |
| A6 | `crates/terminal/**` with `set_cell_limit`, `crates/terminal-wire/**` (8.6, the schemes); `crates/sandbox/**`: `SessionKind`, the limits, `HEAVIEST_SSH` (7.3, 10.1) | – (the schemes' values are in DESIGN) | rust-core |
| A7 | the screens of 14 in `docs/DESIGN.md` and the drawings | – | ux-designer |
| A8 | `crates/model/**`: the two powers, their records and `PowerKind`s, the tokens. `crates/sources/**`: their keys. `crates/ssh-config/**`: the keywords of 7.6, `approval_digest`. `crates/settings/**`: `share_jump_hosts`. `crates/import/**`: notes for `%n` with another `HostName`, and for what 7.6 says | **the agents that have `model`, `sources` and `settings` now** | rust-core |

**At once: A1, A2, A4, A5** and A7. A6 as soon as one of them is done (five at most). A3 and A8 when their files are free; they share none.

**Stage 2: both sides.**

| Part | Writes | Needs | Agent |
| --- | --- | --- | --- |
| B1 | `crates/ssh/src/{lib,session,streams,connection,counted,silence,algorithms,auth,channels,terminal,ways,now}.rs`, with the keep-alive of 7.5; `crates/worker/**` but for `test_worker`: SSH in place of `NO_PROTOCOL`, `SessionKind` | A1, A6 | protocol-engineer |
| B2 | `crates/ssh/src/{tunnels,socks,agent,x11,files}.rs`, with the file thread of 7.3, and their three fuzz targets | A1, A2 | protocol-engineer |
| B3 | `crates/core/src/{session,process}.rs` (`SessionKind` in the start line); `crates/core/src/ssh/{mod,types,resolved,session,hop,hops,peer,plan,hostkey,reconnect,test_run,notify,log,words}.rs`: with Test connection, "Connect without them", quick connect through `~/.ssh/config`, sharing hops, and which notification a change is worth | A1, A3, A4, A5, A8 | protocol-engineer |
| B4 | `crates/core/src/ssh/{tunnels,forwarding,files,transfers,local}.rs`: with the start folder, rights of files, saving a tunnel | A1, A3 (`purpose`), A4, A5 | rust-core |
| B5 | `tools/live/ssh/**`, `crates/ssh/tests/**`, `crates/core/tests/ssh/**`, `crates/worker/src/test_worker/**` (hostile servers and workers, live), `russh_client`, `research/p3/**` | the text | test-engineer |

B1 and B2 meet in one trait, which B1 writes on its first day and B2 uses from here:

```rust
// crates/ssh/src/lib.rs
pub trait Link {                                            // the worker's loop implements it, tests too
    fn send(&self, event: SshEvent) -> impl Future<Output = Result<(), Gone>>;
}
pub struct Streams { /* connections that came, by SocketId, until they are taken */ }
impl Streams { pub fn take(&self, id: SocketId) -> Option<ServerStream>; }
pub async fn run(link: impl Link, commands: mpsc::Receiver<(SshCommand, ReceivedExtra)>, streams: Streams);

// crates/ssh/src/channels.rs: a russh channel with its reading task (7.3)
pub struct Pumped { /* AsyncRead + AsyncWrite; a write ends when the channel does */ }
pub struct Opener { /* clone: opens channels on the connection of now */ }
impl Opener {
    pub async fn direct_tcpip(&self, host: &str, port: u16, from: (&str, u16)) -> Result<Pumped, ChannelRefused>;
    pub async fn subsystem(&self, name: &str) -> Result<Pumped, ChannelRefused>;
    pub async fn forward(&self, host: &str, port: u16, on: bool) -> Result<(), ChannelRefused>;
}
/// What the server opens, sorted by kind by B1's handler, rejected unless it was asked for; B2 accepts or rejects.
pub enum Incoming { Forwarded { address: String, port: u16 }, Agent, X11 }
pub struct Offered { pub what: Incoming, pub reply: Reply }
impl Reply { pub async fn accept(self) -> Result<Pumped, Gone>; pub fn reject(self, why: ChannelRefused); }
```

B3 and B4 meet in `hop.rs`'s `HopHandle { send(SshCommand, Extra), give(Handover) -> SocketId, binding() }`, written by B3 first; B4's modules each have `fn on(&mut self, event, hop: &HopHandle)` and keep their own state.

**Stage 3: the window.** Needs the approved drawings.

| Part | Writes | Agent |
| --- | --- | --- |
| C1 | `app/src/bridge/ssh*.rs`, `app/src/view/session*.rs`: models for tabs, cards, questions, files (hidden ones left out here), tunnels (saving one through the source), log; sends the notifications through `crates/platform` while the window is not in front; gives `SshPreferences` from the settings | rust-core |
| C2 | `app/cpp/terminalsurface.*`, `app/qml/session/Terminal*.qml`, split, search, paste review | qml-ui |
| C3 | `app/qml/session/`: connecting, questions, host keys, refused, lost, stopped; tab strip and its menus; Test connection in the editor; "Connect without them" in the approval | qml-ui |
| C4 | `app/qml/session/`: Files, transfers, Tunnels, log, the header with its warnings; the editor's and the settings' new rows of 14 | qml-ui |
| C5 | their tests on the screen; the guide's pages on SSH | test-engineer |

**Reviews**: security-reviewer and code-reviewer after each stage; for security first A3, A4, B1, B3.

The service takes `SshPreferences` as values; they come from `crates/settings` and the overrides of `crates/state`.

## Sources

- [russh-log], [russh-auth] russh 0.67.1's own source and release notes: `src/client/{mod,encrypted}.rs`, `src/auth.rs`, `src/negotiation.rs`, `src/keys/agent/`; advisories and issues at github.com/Eugeny/russh (numbers in the text), read 2027-01-02
- russh-sftp 4.0.0, ssh-key 0.7.1: their source on crates.io
- [ossh-107] OpenSSH 10.7 release notes (2026-12-28), openssh.com/txt/release-10.7
- [ossh-connect], [ossh-connect2], [ossh-client], [ossh-channels], [ossh-agent], [ossh-u2f], [ossh-proposal] OpenSSH 10.7p2: `sshconnect.c`, `sshconnect2.c`, `clientloop.c`, `channels.c`, `PROTOCOL.agent`, `PROTOCOL.u2f`, `myproposal.h`; also `PROTOCOL.sshsig`, `ssh-agent.c`, `PROTOCOL`, `readconf.c`, `sftp-client.c`, `ssh_config.5`
- [hostkeys-draft] draft-miller-sshm-hostkey-update; [sftp-02] draft-ietf-secsh-filexfer-02
- [x-security] X.Org, Security Extension Specification, version 7.1, and `securproto.h` (xorgproto); xserver 21.1.18 `Xext/security.c`, `os/{auth,connection,mitauth}.c`; libXau; libxcb `xcb_auth.c`
- RFC 4251, 4252, 4253, 4254 (SSH), 4256 (keyboard-interactive), 8308 (extensions), 8332 (RSA with SHA-2), 9987 (agent), 1928 (SOCKS 5); CTAP 2.1
- CVE-2023-51385 (`%h` in a shell), CVE-2024-24576 and CVE-2024-43402 (arguments of batch files), CVE-2021-36367 (a sign-in without the key that was meant)
- `research/m0/protocols/RESULTS.md`, `research/m0/terminal/RESULTS.md`
