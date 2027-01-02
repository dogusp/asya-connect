# SSH in Asya Connect: terminal, files and tunnels

The design of M3 and M4 (ROADMAP): SSH sessions with their terminal, SFTP, and tunnels (local, remote, SOCKS,
agent and X11 forwarding) on Linux, Windows and macOS. Written 2027-01-02. **Nothing in here is built.** What was
looked up names its source in square brackets (list at the end). What could not be confirmed is marked
**[measure: X]**; section 13 says what X has to answer. Those programs run in the build round with everything else
(CLAUDE.md, "Write first, build once"), so each assumption sits behind one function, and a measurement that says
otherwise changes one file.

It continues docs/PORT.md (sockets, handles, folders, per system) and ARCHITECTURE 2, 3, 4.1 and 4.4. Where it changes
them, section 15 lists it. Signatures here are the contract between the parts: whoever needs another one asks the
main session, and the change is made here first.

## 1. The decisions

| # | Question | Decision |
| --- | --- | --- |
| D1 | SSH library | **russh =0.67.1**, in the worker only, without compression, 3DES, CBC and DSA (2.1) |
| D2 | SFTP library | **Our own SFTP version 3 client**, `crates/sftp`. Not russh-sftp (2.3) |
| D3 | Who decides | The main process decides every step (which host key, which sign-in, which tunnel). The worker carries out one step and reports it (3) |
| D4 | Who signs | The main process. It **builds** the bytes that are signed itself and never signs bytes a worker sent (5.3) |
| D5 | Jump hosts | **One worker per hop.** The main process carries the bytes from one to the next, unread (6.1) |
| D6 | `ProxyCommand` | A child of the main process, without a shell, not confined, after approval (6.2) |
| D7 | Terminals | A split and a duplicated tab are further channels on the same connection, at most 4 on one (7.1) |
| D8 | A lost connection | The worker stays, with its terminal and scrollback, and is given a new connection. Everything is checked and signed in anew (7.4) |
| D9 | Local files | **The main process opens each file, on every system**, and hands over that one handle. An SSH session gets no folder (9.2) |
| D10 | SOCKS | Parsed in the worker; the main process only accepts (10.3) |
| D11 | X11 | Untrusted only. The worker checks the made-up cookie; the main process opens the display with the real one, which the worker never sees (10.6) |
| D12 | Agent forwarding | The worker takes the protocol apart; the main process asks the user for each signature (10.5) |
| D13 | `UpdateHostKeys` | Yes, only adding proven keys to our own file; nothing is removed by it (4.4) |
| D14 | Keyboard protocols | xterm's keys. Kitty's and `modifyOtherKeys` stay off (8.4) |
| D15 | Password methods | A stored password is sent by `password`; where only `keyboard-interactive` is offered, to its first hidden prompt, once (5.5) |
| D16 | No fallback | A refused key never turns into a password question. Only a server that accepted one part and wants another makes us ask for it (5.2) |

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
`ssh-key` stays `=0.7.1`, which russh asks for (`0.7`). russh is a dependency of `crates/ssh` alone; **the main process does
not link it**. russh writes debug lines about what it sends through `log`; the worker connects `log` to nothing (ARCHITECTURE 4.4).

**Algorithms**, in this order, fixed in `crates/ssh/src/algorithms.rs`:

| | |
| --- | --- |
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512` (and its `@openssh.com` name), `curve25519-sha256` (and `@libssh.org`), `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group14-sha256`, `ext-info-c`, `kex-strict-c-v00@openssh.com` |
| Host keys | what `Snapshot::order_host_key_algorithms` says, from: certificates first, then ed25519, ecdsa 256/384/521, rsa-sha2-512, rsa-sha2-256. **Never `ssh-rsa`** (SHA-1) |
| Ciphers | `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes192-ctr`, `aes128-ctr` |
| MAC | `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512`, `hmac-sha2-256` |
| Compression | `none` |

`Preferred::host_key_certificates` is empty by default in russh; without setting it no server ever shows a certificate. We fill it
only if the snapshot holds a `@cert-authority` line for this host, as a certificate we cannot judge only hides the key that we know.
A connection without a post-quantum key exchange works and is noted in the log ("Everything"), not on the screen: the user can't change it.

**What it lacks, and what becomes of it:**

| Gap | What we do |
| --- | --- |
| Host certificates are only checked for their type | ours already: `crates/hostkeys` |
| No time limits for connect, key exchange, sign-in, channel opens | ours, 7.2 |
| The client stands still when one channel's queue is full (#882); a writer on a window of zero never wakes when the channel closes (#866, #867, #888); a close that is not delivered (#865, #878, #887) | Ours: every channel has its own reading task that always drains (7.3), and each write waits for the channel's end too. Fixes are followed upstream |
| While a signature or an answer is awaited, its loop reads nothing and sends no keep-alive [russh-auth] | Accepted: the server's own limit (`LoginGraceTime`, 120 s in OpenSSH) ends it. A connection that ended while the user was answering is made again by itself, once (5.6) |
| A password that has expired (`SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`, RFC 4252 section 8) is dropped and nothing ever comes back | Our limit of 60 s ends it with words that name the likely reason (11). **Upstream: the message as its own reply**; changing the password in Asya Connect comes with it. **[measure: S4]** |
| A prompt that is not UTF-8 ends the connection (#900) | Accepted until the pull request is released; RFC 4256 section 3.2 demands UTF-8 |
| `publickey-hostbound-v00@openssh.com` | Not offered. An agent's key that is restricted to certain hosts (`ssh-add -h`) is then refused by the agent; we say so (11). **Upstream** |
| A server that offers no method at all ends the session (`NoAuthMethod`) | Ours: words for it |
| `sk-*` keys | The signature is made outside russh anyway (5.3), and the `Signer` takes any signature blob. Nothing is missing |
| `ext-info-in-auth`, `hostkeys-00`, `server-sig-algs`, strict key exchange, `session-bind`, streamlocal, X11 and agent channels | there |
| Copies of the password in its write buffer (#792, #885) | Accepted: in the worker that has the password anyway, until the buffer is used again. ARCHITECTURE 10.5 gets a line |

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
atomic replacement, hostile names) lies above any library and would be ours in any case. About 1,500 lines. Versions 4 to 6 are not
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

/// What travels beside it. `handle_count()` is 0, 1, 1.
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
- A file handle is checked where it arrives (Linux and macOS: a regular file; Windows: `GetFileType` is a disk).
- **Back-pressure.** To the worker: the main process never waits, and a worker that does not read is ended (`PeerBacklogged`), so the main process
  itself bounds what it sends: bytes of a paste wait for `Pasted`, files go through handles, at most 64 connections are on their way.
  From the worker: `core/session.rs` reads nothing while nobody takes its events, as today.
- The SSH side's decoder refuses trailing bytes. A message that decodes but breaks a rule of this document ends the session as `ProtocolViolation`.

### 3.2 `crates/ssh-wire`: every message

New crate, plain data, used by both sides; depends on `ipc` (bounded types) and `terminal-wire`. Text of a server is always
`Plain<N>`, a `BoundedString` made by `terminal_wire::text::plain` in the worker and made again by the main process.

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
    /// All answers in one Secret, one after the other; `lengths` says where each ends.
    Answers { attempt: Attempt, step: Step, lengths: BoundedVec<u16, MAX_PROMPTS> },
    ProveHostKeys { keys: BoundedVec<KeyBlob, 1> },                   // one at a time, so that it fits a packet
    /// Sends a keep-alive now and waits at most `seconds` for any answer (after sleep).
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
    pub host_keys: BoundedVec<Algorithm, 32>,       // in order, certificates included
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
    SigAlgs { attempt: Attempt, names: BoundedVec<Algorithm, 64> },   // server-sig-algs, RFC 8308 section 3.1; before Tried of `None`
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
running `PublicKey` step and once in it; no `Tried` for a step that does not run; no terminal output before `TerminalOpened`; `Wants` only for a remote tunnel
that is open, or a display when X11 was given; `AgentAsked` only when the agent was given; job ids only ones that run. Messages of an older attempt are dropped.

## 4. Host keys

### 4.1 At every connection and every hop

1. **Before anything is opened**: `KnownHosts::snapshot()` with the connection's own files (`HostKeySettings`, paths through `to_open(home)`). A revocation file that
   cannot be read stops here. For each hop its own settings and its own `Target::new(host, port).with_alias(alias)`.
2. `Snapshot::order_host_key_algorithms` gives the order, so that a host whose key is known is asked for that kind of key first.
3. `SshEvent::HostKey` → `HostKey::from_wire` → `Snapshot::check(target, key, now)` → the table below → `SshCommand::HostKey`.
4. Nothing of a sign-in is sent before `accepted: true`. The worker has nothing it could send: the name of the user and the methods come after.

| `Verdict` | What happens | Screen |
| --- | --- | --- |
| `Known` | goes on; the header says how it was checked ("host key ED25519 verified", "certificate from *comment of the authority*") | `connecting` |
| `Unknown` | question | `host-key-new` |
| `Changed` | the connection stops; replacing needs the host's name typed | `host-key-changed` |
| `Revoked` | the connection stops, and there is no way on | **missing** (14) |
| `OwnFileDamaged` | the connection stops; the lines are shown, **Repair** | **missing** (14) |
| a certificate that does not hold (`CertificateOutcome`) | The key inside is then looked at as a plain key, as OpenSSH does (`check_host_cert`, `sshconnect.c` [ossh-connect]); the reason goes into the question and the log | `host-key-new` with one line more |

- **Trust and connect**: `KnownHosts::trust`. `Saved::Unconfirmed` and every `KnownHostsError` are shown (11); the connection goes on, as the user trusted this key now.
- **Trust once**: kept in the tab's `SshSession` in memory: (target, fingerprint). It holds for reconnects of this tab and its duplicates, and is gone with it.
- **Close, Cancel**: `accepted: false`, and the worker ends the connection.
- The question is about the connection that waits. The server may end it meanwhile (`LoginGraceTime`): section 5.6.

A key exchanged anew during a session must be the same (russh's default, kept). If not: `Lost::Handshake(HostKeyRefused)`, no reconnect by itself.

### 4.2 Hops

Each hop is a target of its own, and the question names it: "First connection to **bastion-01**", with "on the way to web-01" in the second line (a line more in
`host-key-new`, 14). `localhost` behind a jump host is looked up under its own name as any other: two machines' `localhost` then clash, which the changed-key screen
explains by proposing a host-key alias.

### 4.3 Algorithms and old servers

A server that only has `ssh-rsa` (SHA-1) or DSA keys is not connected to: "web-01 only offers outdated host keys." There is no option for it (source-format: no keys for
algorithm lists). That shuts out OpenSSH before 7.2 (2016) and some old network devices; it is written into the guide.

### 4.4 `UpdateHostKeys`

Yes, as OpenSSH's default is [ossh-client]. Without it every planned change of a server's key becomes the "someone may be listening" screen, and people learn to type the name without thinking.

After sign-in a server may send `hostkeys-00@openssh.com` [hostkeys-draft]. Conditions, all of OpenSSH's (`client_input_hostkeys`) and stricter in the last two:

- only if the verdict was `Known` by a plain line of **our own file**, not once-trusted, not by an authority, not by an alias;
- only if no line for this host has a marker, a pattern or is in the user's or the system's file alone;
- certificates and kinds we do not offer are passed over; the same key twice, or more than 16, ends it without a change;
- new keys are proven with `hostkeys-prove-00@openssh.com`, one key at a time. The worker sends the request with russh's `Handle::send_global_request` (not `hostkeys_prove`, which keeps the signature to itself) and passes
  the signature on. **The main process checks it**: over the request's name, the session id of `Secured` and the key's bytes (`client_global_hostkeys_prove_confirm` [ossh-client]), RSA with SHA-2 only;
- a key that is known under another name already is not added;
- **nothing is ever removed.** OpenSSH removes keys the server no longer names; we list them in the log. A server that was taken over for an hour could otherwise throw out the true key.

Each added key is one line in the log: "web-01 also has an ED25519 key. It was added to the saved ones." No message in the window.

```rust
// crates/hostkeys/src/update.rs
impl Snapshot {
    /// The offered keys that are new and may be added; empty when one of the conditions does not hold, with the reason for the log.
    pub fn additions(&self, target: &Target, known: &PublicKey, offered: &[PublicKey]) -> Result<Vec<PublicKey>, NotUpdated>;
}
impl KnownHosts {
    /// Adds the proven keys if `known` is still saved for `target` in our own file. All or none, under the file's lock.
    pub fn add_proven(&self, target: &Target, known: &PublicKey, proven: &[PublicKey], now: SystemTime) -> Result<Saved, KnownHostsError>;
}
```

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

1. `Method::None` first, as OpenSSH: it tells the methods. A server that accepts it lets everybody in: signed in, and a line in the log.
2. By `SignIn`:

| `sign_in` | Steps |
| --- | --- |
| `Credential` with a key, `KeyFile` | the key with its certificate if it has one, then the key alone |
| `VaultCertificate` | a fresh key pair and its certificate (5.4) |
| `Agent` | the agent's keys, 5.3 |
| `Credential` with a password | `password`, or else `keyboard-interactive` (5.5) |
| `Ask` | `keyboard-interactive` if offered, or else `password`: OpenSSH's order |

3. **Partial success** (`Refused { partial: true, left }`): the list starts again with the methods in `left` [RFC 4252 section 5.1]. What succeeded is not used again. For `keyboard-interactive` and
   `password` the user is now asked; a one-time code arrives this way. For `publickey` another configured key is tried if there is one.
4. Anything else that is refused ends with `auth-failed`. No password question after a refused key (D16): the connection says how it signs in, and a password typed into an unexpected question goes to whoever runs that server.
   If `left` has nothing we have: "web-01 asks for another sign-in" (to-draw I3).

Limits: 3 tries for a typed password or passphrase (`NumberOfPasswordPrompts`), 10 rounds of `keyboard-interactive`, 16 keys of an agent, 24 steps in all.

### 5.3 Keys, and who signs

**The main process makes the bytes.** A signature for publickey is over (RFC 4252 section 7): the session id, `50`, the user, `ssh-connection`, `publickey`, `TRUE`, the
algorithm, the key. The worker sends nothing but "the server takes this key" (`SignatureWanted`). The main process puts the bytes together from what it knows itself: the user and key of the running step, and the session id of
`Secured`. So nothing a worker writes is ever signed but the 64 bytes of the session id. In the worker, our `auth::Signer` waits for `Signed` and appends the blob to
russh's own `to_sign` [russh-auth]; if the two sides built different bytes, the server refuses.

Before it signs, the main process checks `Binding`: `signature` over `session_id` by `host_key`, and that `host_key` is the one it accepted (for a certificate, the key in it). An agent is bound with the same three values.

What a taken-over worker can still do: while this sign-in runs, have one signature with each key that is tried made for a session id of its choice, if its server signs that id with its own host key. A server can
so sign in at another server as the same user with the same key, for as long as this sign-in lasts, if the key is accepted there. Only `publickey-hostbound-v00` at the other server prevents it (2.1). The log
shows each signature. ARCHITECTURE 10.5 gets this line.

`crates/credentials` (new, main process):

```rust
pub struct Credentials<V, H> { /* the own vault, HashiCorp Vault's account, the key files, the agent, security keys */ }

/// What the connection signs in with, resolved. Secrets inside are wiped when it is dropped, which is right after the sign-in.
pub enum Resolved { Password { user: Option<UserName>, password: SecretBytes }, Keys(Vec<SigningKey>), Agent(AgentKeys), Ask }

/// The effective sign-in of one connection: `SignIn` with its user, service, host and port, and the key that worked last.
pub struct SignInWith<'a> { pub sign_in: SignIn<'a>, pub user: Option<&'a UserName>, pub sent_to: &'a broker::Target, pub last: Option<Fingerprint>, pub forwards: Forwards }

pub struct SigningKey { pub public: PublicKey, pub certificate: Option<Vec<u8>>, source: KeySource }
enum KeySource { Private(Box<ssh_key::PrivateKey>), Agent(AgentKey), SecurityKey(SkKey) }

impl<V: OwnVault, H: CertificateSigner> Credentials<V, H> {
    pub async fn resolve(&self, what: &SignInWith<'_>, ask: &dyn AskUser) -> Result<Resolved, CredentialError>;
}
impl SigningKey {
    /// The algorithms this key can sign with, best first, cut to what the server takes (`server-sig-algs`, RFC 8308).
    pub fn algorithms(&self, server: Option<&[String]>) -> Vec<String>;
    /// `data` is made by `userauth_bytes` and by nothing else: the type says so.
    pub async fn sign(&self, data: &AuthBytes, algorithm: &str, touch: &dyn Touch) -> Result<Vec<u8>, SignError>;
}
pub struct AuthBytes(Vec<u8>);
pub fn userauth_bytes(session_id: &[u8], user: &str, algorithm: &str, key: &[u8]) -> AuthBytes;

pub trait AskUser: Send + Sync {          // answered by the window; `None` is Cancel
    fn passphrase(&self, key: &KeyLabel, again: bool) -> BoxFuture<'_, Option<Typed>>;
    fn unlock_vault(&self, for_what: &CredentialName) -> BoxFuture<'_, bool>;
    fn set_up(&self, name: &CredentialName) -> BoxFuture<'_, bool>;
    fn vault_sign_in(&self, server: &str) -> BoxFuture<'_, bool>;
}
pub struct Typed { pub secret: SecretBytes, pub keep: Option<KeepAs> }
pub trait OwnVault: Send + Sync { fn secret(&self, name: &CredentialName) -> Result<Secret, OwnVaultError>; fn put(&self, name: &CredentialName, secret: Secret) -> Result<(), OwnVaultError>; }
pub trait CertificateSigner: Send + Sync { fn sign(&self, role: &VaultRole, request: &SignRequest) -> BoxFuture<'_, Result<UserCertificate, CertificateError>>; }
pub trait Touch: Send + Sync { fn show(&self, step: fido::Step); fn pin(&self, prompt: fido::PinPrompt) -> Option<fido::Pin>; fn cancel(&self) -> fido::Cancel; }
```

- **RSA**: `rsa-sha2-512`, then `rsa-sha2-256`, by `server-sig-algs`; without that list `rsa-sha2-512` is tried first, then 256. Never `ssh-rsa`. OpenSSH 7.4's list is known to be incomplete (`SSH_BUG_SIGTYPE74`): for it both are tried.
  RSA below 2,048 bits signs nothing.
- **Key files** (`key.rs`): read by the main process with `fs::read_file`, at most 64 KiB, regular file only, only after approval (a power). Formats: OpenSSH's; PKCS#1, PKCS#8 (plain and
  encrypted), SEC1, as cloud providers hand them out; PuTTY's `.ppk` 2 and 3. Refused with words: a key encrypted the old way (`Proc-Type: 4,ENCRYPTED`, MD5), DSA, a `.pub` file. bcrypt and Argon2 run on a blocking thread, with their cost bounded (1,024 rounds; 1 GiB and 16 passes).
  OpenSSH refuses a file others can read; we go on and write it into the log: the connection would not become safer by failing, and Windows' lists say yes to administrators.
  A certificate beside it (`<key>-cert.pub`) is used if it is for this key and valid.
- **Agent** (`agent.rs`): `platform::agent::connect`; `session-bind@openssh.com` first (an agent that does not know it answers FAILURE, which is fine [ossh-agent]) **[measure: S5]**; then the list. Certificates first, then keys, in the agent's order; the one that worked last time
  for this host comes first. That is remembered as a fingerprint in local state: most servers count six tries, and people with many keys fail for no visible reason. Keys with an algorithm the server does not take are not offered.
- **Security keys** (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) [ossh-u2f]: through an agent they work as any key. From a key file, or an OpenSSH key in the vault, the private part is the key handle, and `crates/fido` signs:

```rust
// crates/fido/src/lib.rs, new. An assertion (CTAP 2.1, section 6.2) without hmac-secret.
pub struct SshSign<'a> { pub application: &'a str, pub key_handle: &'a [u8], pub message: &'a [u8], pub verify_user: bool, pub algorithm: SkAlgorithm }
pub struct SkSignature { pub signature: Vec<u8>, pub flags: u8, pub counter: u32 }
pub fn sign(request: &SshSign<'_>, window: Window, ask: &mut dyn Conversation, cancel: &Cancel) -> Result<SkSignature, FidoError>;
```

  The blob is `string algorithm, string signature, byte flags, uint32 counter`; `message` is the bytes of 5.3, and the key signs over their SHA-256. They are given whole because `webauthn.dll` makes the hash itself, of what it calls `clientDataJSON`; whether it takes
  any bytes there is **[measure: S6]**. `verify_user` is the flag 0x04 in the key. Screen H1.

### 5.4 A certificate from HashiCorp Vault

A new ed25519 key pair for each connection, in memory only, signed by `VaultClient::ssh_sign` with the user as principal and `DEFAULT_SIGN_TTL` (10 minutes). Extensions: `permit-pty` and `permit-port-forwarding` as
`SignRequest::new` has them, plus `permit-agent-forwarding` and `permit-X11-forwarding` if the connection forwards them. Critical options (`force-command`, `source-address`) are shown before connecting, once for each set (I3). A reconnect
makes a new one. If Vault's sign-in has ended: question 5 of B3.

### 5.5 Passwords and questions

- **Stored password**: `password` if offered. If only `keyboard-interactive` is: the first round with exactly one prompt whose answer is hidden gets the stored password, once in an attempt; every other round goes to the user.
  Most servers with PAM and `PasswordAuthentication no` ask just that, and the same server would have got the password anyway.
- The password goes as `Extra::Secret` the moment the step starts, and is dropped here at once. It is never kept for a reconnect if the user typed it: it is asked for again. One from the vault is read again.
- **Questions of the server**: `Questions` with `more: true` (over 8 prompts, or a text over its bound) ends the connection: "web-01 asks too much at once." A round with no prompt is answered at once (RFC 4256 section 3.2 asks for it) and its text shown in the log.
  The title is ours, the text is the server's, in a box that says so; no link in it can be pressed.
- **Banner**: shown in the log and, if the sign-in then fails or asks, folded under "web-01 says" in that card. Not on every connection: banners are legal notices, and the terminal shows the real greeting.
- "Keep it in my vault": stored only after `SignedIn`.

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
- At most 8 hops (`MAX_JUMP_HOPS`), so at most 9 workers for a tab. Each is measured against the memory in S1.
- **Hops are not shared between tabs** in v1.0.0. Two tabs through one bastion sign in there twice. Sharing (OpenSSH's `ControlMaster`) would tie tabs to each other's lives.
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
// Handover gains `kind: StreamKind`. Ways count in `Relays` (256 for a session).
```

### 6.2 `ProxyCommand`

- **Run by the main process**, in the broker, after the approval that shows the command. It is the user's own program (`nc`, `cloudflared`, `aws`), which needs the user's network, files and sign-ins. Confined it could do nothing; it is as free as if the user had typed it, and the approval says "Runs a command on this computer".
- **Without a shell.** The command is split into words by the rules of `crates/ssh-config` (quotes `'`, `"`, backslash; on Windows the backslash is an ordinary character outside quotes). Then `%h`, `%p`, `%r`, `%n`, `%%` are replaced **inside** their word; any other `%` is refused. A word is never split again. OpenSSH gives the line to `$SHELL -c "exec …"` (`sshconnect.c`); so a command with
  `|`, `>`, `$(`, `&&` or `~` at the start of a word does not work here, and the editor says so when it is typed: "Asya Connect runs this without a shell. Put a script around it."
- The program is found as the system finds it (`PATH`; on Windows only `.exe` and `.com`, **never `.bat` or `.cmd`**, whose arguments `cmd.exe` reads a second time, CVE-2024-24576), in the home folder.
- Its environment is the main process's without `ASYA_CONNECT_*`, the activation tokens and `LD_PRELOAD`-like variables of our package (AppImage, Flatpak: the host's values are put back). In a Flatpak it runs inside the sandbox of the package, where most such programs do not exist: the error says so.
- Standard input and output go through `Way::to`; standard error line by line into the log, 200 lines of 500 bytes, made plain.
- It ends when the connection does: its input is closed, after 2 s its group is ended (Linux and macOS: own process group, `SIGTERM`, then `SIGKILL` after 2 s; Windows: a job with kill-on-close, which also holds when we die).
- `jump` and `proxy_command` exclude each other (source-format). A hop may have one: only the first of a way, as all others are reached through a channel.

```rust
// crates/broker/src/program.rs, program/{unix,windows}.rs
pub struct ProxyCommand { words: Vec<OsString> }
impl ProxyCommand { pub fn new(command: &str, host: &str, port: u16, user: &str, name: &str) -> Result<Self, ProxyCommandError>; }
pub struct RunningProxy { /* ends the program when dropped */ }
impl RunningProxy { pub async fn exited(&mut self) -> ProgramExit; pub async fn next_line(&mut self) -> Option<String>; }
pub fn run_proxy(command: &ProxyCommand, home: &Path) -> Result<(Handover, Way, RunningProxy), ProxyCommandError>;
```

## 7. The life of a session

### 7.1 One connection, several channels

Terminal, files and tunnels share one connection and one worker. SFTP is opened when Files is first shown.

- **Split** and **Duplicate session** open another terminal on the same connection: no new sign-in, no second code from the phone. At most 4, so that their scrollbacks fit the worker's 4 GiB (549 MiB each at most, `MAX_SCROLLBACK_CELLS`). The fifth, or a server that refuses another (`MaxSessions`, 10 in
  OpenSSH), gives a new connection by itself. **Connect as someone else…** always does.
- A tab shows terminals; the connection ends when its last terminal is closed. Closing a tab asks only if a file is being sent or a tunnel is in use (I1).
- The shell ended by itself (`TerminalClosed`): with status 0 its tab closes as in every terminal; otherwise the output stays under a line "Ended with status 127" and Enter closes it. A connection without terminals but with a transfer in progress stays until that is done.
- A server without a shell (a tunnel-only account): `TerminalFailed(Prohibited)` is shown in the terminal's place; files and tunnels go on.

Requests for a terminal (RFC 4254 section 6.2): `pty-req` with the type (default `xterm-256color`), size in cells and pixels, no terminal modes but `VERASE` 127 and `IUTF8` 1; `env` `LANG` is not sent (OpenSSH sends it only by configuration, `SendEnv`), only `COLORTERM=truecolor`; then
`auth-agent-req@openssh.com` and `x11-req` if given; then `shell`. With `want_reply` on all but `env`; a refused `pty-req` is an error.

### 7.2 Limits of time

| What | Limit | Where |
| --- | --- | --- |
| Name and TCP connection | the setting, 15 s (5 to 120) | `Timeouts::connect` and `attempt` of the broker |
| First byte to the host key | the same value again | worker, `handshake_seconds` |
| A sign-in step without a question to the user | 60 s (PAM waits seconds after a wrong password; a directory can be slow) | worker |
| A question to the user | none of ours; the server ends it | |
| A signature | 120 s: agent or touch | main |
| A channel | 15 s | worker |
| SFTP, one request | 30 s from when it was **sent**; listing and reading start anew with each answer | `crates/sftp` |
| Goodbye | 2 s | session's grace |

### 7.3 Tasks in the worker

`current_thread` runtime, as today. One task for russh's own loop; **one reading task for each channel that always drains it** into that channel's own bounded queue. When that queue is full the task stops asking for more, so that channel's window runs dry and the others go on (russh returns window only as it is read, since 0.67).
Queues: terminal 1 MiB, tunnels and ways 256 KiB, SFTP by its own requests. russh's window for a channel: 2 MiB. The terminal is fed in steps with a deadline of 5 ms between which the loop serves the others.

### 7.4 Reconnecting

What ended decides:

| What | By itself? |
| --- | --- |
| `Lost`: `Closed`, `Reset`, `TimedOut`, `Silent`, after a successful sign-in | yes, if the setting is on |
| The server said goodbye (`ByServer`) with code 11, or the shell ended | no: somebody did that |
| Sign-in refused, host key refused, changed or revoked, approval withdrawn | no |
| Stopped by the sandbox, ended unexpectedly | no (I3); Reconnect starts a **new worker** |

- Waits: 2, 8, 15, 30, 60 s; five tries, then `disconnected` stays with Reconnect. "Reconnect now" tries at once. The count starts anew after a connection that lived a minute.
- The worker stays: terminal, scrollback, selection and search go on working on what is there. It is given a new stream and a new `Attempt`. The host key is checked and the sign-in made as at first. It is the same server that had this worker before, so nothing is gained by a new one; the lock is unchanged.
- **Nothing pops up.** A try that needs the user (password, code, passphrase, locked vault, touch) stops with the banner: "web-01 is there again. Sign in." and the question opens when the tab is in front or its button pressed.
- All hops before the lost one that still stand are used again; the ones behind it are new.
- After signing in, every terminal gets a new shell. `Terminal::restart` (8.6) leaves the other screen, switches every mode off, and writes a line: `── Connection lost 10:41 · connected again 10:42 ──`. What ran on the server has ended; `tmux` is the answer to that, and the guide says so.
- Tunnels that were open open again under the same ports: their listeners stay open during the tries, and a program that connects meanwhile is closed at once. Transfers go on (9.4).
- An added tunnel, "trust once" and the split stay, as they belong to the tab.

### 7.5 Silence, sleep and another network

- **Keep-alive** 30 s × 3 (the connection's fields): russh sends `keepalive@openssh.com` after 30 s in which nothing came, and ends after the fourth stays unanswered: at most 120 s [russh-auth]. 0 switches it off.
- **Typing into nothing**: if something was sent and nothing came for 5 s, one keep-alive is sent at once; while nothing comes, `Quiet { seconds }` at 10 s and then every 5 s. The header then says "No answer for 20 s" (**one line to add to `session-panels`**, 14). The connection is not ended for it.
- **Sleep**: the main process looks every 5 s at the wall clock and the steady clock. If they moved apart by more than 15 s, or the look itself came more than 15 s late (Windows' steady clock goes on during sleep), the computer slept: `Probe { seconds: 10 }` to every session; no answer is `Silent`, and it reconnects. **[measure: S8]**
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
}
pub struct OpenSsh { pub connection: Arc<ResolvedConnection>, pub size: TerminalSize, pub as_other: bool }
pub struct SshPreferences { pub connect: Duration, pub reconnect: bool, pub downloads: DownloadTo, pub name_clash: NameClash,
    pub scrollback: u32, pub palette: Palette, pub ask_agent_use: bool }   // given by whoever has the settings; no file here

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
    Question(QuestionId, Question),          // ApprovePowers, HostKeyNew, HostKeyChanged, Password, Server, Passphrase, Unlock, VaultSignIn,
                                             // SetUp, CertificateLimits, AgentUse, Touch, FileThere
    QuestionGone(QuestionId),
    Connected(Identity),                     // for the header
    Terminal(TerminalId, SessionEvent),
    TerminalEnded(TerminalId, Exit),
    Lost(LostState),                         // reason, next try, count
    Files(FilesChange), Tunnel(TunnelKey, TunnelState),
    Quiet(Option<Duration>), Log(u64),
    Ended(SshEnd),
}
```

Files: `mod.rs` (service), `session.rs` (the task of one session), `hop.rs` (one worker from `Connect` to signed in), `peer.rs` (3.2's rules), `plan.rs`, `hostkey.rs`, `reconnect.rs`, `log.rs`, `words.rs` (11), `tunnels.rs`, `forwarding.rs`, `files.rs`, `transfers.rs`, `local.rs`.
`core/session.rs` gains `Session::send(ProtocolBytes, Extra)`, `Session::give_relayed(Handover)` and `SessionEvent::Protocol(ProtocolBytes)`; the pings and the end stay as they are.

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
- **Ctrl+C stays quick under `yes`**: input is looked at between steps, and what is queued is at most the channel's window (2 MiB) and the 1 MiB queue, under 100 ms of work at the 41 to 100 MB/s of M0. **[measure: S7]**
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
- **Sizes**: a cell is the font's advance and line height, rounded to physical pixels at the screen's scale. Columns and rows follow the item; the rest is margin. 6 to 72 points (`state`), default 13 px.
- **Cursor**: shape and blink from the user; a hollow box without focus.
- **Accessible**: role Terminal, the visible screen as text through `QAccessibleTextInterface`, output announced at most once a second; the same as what a screen reader gets from other terminals. **[measure: S7]** with Orca, NVDA, VoiceOver.

### 8.3 Colours

`Palette` in `terminal-wire` carries them; "Automatic" follows the window's light or dark. **The schemes are not written down yet** (DESIGN: "with M3"): two of our own, *Asya dark* and *Asya light*, each text colour at least 4.5:1 on its background except for black and bright black, plus Solarized, Gruvbox,
Nord and Tango in both forms, whose licences are MIT or public domain. ux-designer writes the values into DESIGN first (14). A server may ask for colours (OSC 10, 11, 4) and is answered from the palette; it may change them for its own terminal.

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

### 8.6 What `crates/terminal` still needs

The crate is being changed by another agent; these come after it, as a part of their own (A6):

```rust
impl Terminal {
    /// For a new shell after a lost connection: ends what sequence is open, leaves the other screen, resets every mode, margins, character sets, colours and the
    /// keypad, keeps the scrollback, moves below the last line that holds something and writes `line`, made plain.
    pub fn restart(&mut self, line: &str);
    /// Scrollback and screen as UTF-8 text, wrapped lines joined, with an end after each line. Concealed text as in a copy. Called in pieces until it says 0.
    pub fn text(&self, from: &mut TextPosition, out: &mut Vec<u8>, most: usize) -> usize;
}
pub enum TerminalCommand { /* … */ ClearScrollback }     // last variant; what CSI 3 J does, by the user
```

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
    Set { job: JobId, path: RemotePath, mode: Option<u32>, modified: Option<u32> },
    /// From the server into the File it carries, beginning at `offset`.
    Get { job: JobId, path: RemotePath, offset: u64, expected: Option<Mark> },
    /// From the File it carries into a new file, or from `offset` into the one that is there.
    Put { job: JobId, path: RemotePath, offset: u64, mode: u32 },
    Stop { job: JobId },
}
pub enum FileEvent {
    Ready { version: u32, limits: Limits, can: Extensions, home: RemotePath },
    Failed { why: NoSftp },                  
    Page { job: JobId, entries: BoundedVec<RemoteEntry, 256>, last: bool },
    Found { job: JobId, entry: RemoteEntry }, RealPath { job: JobId, path: RemotePath },
    Progress { job: JobId, bytes: u64 },                      // all before it has arrived, without a gap; 4 a second at most
    Done { job: JobId, bytes: u64 },
    Trouble { job: JobId, what: FileFailure, bytes: u64 },
}
pub struct RemoteEntry { pub name: RemoteName, pub kind: RemoteKind, pub size: Option<u64>, pub mode: Option<u32>, pub uid: Option<u32>, pub gid: Option<u32>, pub modified: Option<u32>, pub link: Option<RemotePath> }
/// A page holds as many entries as fit one message.
pub enum RemoteKind { File, Folder, Link { to: LinkTo }, Other }      // LinkTo: File, Folder, Nothing, Unknown: what STAT says
pub struct Limits { pub packet: u32, pub read: u32, pub write: u32, pub handles: Option<u32> }
pub struct Extensions { pub posix_rename: bool, pub fsync: bool, pub hardlink: bool, pub statvfs: bool }
pub enum NoSftp { Refused, NotSftp { text: bool }, TooOld { version: u32 }, Ended, NoAnswer }
pub struct Mark { pub size: u64, pub modified: Option<u32> }
pub enum FileFailure { NotFound, Denied, Exists, NoSpace, NotSupported, Changed, LocalDisk(i32), Timeout, Lost, Server { code: u32, text: Plain<256> } }
```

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

Limits: a packet of at most 256 KiB (OpenSSH's own); 32 KiB a read or write, or `limits@openssh.com` up to 255 KiB; **64 requests or 4 MiB in flight** for a transfer, whichever is less, beginning with 4 and doubled while answers come (an old server with slow disks is not flooded); two transfers at a time; a handle the server makes longer than 256 bytes is refused (draft section 6.2).
An answer with an unknown id, a longer read than asked for or a name with `/`, NUL or nothing in it ends SFTP ("web-01's file service sent something that isn't SFTP"); the terminal goes on. Text that a shell's start file writes into the SFTP channel is the usual cause: if the first four bytes are
letters, the message says so.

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
    /// Makes `<name>.<8 hex>.part` in `folder`, marks it as downloaded, gives the worker's handle (write only, on Windows without DELETE).
    pub fn new(folder: &fs::Folder, name: &FileName) -> Result<(Self, OwnedRaw), LocalError>;
    /// After `Done`: length checked, time set, flushed, renamed. `New` gives Exists if somebody took the name meanwhile.
    pub fn finish(self, name: &FileName, length: u64, modified: Option<SystemTime>, place: fs::Replace) -> Result<PathBuf, LocalError>;
    pub fn discard(self);
}
pub struct Leaving { pub size: u64, pub modified: SystemTime, pub mode: u32 }
pub fn open_to_send(folder: &fs::Folder, name: &FileName) -> Result<(Leaving, OwnedRaw), LocalError>;     // read only; a regular file
pub fn walk(roots: Vec<PathBuf>, most: WalkLimits) -> impl Iterator<Item = Result<LocalItem, LocalError>>;
/// The name a server's file gets here.
pub fn local_name(name: &[u8]) -> LocalName;     // { name: FileName, changed: bool }
```

- **The mark** of a download is set before the worker has the file, by `crates/fs/src/mark.rs` (new): `Zone.Identifier` with `ZoneId=3` on Windows, the code of `broker/src/folder/mark.rs` moved there; `com.apple.quarantine` on a Mac, as the worker does for folders (PORT 10). On Linux there is none that anything looks at. Neither holds a server's address. A disk that cannot
  keep a mark is used all the same and noted in the log.
- **No download can be run as it is**: the execute bits of the server are not taken over. `deploy.sh` needs a `chmod +x`, and going back up its mode on the server stays (9.3).
- After the rename a taken-over worker may still hold the handle and change the file. On Windows and Linux too: nothing takes a handle back. So `finish` counts as the user's "arrived", and the file holds what its server sent, then or a moment later. That is no more than the server could have sent at once.

**Names** (`local_name`): bytes that are not UTF-8 become `_xx` (two hex digits); control characters, direction controls and `/` become `_`. On Windows also `\ : * ? " < > |`, a dot or space at the end, and the devices (`CON` → `_CON`). Names over 255 units are cut before the ending. If the name had to be changed, the transfer's line says "saved as…". Two names that become
one, or differ only in case where the disk does not tell: the second gets ` (2)`. A name that begins with a dot is kept: it lands in the folder the user chose, never above.
In the list every name is shown with `terminal_wire::text::plain`, and everything done with it uses its bytes.

### 9.3 Transfers

`core/src/ssh/transfers.rs`: a queue for each session; two run at once; each is one file, or a tree whose files follow one after the other.

- **Upload**: into `.<name>.<8 hex>.part` in the same folder, then renamed: without Replace by `SSH_FXP_RENAME`, which fails on OpenSSH if the name is there; with Replace by `posix-rename@openssh.com`. A server without that extension: the old file is renamed aside, the new one put in place, the old one removed; if the second step fails, the first is undone.
  `fsync@openssh.com` before the rename where there is one. New files are made with the mode `0666`, or `0777` where the local file may be run by its owner (Linux, macOS), and the server's umask takes its part. A replaced file's mode is given to the new one before the rename; its owner changes to the one who signs in, as with every tool that does not write in place. If `Replace` meets a link, its target is replaced (`REALPATH`).
- **Download**: 9.2. What the server says of the size is only for the progress line: the file is read to its end, and stops with an error at 16 TiB or at ten times the stated size and 1 GiB more, whichever comes first.
- **Times** are kept both ways, in whole seconds (version 3 has no finer ones; 1970 to 2106).
- **Trees**: the main process lists folder by folder and makes the folders (`0777` and the umask). At most 64 deep and 1,000,000 entries; then it stops and says so. **Links inside a tree are left out**, in both directions, and counted: "3 links were left out". A link chosen by itself is followed. Devices, pipes and sockets are left out.
  After an error in one file the others go on, and the end says "211 of 214 files arrived" with the three and **Try again**.
- **The name is there already** (I1): the setting Ask, Keep both or Skip; Replace only in the question. Asked for one file at a time while the others go on; "Do the same for the other 11" holds for that one transfer. "Keep both" makes `report (2).pdf`. Folders are joined without a question, the files in them each ask.
- **Deleting** on the server cannot be undone and asks first, with the number of things in a folder as far as they were counted in 2 s: **a question that is not drawn yet** (14). Links are removed, never what they point to.
- **Progress**: bytes that arrived without a gap; speed over the last 5 s.
- **Cancel**: `Stop`, the partial file is removed on both sides; if the connection is gone, the server's one stays and the log says its name.

### 9.4 Going on after a loss

Within one tab, by itself after reconnecting, and by **Try again** after an error:

- the partial file stays, with size and time of the source as `Mark` and the last `Progress` without a gap. Requests are answered out of order, so what lies behind that point may have holes and is sent again;
- before going on, the source is looked at: another size or time → `Changed`, and the transfer starts anew and says so; the partial file must be at least that long;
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
}
```

With the session start those that are enabled, `with-session` and approved. A tunnel that fails never ends the session (OpenSSH's `ExitOnForwardFailure no`); the panel and the log say it. At most 64 in a session, **256 connections at once** in all of them, 64 on their way. Above it a new one waits in the system's queue (`BACKLOG` 16).

**The worker's open files.** 256 connections need as many descriptors on Linux and macOS; a session's limit is 128 today, and the rustdoc in `crates/sandbox/src/linux/policy.rs` says an SSH session raises it. **SSH sessions get 384**, RDP and VNC keep 128. The price stands there: what a taken-over worker can hold in flight against the user's other programs grows
with it. `SessionKind { Ssh, Remote }` goes into the worker's start line and `Lockdown`. **[measure: S3]**

### 10.2 Local

The main process listens and accepts, as PORT D8 says; `listen_loopback` becomes one case of:

```rust
// crates/broker/src/listen.rs
pub enum ListenOn { Loopback(LoopbackHost), Address(IpAddr), AllIpv4, All }          // from the tunnel's `listen_host`; a name other than localhost is refused
pub fn listen(on: ListenOn, port: u16, limits: Limits) -> Result<Listeners, ListenError>;      // Listeners: today's LoopbackListeners
/// The next free port after `port`, at most 20 tried; for "Use 5434".
pub fn free_port_after(on: ListenOn, port: u16) -> Option<u16>;
```

Windows: `SO_EXCLUSIVEADDRUSE`, as the sign-in's listener has. Ports under 1024 need rights on Linux; macOS gives them on all addresses only. The error says it. `listen_host` with a name: resolved it could mean anything, so the editor only takes addresses, `localhost` and `*`.

Each connection: `Accepted` → `hand_over` → `TunnelConnection`, and the worker opens `direct-tcpip` (RFC 4254 section 7.2). The target is a name that the **server** resolves. If the server refuses, the program's connection is closed, and the row says why, at most once a second. Half closes are passed on both ways.

**Who may connect?** Every program of every user of this computer, as with `ssh -L`. The approval and the guide say "a program here".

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

**Each signature is asked for** (to-draw B3, 7): the key's kind and fingerprint, Refuse in front, 30 s. A setting for the user alone ("Ask each time", on) is in `settings-allowed`. One question at a time; five more wait, the rest fail. What is to be signed is not shown: it is made by the server's side and could be made to look harmless.
Only the user's own agent is forwarded; keys of our vault are not in it (the guide says how to have them there).

### 10.6 X11

- **Untrusted only.** The sentence the user approves says "open windows here, and see what you type **into them**". That is true of an untrusted client and not of a trusted one, which reads every key of every X11 window. Fedora's and Debian's `ssh` trust by default, so some programs that work there fail here (3D, some clipboards). No option for it in v1.0.0.
- **No `xauth`.** OpenSSH runs `xauth generate` [ossh-client]. We ask the user's own X server ourselves, in `crates/platform/src/display.rs`: connection setup, `QueryExtension("SECURITY")`, `SecurityGenerateAuthorization` (untrusted, timeout 60 s, which counts from when nobody uses it [x-security]), with the user's cookie from `XAUTHORITY` or `~/.Xauthority`. About 400
  lines, the same on three systems, no program needed and no cookie in a file. **One authorization for each X11 connection**, so that OpenSSH's rule "no new windows after 20 minutes" falls away. **[measure: S2]**
- **If the display cannot tell untrusted programs apart** (no SECURITY extension): no X11, with the reason. There is no silent step down; OpenSSH has none either.
- **The cookie**: the server gets 16 made-up random bytes with `x11-req`, as 32 hex digits (one cookie for each terminal). For each `x11` channel the worker reads the setup request (at most 12 + 64 + 64 bytes of names, 10 s), checks byte order, `MIT-MAGIC-COOKIE-1` and the made-up bytes in constant time (`x11_open_helper` [ossh-channels]), and cuts it off. It sends
  `Wants(Display { big_endian, major, minor })`. The main process connects, writes the setup request **itself** with the real cookie, and gives the worker the rest of the stream through `Way::to`. So neither server nor worker ever learns a real cookie, and the main process parses nothing of theirs. The way is a copy, so X's own passing of descriptors ends there.
- At most 32 X11 connections.

| | Which X server |
| --- | --- |
| Linux | `DISPLAY` (`:0`, `unix:0`, `host:0`), also under Wayland through Xwayland. In the Flatpak on Wayland there is none (`fallback-x11`): "This package can't reach an X display." |
| macOS | XQuartz if installed: `DISPLAY` is a path of launchd (`/private/tmp/com.apple.launchd.…/org.xquartz:0`); a program started from the Finder has it from launchd **[measure: S2]** |
| Windows | `DISPLAY`, or else `127.0.0.1:6000`: VcXsrv, X410, Xming. Without one: "Programs with windows need an X server on this computer, such as VcXsrv." |

```rust
// crates/platform/src/display.rs, display/{unix,windows}.rs
pub struct Display { /* where it is, and the user's own cookie */ }
impl Display {
    pub async fn find(variable: Option<OsString>) -> Result<Self, DisplayError>;       // also tries SECURITY once
    pub async fn open_untrusted(&self, setup: SetupAs) -> Result<DisplayStream, DisplayError>;      // SetupAs { big_endian, major, minor }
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
| Only `ssh-rsa` or DSA host keys | web-01 only offers outdated host keys · They can be forged. Its SSH server needs an update. |
| Host key signature wrong | web-01 couldn't prove who it is · Someone may be listening. Nothing was sent. |
| Host key new, changed | the two approved screens |
| Host key revoked | web-01's key was withdrawn · It is listed in *file* as no longer to be trusted. Nothing was sent. |
| Revocation file unreadable | The list of withdrawn keys can't be read · *file*. Without it web-01 can't be checked. |
| Our own file damaged | Your saved host keys are damaged · 2 lines can't be read, and web-01 could be in them. · **Show them** · **Repair** |
| Trusted, not saved | web-01's key wasn't saved · *reason*. You will be asked again. (message) |
| Jump host fails | bastion-01: *its own title* · web-01 is reached through it. |
| Hop may not go on | bastion-01 doesn't let you through · It refused the way to web-01.example.internal:22. |
| Hop cannot reach | bastion-01 can't reach web-01 |
| Proxy command not found, ended | The proxy command didn't start · "nc" wasn't found. / The proxy command ended with status 1 · *last line it wrote* |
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
| No terminal, no shell | web-01 gives no terminal · This account may be for files or tunnels only. |
| No SFTP | web-01 has no file service · Its SSH server doesn't offer SFTP. |
| Noise in SFTP | web-01's file service sent something that isn't SFTP · Often a line in `.bashrc` that prints text. |
| File: denied, exists, no space, read-only, name, changed | You may not write in /etc. / *report.pdf* is already there. / web-01 has no space left. / Downloads is full. / This disk can't keep files over 4 GB. / *release.tar.gz* changed meanwhile; it was started again. |
| Port taken, no right, refused | as I2. / Ports under 1024 need administrator rights. |
| Target of a tunnel | *db-primary* refused the connection, says web-01. / web-01 doesn't allow tunnels. |
| X11 | the four sentences of 10.6 / web-01 doesn't allow programs with windows. |
| Too many connections | This tunnel has 256 connections open. New ones wait. |
| Worker ended, stopped, broke the rules | I3; a broken rule is shown as "stopped" |

## 12. Parsers, limits and tests

### 12.1 Everything hostile, and its test

| Input | From | Where | Fuzz target |
| --- | --- | --- | --- |
| `SshEvent` | worker | main | `ssh_events` (decode, then `peer.rs` with any order of messages) |
| `SshCommand` | main | worker | `ssh_commands` |
| SFTP answers | server | worker | `sftp_answers` (one packet), `sftp_session` (a whole server of bytes against `Client`) |
| SOCKS | local programs | worker | `socks_greeting` |
| Agent requests | server | worker | `agent_requests` |
| Agent answers | agent | main | `agent_answers` |
| X11 setup | server | worker | `x11_setup` |
| X server's replies, `.Xauthority` | user's own | main | `x11_display` |
| Key files | user | main | `key_file` |
| Proxy command line | source file | main | `proxy_command` (never more words than were written) |
| Server names | server | main | property test: `local_name` gives one name that `FileName::new` takes |
| SSH packets | server | russh | `russh_client`: our handler and `connect_stream` against bytes, with key exchange first done by a fake server |

Property tests: `plan.rs` ends for every sequence of answers within its limits; a secret is asked for only after an accepted host key; `userauth_bytes` equals what russh built (in `crates/ssh`'s tests, where both are there); SFTP answers in any order give the same file; an interrupted transfer that goes on gives the same file, whatever was lost; `Way` keeps bytes and half closes.

### 12.2 Hostile servers, in the process

`crates/ssh/tests/hostile/`, on russh's **server** side and, where that is too polite, on raw packets: silence after connecting, after the key exchange, in a sign-in, in a channel; a banner without end; 10,000 prompts; 1 MiB prompt; `PASSWD_CHANGEREQ`; success for a step that was not sent; channels it opens itself, of every kind; forwarded connections nobody asked for; a window of zero for ever; a changed key when keys
are exchanged anew; the same key offered twice in `hostkeys-00`; 1 GiB of output; exit before output; SFTP: listing without end, names `../../x`, `a/b`, `NUL`, 64 KiB long, a size that lies, answers to requests that were not made, a file that grows.

Hostile **workers** against the main process: a test worker that asks for signatures twice, for another key, for remote targets that do not exist, sends terminal output before opening, 1,000 questions, `Done` with a wrong length. Each ends that session and nothing else.

### 12.3 Live

`tools/live/ssh/` (from `research/m0/protocols/tools`, made ready for the product): rootless podman, throwaway keys.

| Server | What for |
| --- | --- |
| OpenSSH 10.7p2 (Alpine edge, or built from source in the image) | everything; `hostkeys-00`, ML-DSA |
| OpenSSH 10.6p2, 8.8p1, 8.3p1, 7.9p1 (as in M0) | sign-in, terminal, SFTP; RSA rules |
| OpenSSH 7.4p1 (CentOS 7's) | `server-sig-algs` fault, no `limits@` |
| Dropbear 2026.95, with OpenSSH's `sftp-server` and without | no SFTP, other limits |
| OpenSSH with PAM | two factors (password, then code), expired password, `MaxAuthTries` 2, `MaxSessions` 1, `AllowTcpForwarding no`, an `sftp-only` account |
| Three in a row, each in a network of its own | jump hosts, and one in the middle that goes away |
| OpenSSH for Windows, in the Windows VM | SFTP names and paths (`/C:/Users`), console |
| HashiCorp Vault and OpenBao | signed certificates end to end |

Each live test runs from Linux, Windows and macOS against the containers of the Linux computer. Agents: OpenSSH's on all three, Pageant and the service on Windows. With a security key: the owner touches it (`ASYA_CONNECT_KEY=1`).

On the screen (the `testing` skill): each card of `connecting` to `disconnected`, vim, tmux, `htop`, a Turkish and a Japanese input method, split, search, a transfer, a tunnel, light and dark, keyboard alone.

**No leaks**: `no_leaks.rs` gets a marker as password, passphrase and answer, goes through sign-in, loss, reconnect and a forced crash, and looks for it in everything written.

## 13. To be measured

In `research/p3/<name>/`, written with the parts, run in the build round before the parts they concern are mended.

| | Program | Question | If not |
| --- | --- | --- | --- |
| S1 | `jump-relay` | Throughput and memory through 1, 2 and 7 hops; a worker's memory without a terminal | larger blocks in `Way`; fewer hops allowed |
| S2 | `x11-untrusted` | `SecurityGenerateAuthorization` on Xorg, Xwayland of GNOME and KDE, XQuartz, VcXsrv, X410; many authorizations at once; `DISPLAY` for a program from the Finder | that server: "can't tell untrusted programs apart" |
| S3 | `session-limits` | 256 tunnel connections with 384 descriptors; how many of the user's in-flight descriptors a worker can use up | 128 and 64 connections at once |
| S4 | `russh-edges` | Message 60 after a password; a prompt that is not UTF-8; a write on a zero window when the channel closes; half closes; whether a certificate's bytes come back unchanged from `check_server_key` | upstream first; words as in 11 |
| S5 | `agents` | `session-bind` and the list with OpenSSH's, Apple's, gpg-agent, GNOME's (gcr), KeePassXC, 1Password, Pageant | that agent without bind |
| S6 | `sk-sign` | An OpenSSH `sk-*` key signed for by `webauthn.dll`, and by our client on Linux and macOS | on Windows only through the agent |
| S7 | `terminal-surface` | `yes`, a 100 MB file, vim at 240 × 67 and 4K: frames, time from Ctrl+C to the prompt, processor time; what screen readers read | frame rate under load |
| S8 | `sleep` | The two clocks through sleep on each system | the system's own message in `platform` |
| S9 | `drop` | URLs of a drop from Files, Dolphin, Explorer, Finder; in the Flatpak | the message of 9.5 |
| S10 | `listen-prompts` | What Windows and macOS ask for listeners and for local networks, under which name | words only |

## 14. Screens

**Missing, to be drawn by ux-designer and approved before their code:**

1. `host-key-revoked`: a changed-key card without a way on.
2. `known-hosts-damaged`: the lines, **Repair** (what it takes away, kept aside), Close.
3. `delete-remote`: "Delete releases from web-01?" · "It holds 214 files. They can't be brought back." Cancel (focus) · **Delete**.
4. **The menu of a file** in `sftp.png` and what hangs on it: Download, Download to…, Rename (in the row), New folder, Permissions… (a small sheet with nine check boxes and the number), Copy path, Delete; several rows chosen; a list that is being read, is empty, is denied, is cut at 100,000.
5. **Colour schemes** with their values (8.3), and the picture of each in `editor-terminal`.

**Small changes to drawings that are there:**

- `connecting`: the steps of a way with several hops, each with its host key and sign-in (it has one).
- `host-key-new`: "on the way to web-01"; one line for a certificate that does not hold.
- `auth-failed` and questions: "web-01 says" folded.
- `session-panels`: "No answer for 20 s" in the header; a line of an ended shell.
- `sftp`: transfers waiting, failed with Try again, "3 links were left out", "saved as…".
- `editor-tunnels` and `-advanced`: the hints of 10.4 and 6.2. `tunnel` rows: the firewall's hint.
- `editor-tunnels`' X11 switch: "Some programs don't run this way."

## 15. What this changes in ARCHITECTURE and elsewhere

Not edited here; for whoever does.

1. **2.2**, "Jump hosts run inside the same worker over the first SSH connection." → "Each jump host has a worker of its own (2027-01-02, docs/SSH.md 6.1): it opens a channel to the next one, and the main process carries the bytes, unread, to that one's worker. A jump host that takes its worker over sees the next connection only encrypted."
2. **2.2**, the Landlock item, "(RDP drive redirection, an SFTP download target)" → "(RDP drive redirection; an SSH session has no folder, the main process opens each file of a transfer, docs/SSH.md 9.2)".
3. **2.2**, `RLIMIT_NOFILE` 128 → "128, and 384 for an SSH session, whose tunnels may have 256 connections".
4. **2.2**, after the tunnels' sentence: "A `ProxyCommand` is a child of the main process, run without a shell after approval and not confined: it is the user's own program (docs/SSH.md 6.2)."
5. **2.4**: protocol version 4; `Protocol`, `Carries`, `StreamKind`; the sentence in terminal-wire's rustdoc about `ToWorker::Terminal` goes.
6. **2.5**, "SSH private keys…" → add: "The main process builds the signed bytes itself from the session id, the user and the key (RFC 4252 section 7); it signs nothing a worker wrote but that id, and only after the server's host key was shown to have signed it."
7. **4.1**, first line → "**russh** =0.67.1 with `ssh-key` =0.7.1, and our own SFTP client (docs/SSH.md 2; M0 measured russh 0.66 with russh-sftp)". "40 GitHub advisories" → "49 (2027-01-02)". The X11 and FIDO item → "X11 untrusted only, its cookie checked by the worker and replaced by the main process; FIDO keys through an agent and by `crates/fido`."
8. **8**: `ssh/`, `ssh-wire/`, `sftp/`, `credentials/`.
9. **9**: rows for `russh` (=0.67.1, Apache-2.0, `ssh`), `pkcs1`, `pkcs8`, `sec1` (Apache-2.0/MIT, `credentials`); `ssh-key` also in `credentials` and `ssh`, with `encryption` and `ppk` in `credentials` alone.
10. **10.3**, "A compromised worker steals credentials" → add: "; with jump hosts each worker has only its own hop's".
11. **10.5**, new lines: signatures for another session during a sign-in (5.3); the password in russh's write buffer; a download can change for a moment after it arrived (9.2); every user of this computer can use a loopback tunnel; X11 programs of one server can see each other; a proxy command has all the user's rights.
12. **11**: a row for D1 to D16.
13. `docs/source-format.md`: `proxy_command` runs without a shell, with the tokens of 6.2; `listen_host` takes addresses, `localhost` and `*` for local and SOCKS tunnels.
14. The `protocols` skill, if it names russh-sftp or hops in one worker.

## 16. The order of work

At most five write at once. No file belongs to two parts that run together. `Cargo.toml` of the workspace, lock files, `docs/` and CI belong to the main session; it makes the four new crates' folders with their `Cargo.toml` first, so that everybody finds them, and enters each fuzz target (one file in `fuzz/fuzz_targets/`, written by its part) into `fuzz/Cargo.toml`. All parts are written against the signatures above, so a part of stage 2 need not wait for stage 1 to be reviewed.

**Stage 1: the ground.**

| Part | Writes | Needs | Agent |
| --- | --- | --- | --- |
| A1 | `crates/ssh-wire/**`; `crates/ipc/**` (3.1), its fuzz targets and `ssh_events`, `ssh_commands` | – | rust-core |
| A2 | `crates/sftp/**`, its two fuzz targets, live tests against `sftp-server` | – | protocol-engineer |
| A3 | `crates/credentials/**`, `key_file`, `agent_answers`; `crates/state`: the agent key that worked. Then `crates/fido`: `sign`, **after the agent that has it now** | – | vault |
| A4 | `crates/broker/**` (`way.rs`, `program.rs`, `listen.rs`, `handover.rs`), `crates/fs/src/mark.rs`, `proxy_command` | the `StreamKind` of A1 (text above) | protocol-engineer |
| A5 | `crates/platform/src/display*`, `x11_display`; `crates/hostkeys/src/update.rs` | – | platform-integration |
| A6 | `crates/terminal/**`, `crates/terminal-wire/**` (8.6); `crates/sandbox`: the limit and `SessionKind` (10.1) | **the agents that have them now** | rust-core |
| A7 | the missing screens and schemes of 14 in `docs/DESIGN.md` and the drawings | – | ux-designer |

Start A1 to A5; A6 and A7 when one is done and the files are free.

**Stage 2: both sides.**

| Part | Writes | Needs | Agent |
| --- | --- | --- | --- |
| B1 | `crates/ssh/src/{lib,connection,algorithms,auth,channels,terminal,ways}.rs`; `crates/worker/**` but for `test_worker`: SSH in place of `NO_PROTOCOL`, `SessionKind` | A1, A6 | protocol-engineer |
| B2 | `crates/ssh/src/{tunnels,socks,agent,x11,files}.rs` and their three fuzz targets | A1, A2 | protocol-engineer |
| B3 | `crates/core/src/{session,process}.rs` (`SessionKind` in the start line); `crates/core/src/ssh/{mod,session,hop,peer,plan,hostkey,reconnect,log,words}.rs` | A1, A3, A4, A5 | protocol-engineer |
| B4 | `crates/core/src/ssh/{tunnels,forwarding,files,transfers,local}.rs` | A1, A4, A5 | rust-core |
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
| C1 | `app/src/bridge/ssh*.rs`, `app/src/view/session*.rs`: models for tabs, cards, questions, files, tunnels, log | rust-core |
| C2 | `app/cpp/terminalsurface.*`, `app/qml/session/Terminal*.qml`, split, search, paste review | qml-ui |
| C3 | `app/qml/session/`: connecting, questions, host keys, refused, lost, stopped; tab strip and its menus | qml-ui |
| C4 | `app/qml/session/`: Files, transfers, Tunnels, log, the header | qml-ui |
| C5 | their tests on the screen; the guide's pages on SSH | test-engineer |

**Reviews**: security-reviewer and code-reviewer after each stage; for security first A3, A4, B1, B3.

The settings file (`settings.toml`, to-draw's gap 12) is nobody's here: the service takes `SshPreferences` as values. Without it the defaults of 7 and 9 hold. It is needed before C3.

## Sources

- [russh-log], [russh-auth] russh 0.67.1's own source and release notes: `src/client/{mod,encrypted}.rs`, `src/auth.rs`, `src/negotiation.rs`, `src/keys/agent/`; advisories and issues at github.com/Eugeny/russh (numbers in the text), read 2027-01-02
- russh-sftp 4.0.0, ssh-key 0.7.1: their source on crates.io
- [ossh-107] OpenSSH 10.7 release notes (2026-12-28), openssh.com/txt/release-10.7
- [ossh-connect], [ossh-connect2], [ossh-client], [ossh-channels], [ossh-agent], [ossh-u2f] OpenSSH 10.7p2: `sshconnect.c`, `sshconnect2.c`, `clientloop.c`, `channels.c`, `PROTOCOL.agent`, `PROTOCOL.u2f`; also `PROTOCOL`, `readconf.c`, `sftp-client.c`, `ssh_config.5`
- [hostkeys-draft] draft-miller-sshm-hostkey-update; [sftp-02] draft-ietf-secsh-filexfer-02
- [x-security] X.Org, Security Extension Specification, version 7.1 (from memory of its text; S2 checks it)
- RFC 4251, 4252, 4253, 4254 (SSH), 4256 (keyboard-interactive), 8308 (extensions), 8332 (RSA with SHA-2), 9987 (agent), 1928 (SOCKS 5); CTAP 2.1
- CVE-2023-51385 (`%h` in a shell), CVE-2024-24576 (arguments of batch files)
- `research/m0/protocols/RESULTS.md`, `research/m0/terminal/RESULTS.md`
