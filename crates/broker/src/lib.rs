//! The broker of Asya Connect's main process: it resolves host names and opens the TCP connections
//! that session workers are handed (ARCHITECTURE section 2.2).
//!
//! A worker is confined before it reads a byte from the network and may make no connection of its
//! own (its lock forbids it on every system). The core decides from a connection's configuration
//! where to connect, asks the broker with [`Broker::open`], and hands the connection to the
//! session's worker with [`hand_over`] and `asya_connect_ipc`:
//!
//! ```no_run
//! # async fn example(
//! #     endpoint: &mut asya_connect_ipc::AsyncMainEndpoint,
//! #     resolver: asya_connect_broker::SystemResolver,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use asya_connect_broker::{Broker, BrokerConfig, SessionId, Target, hand_over};
//!
//! let broker = Broker::new(BrokerConfig::default(), resolver)?;
//! let target = Target::parse("server.example", 22)?;
//! let connection = broker.open(SessionId(1), &target).await?;
//! // Show `connection.peer()` in the connecting screen, then hand the connection over.
//! let handover = hand_over(connection.into_socket())?;
//! endpoint.send_stream(asya_connect_ipc::SocketId(1), handover.kind, handover.handles)?;
//! // `handover.relay`, where there is one, now has to run among the session's `Relays`: see
//! // `hand_over`.
//! # Ok(()) }
//! ```
//!
//! # What it does
//!
//! - **Targets** ([`Target`], [`Host`], [`Port`]) are validated before anything touches the
//!   network: IPv4 and IPv6 literals (bracketed, with zone ids), host names within RFC 1035's
//!   limits, ports 1 to 65535; see [`target`](Host::parse) for the rules. A [`Host`] is built only
//!   through these checks, so it never holds an address that is not a single host, and the
//!   connect checks every address again (literal or resolved) before it is tried.
//! - **Names** are looked up through the system's resolver ([`SystemResolver`]), so that the
//!   user's `hosts` file, name servers and search domains apply, each address family separately,
//!   with a timeout. On Linux each lookup runs in a short-lived confined process
//!   (`helper` has its design), killed when the connect is cancelled or times out; on Windows and
//!   macOS a service of the system reads the DNS answer, and it is asked from a thread here.
//! - **Happy Eyeballs v2** (RFC 8305): IPv6 and IPv4 addresses interleaved, attempts started
//!   250 ms apart (or at once when the previous one failed), a 50 ms Resolution Delay, a timeout
//!   per attempt and one for the whole connect; the first connection made wins and the others are
//!   closed.
//! - **Errors** ([`ConnectError`]) say what happened in the terms of the DESIGN's "unreachable"
//!   screen: the name was not found, the resolver failed, or every address with its outcome
//!   (refused, timed out, no route…) and how long it all took.
//! - **Fixed addresses** ([`Broker::open_addresses`]): a destination whose addresses a rule of
//!   its own fixes, such as `localhost` in a Vault address (`127.0.0.1` and `::1`, RFC 6761
//!   section 6.3), is raced the same way without any lookup.
//! - **Listeners** ([`listen()`]) for a session's tunnels, on the addresses the user gave them, and for a
//!   browser to come back to at the end of an OIDC sign-in ([`listen_loopback`]). They stay in this
//!   process, which accepts a bounded number of connections at once and hands each to the session's
//!   worker or the vault-client helper.
//! - **The socket** ([`BrokeredSocket`]) is inherited by nobody, has `TCP_NODELAY` and keep-alive
//!   set for interactive sessions, and offers no way to read or write: the main process parses
//!   nothing a server wrote.
//! - **The handover** ([`hand_over`]): on Linux and macOS the worker gets the socket; on Windows,
//!   where that would be a hole in its lock, it gets two pipes, and a [`Relay`] here copies between
//!   them and the socket without looking at a byte.
//! - **Ways** ([`Way`]) between a worker and something that is no server: the worker of a jump host, a
//!   proxy command, a display. They are copied here, so that no two workers ever share anything.
//! - **Proxy commands** ([`run_proxy`]): the user's own program, run without a shell after they approved
//!   it, with nothing of ours, and ended with its session. Its program is looked for only then.
//! - **Single files** ([`Handed`]) that a worker fills or reads, with no more rights than that takes.
//! - **A session's folders** ([`SessionFolders`]): on Windows the worker can open no file, so it asks
//!   and is handed files whose rights are fixed; on Linux and macOS its lock lets it into the folder.
//!
//! What a system does in its own way is in one file per system: `sys/` (socket options, error
//! codes, interface numbers), `resolve/`, `handover/`, `way/`, `program/`, `handed/`, `folder/`, and
//! `raw/`, the only place with `unsafe` code apart from the helper's registration of descriptors with
//! the runtime.
//!
//! # Not here yet
//!
//! - **Proxies** (HTTP `CONNECT`, SOCKS5) and the **RD Gateway**: ARCHITECTURE section 2.2 puts
//!   them in the broker; they come with the milestones that need them, as their own connect
//!   paths. Nothing here pretends to support them.
//! - **Where a remote tunnel leads.** It needs connections on this computer that the *worker* asks for. The
//!   request names a tunnel of the connection's configuration, never an address: the core looks its
//!   target up in the configuration it holds and calls [`Broker::open`] itself, so a worker that was
//!   taken over still cannot reach anything the user did not configure for that connection. The broker
//!   will not gain a "connect where the worker says" call.
//! - Internationalised host names are refused until written in their `xn--` form.

mod broker;
#[cfg(all(test, any(target_os = "linux", windows)))]
#[path = "../tests/common/captured.rs"]
mod captured;
mod config;
mod error;
mod eyeballs;
mod folder;
#[cfg(all(feature = "fuzzing", target_os = "linux"))]
#[doc(hidden)]
pub mod fuzzing;
mod handed;
mod handover;
#[cfg(target_os = "linux")]
pub mod helper;
mod listen;
#[cfg(unix)]
mod open_files;
mod program;
#[cfg_attr(unix, path = "raw/unix.rs")]
#[cfg_attr(windows, path = "raw/windows.rs")]
mod raw;
mod relay;
mod resolve;
mod socket;
#[cfg_attr(target_os = "linux", path = "sys/linux.rs")]
#[cfg_attr(target_os = "macos", path = "sys/macos.rs")]
#[cfg_attr(windows, path = "sys/windows.rs")]
mod sys;
mod target;
mod way;

pub use broker::{Broker, Connection, SessionId};
pub use config::{
    BrokerConfig, ConfigError, KeepAlive, MAX_ATTEMPT_DELAY, MAX_TIMEOUT, MIN_ATTEMPT_DELAY,
    Timeouts,
};
pub use error::{
    AttemptFailure, ConnectError, FailedAttempt, Family, GaveUp, ResolveFailure, Unreachable,
};
pub use folder::{FolderError, FolderReply, SessionFolders, SharedFolder, TooManyRequests};
pub use handed::{FileNow, Handed, NotGivenBack};
pub use handover::{Handover, hand_over};
#[cfg(target_os = "linux")]
pub use helper::{RESOLVER_HELPER_FD, ResolverHelper, run_resolver_helper};
pub use listen::{
    Accepted, Limits, ListenError, ListenOn, Listeners, LoopbackHost, LoopbackListeners, Place,
    free_port_after, listen, listen_loopback,
};
#[cfg(unix)]
pub use open_files::raise_open_files;
pub use program::{
    ProgramExit, ProgramName, ProxyCommand, ProxyCommandError, RunningProxy, TokenValue, Tokens,
    run_proxy,
};
pub use relay::{MAX_RELAYS, Relay, Relays, TooManyRelays};
pub use resolve::{MAX_ADDRESSES_PER_FAMILY, MAX_CONCURRENT_LOOKUPS, SystemResolver};
pub use socket::BrokeredSocket;
pub use target::{
    Host, HostKind, HostName, InterfaceName, MAX_INTERFACE_NAME_LEN, MAX_LABEL_LEN, MAX_NAME_LEN,
    Port, Target, TargetError, Zone,
};
pub use way::Way;
