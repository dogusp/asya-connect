//! Powers: the settings of a connection that act on the user's own computer rather than only on
//! the server (ARCHITECTURE section 10.3), and a stable digest of them.
//!
//! A connection may have been written by anyone: a colleague in a shared source, another program, a
//! file that was imported. Most of its settings only decide where Asya Connect connects and how it
//! looks; these few hand the server, or the writer, something of the user's:
//!
//! | Power | What it hands over |
//! | --- | --- |
//! | `jump` | a session through one of the user's own connections, and through its jump hosts |
//! | `ssh.host_key_alias`, `ssh.user_known_hosts`, `ssh.global_known_hosts`, `ssh.revoked_host_keys` | which keys vouch for the server: an alias lets another host's saved key do it, and a file named by the writer may hold the writer's key or leave a revoked one out |
//! | `ssh.forward_agent` | the use of the user's SSH keys while the session is open |
//! | `ssh.forward_x11` | a window on the user's display, and its input |
//! | `ssh.x11_full_access`, with `forward_x11` | the whole screen and keyboard: what is typed in any window |
//! | `ssh.accept_ssh_rsa` | a weaker proof of the server's host key, with SHA-1 |
//! | `ssh.key_file` (sign in with a key file) | the reading of a file of the user's |
//! | `ssh.proxy_command` | a command run on the user's computer |
//! | every enabled tunnel | remote tunnels reach into the user's network; local and SOCKS tunnels listen on the user's computer (on more than loopback, facing the network); and any of them may start with the session |
//! | `rdp.share_folder`, `rdp.share_printers`, `rdp.share_smart_cards`, `rdp.share_microphone` | a folder, the printers, the smart cards, what the microphone hears |
//! | `vnc.clipboard` | the user's clipboard, both ways |
//! | `vnc.ca_file` | which authorities vouch for the server: a file named by the writer may hold the writer's own |
//!
//! **Every connection with a power needs the user's approval, whatever source it is in**
//! (2027-01-02). A route crosses sources, an import writes into the user's own one, and so can any
//! other program of the user's: where a file lies does not say who wrote it. What the user typed is
//! not asked about: saving it in Asya Connect's own editor approves it, but never what a folder
//! gave ([`crate::TypedChange`]). Everything that arrives in another way has no approval, and so is
//! asked about; nothing else has to remember that it was imported.
//!
//! **Losing a power is asked about too.** A connection that no longer goes through its jump host or
//! its proxy command goes directly, and one without its list of revoked keys trusts more than it
//! did. So where an approval is kept, only the powers it was given for are approved by it, and "no
//! powers any more" is not ([`Powers::approved_by`]).
//!
//! Powers are given to a server: the same powers mean something else for another one. So
//! [`Powers`] also carries whom they go to ([`Recipient`]: protocol, host, effective port and
//! user), and the digest covers it whenever there is a power: a file that keeps the approved agent
//! forwarding but points the connection at another host asks again.
//!
//! What a connection leaves to its folder counts as what it comes to ([`Effective`]): a folder's
//! jump host, key file or user name is in the digest like the connection's own, so a change of a
//! `folder.toml` asks again for every connection it changes, and for no other. Where a value comes
//! from is not in it: the same value said by another file means the same.
//!
//! A connection names its jump host by an id that is unique only in its source, so what it goes
//! through depends on the other connections (`crate::jump`). [`Effective::powers`] therefore
//! takes the [`ConnectionIndex`] and lists the whole route as it is now: each hop's source and
//! id, where it is, and how its host key is looked up. A hop that starts to mean another
//! connection, moves to another host or gets another alias is asked about again. What else a hop
//! does on the user's computer (its key file, its proxy command, its agent and X11 forwarding, its
//! tunnels) is a power of the hop's own, approved for the hop under its own (source, id): a
//! connection is opened only when it and every hop of its route are approved or need no approval.
//!
//! **Credentials are allowed for a server.** A connection names a credential, or takes the one its
//! folder names, and whoever writes either file says where it is sent. So a connect also needs the
//! user to have allowed each credential for the service, the host and the port it goes to, on every
//! hop and for the Remote Desktop Gateway ([`CredentialSend`]).
//!
//! **So is a certificate that HashiCorp Vault signs** (2027-01-02). A role decides what the user may
//! do on a server, and whoever writes the file names it, so it is asked about like a credential: the
//! user allows the role, of the Vault, namespace and mount this computer is set up with
//! ([`VaultSigner`]), for the service, the host and the port. Another Vault's role of the same name
//! is another one. Which Vault it is never comes from a file.
//!
//! **[`Effective::approvals`] is how the core asks.** It gives every connection of the route, the
//! target's and each hop's, with its powers and their digest, and every credential the route sends;
//! or an error where there is no usable route, or a certificate nobody could sign. The core opens a
//! connection only when [`ConnectApprovals::missing`] finds nothing. Local state keeps the approvals
//! by (source, connection id) with their [`PowersDigest`] ([`Standing`]), and the allowed credentials and
//! certificates by [`crate::AllowedCredential`], never in a source. Until then the connection's
//! tunnels start by hand only. [`Effective::powers`] alone is for showing what one connection may do,
//! in its editor.
//!
//! # The digest
//!
//! [`Powers::digest`] is BLAKE2b-256 over a canonical encoding, so it depends on what the powers
//! *mean* and on nothing else: not the order of keys or tunnels in the file, its comments, the
//! case of a host name, a tunnel's id or description, or any setting that is neither a power nor
//! says whom the powers go to. Any change to a power, or to whom they go, changes it. The
//! encoding, version 4:
//!
//! - the 22 bytes `asya-connect-powers-v4`;
//! - if there is at least one power, the recipient, in this order: `0x10` and the protocol (one
//!   byte: `s` SSH, `r` RDP, `v` VNC); `0x11` and the host; `0x12` and the effective port (the
//!   protocol's default when none is set); `0x13` and the user as text, or `0x14` alone when the
//!   connection names no user;
//! - then, in this order, a record for each power that is set: one tag byte, then its value;
//!   - `0x01` one record per hop of the route, outermost first: the length of the hop's encoding
//!     (4 bytes, big-endian) and the encoding: the 16 bytes of the source's id, the 16 bytes of
//!     the connection's id, its recipient as above, and its host-key settings as `0x0B` to
//!     `0x0E` and `0x19` below;
//!   - `0x0F` instead, when there is no usable route (a jump host not found, a circle): the 16
//!     bytes of the id the connection names; or `0x17` alone, when it is not known whether it goes
//!     through one (its folder's file could not be read);
//!   - `0x02` agent forwarding on; `0x03` X11 forwarding on, then `0x18` when with full access (no
//!     value);
//!   - `0x04` key file: the text, as below;
//!   - `0x05` proxy command: the 32 bytes of BLAKE2b-256 over its UTF-8 bytes. Local state keeps this
//!     encoding, and a command can have a password in it, which is so never written there;
//!   - `0x0B` host-key alias: text, in ASCII lower case, as OpenSSH looks it up;
//!   - `0x0C` user known hosts, `0x0D` global known hosts, `0x0E` revoked host keys: how many
//!     files (4 bytes, big-endian), then each as text, in order; the first two are written when
//!     set, also with no file, the third when there is a file;
//!   - `0x19` a server with only an `ssh-rsa` host key is accepted (no value);
//!   - `0x06` one record per enabled tunnel, sorted by the bytes of their values: the length of
//!     the tunnel's encoding (4 bytes, big-endian) and the encoding: its kind (`L` local, `R`
//!     remote, `S` SOCKS), its start (`W` with the session, `H` by hand), the listening host and
//!     port, and for local and remote tunnels the target host and port;
//!   - `0x07` folder, `0x08` printers, `0x09` smart card sharing on (no value);
//!   - `0x15` microphone sharing on (no value);
//!   - `0x0A` VNC clipboard sharing on (no value);
//!   - `0x16` the VNC certificate authorities' file: text.
//!
//! Text is its UTF-8 length (4 bytes, big-endian) followed by its bytes; a host is text in its
//! canonical form (a name in lower case, its final dot kept, since `db` and `db.` are different
//! names under a resolver's search domains; an address as Rust's standard library writes it; an
//! IPv6 zone after `%`); a port is 2 bytes, big-endian. Every record is either of fixed size or
//! carries its length or its count, so no two different sets of powers encode alike.

use std::fmt;

use blake2::{Blake2b256, Digest};

use crate::connection::{Forward, Protocol, Settings, Tunnel, TunnelStart};
use crate::effective::{Effective, Origin, SignIn};
use crate::host::{Endpoint, Host, Port};
use crate::host_keys::HostKeySettings;
use crate::id::{ConnectionId, SourceId, TunnelId};
use crate::jump::{ConnectionIndex, ConnectionRef, JumpError};
use crate::secret_place::{AllowedCredential, NotReady, Permission};
use crate::text::{
    CertificateFile, CredentialName, HostKeyFile, KeyPath, ProxyCommand, UserName, VaultAddress,
    VaultMount, VaultNamespace, VaultRole,
};
use crate::unread::NotCurrent;

/// The first bytes of the encoding the digest is taken over; a new version changes them.
pub(crate) const DOMAIN: &[u8] = b"asya-connect-powers-v4";

/// The power-bearing settings of one connection (the module's table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Powers {
    /// Whom the powers go to.
    pub recipient: Recipient,
    /// What it goes through.
    pub jump: Option<JumpPower>,
    /// SSH agent forwarding.
    pub forward_agent: bool,
    /// X11 forwarding.
    pub forward_x11: bool,
    /// X11 forwarding with full access to the screen and the keyboard; only with `forward_x11`.
    pub x11_full_access: bool,
    /// The key file it signs in with.
    pub key_file: Option<KeyPath>,
    /// The command it connects through.
    pub proxy_command: Option<ProxyCommand>,
    /// How its host key is looked up, where that differs from OpenSSH's defaults.
    pub host_keys: HostKeySettings,
    /// Its enabled tunnels, in the editor's order (a disabled tunnel never starts).
    pub tunnels: Vec<TunnelPower>,
    /// RDP: a folder shared with the remote computer.
    pub share_folder: bool,
    /// RDP: the printers.
    pub share_printers: bool,
    /// RDP: the smart cards.
    pub share_smart_cards: bool,
    /// RDP: the microphone.
    pub share_microphone: bool,
    /// VNC: the clipboard.
    pub vnc_clipboard: bool,
    /// VNC: the file of the authorities that vouch for the server.
    pub vnc_ca_file: Option<CertificateFile>,
}

/// What a connection goes through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JumpPower {
    /// Its jump hosts, outermost first; never empty.
    Through(Vec<HopPower>),
    /// Its jump host cannot be used now, so neither can the connection; it is never opened
    /// without it.
    Unusable {
        /// The id it names; `None` when its folder could not be read and may name one.
        jump: Option<ConnectionId>,
        /// Why; not part of the digest.
        error: JumpError,
    },
}

/// One jump host of a route, as a power of the connection that goes through it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HopPower {
    /// Which connection it is.
    pub connection: ConnectionRef,
    /// Where it is, and as whom the user signs in there.
    pub recipient: Recipient,
    /// How its host key is looked up.
    pub host_keys: HostKeySettings,
}

impl HopPower {
    /// The canonical encoding of the module's documentation.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(self.connection.source.as_uuid().as_bytes());
        out.extend_from_slice(self.connection.id.as_uuid().as_bytes());
        self.recipient.encode(&mut out);
        push_host_keys(&mut out, &self.host_keys);
        out
    }
}

/// The server a connection's powers are given to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The protocol.
    pub protocol: Protocol,
    /// The host.
    pub host: Host,
    /// The port, the protocol's default when the connection sets none.
    pub port: Port,
    /// The user it signs in as, if the connection names one.
    pub user: Option<UserName>,
}

impl Recipient {
    fn of(connection: &Effective<'_>) -> Self {
        let saved = connection.saved();
        Self {
            protocol: saved.protocol(),
            host: saved.host.clone(),
            port: saved.effective_port(),
            user: connection.user().value.cloned(),
        }
    }

    /// The canonical encoding of the module's documentation.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.push(0x10);
        out.push(match self.protocol {
            Protocol::Ssh => b's',
            Protocol::Rdp => b'r',
            Protocol::Vnc => b'v',
        });
        out.push(0x11);
        push_text(out, &canonical_host(&self.host));
        out.push(0x12);
        out.extend_from_slice(&self.port.get().to_be_bytes());
        match &self.user {
            Some(user) => {
                out.push(0x13);
                push_text(out, user.as_str());
            }
            None => out.push(0x14),
        }
    }
}

/// One enabled tunnel, as a power.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPower {
    /// The tunnel's id, to show it in the editor; not part of the digest.
    pub id: TunnelId,
    /// Where it listens.
    pub listen: Endpoint,
    /// What it forwards to.
    pub forward: Forward,
    /// When it starts.
    pub start: TunnelStart,
}

/// What a tunnel opens, for the approval question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelReach {
    /// A local or SOCKS tunnel listening on loopback: programs on this computer reach the
    /// server's side.
    ThisComputer,
    /// A local or SOCKS tunnel listening on more than loopback: other computers on the network
    /// reach the server's side through this one.
    Network,
    /// A remote tunnel: the server reaches into this computer or its network.
    IntoThisComputer,
}

impl TunnelPower {
    fn of(tunnel: &Tunnel) -> Self {
        Self {
            id: tunnel.id,
            listen: tunnel.listen.clone(),
            forward: tunnel.forward.clone(),
            start: tunnel.start,
        }
    }

    /// What it opens.
    pub fn reach(&self) -> TunnelReach {
        match self.forward {
            Forward::Remote { .. } => TunnelReach::IntoThisComputer,
            Forward::Local { .. } | Forward::Socks if self.listen.host.is_loopback() => {
                TunnelReach::ThisComputer
            }
            Forward::Local { .. } | Forward::Socks => TunnelReach::Network,
        }
    }

    /// The canonical encoding of the module's documentation.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(match self.forward {
            Forward::Local { .. } => b'L',
            Forward::Remote { .. } => b'R',
            Forward::Socks => b'S',
        });
        out.push(match self.start {
            TunnelStart::WithSession => b'W',
            TunnelStart::ByHand => b'H',
        });
        push_endpoint(&mut out, &self.listen);
        if let Forward::Local { to } | Forward::Remote { to } = &self.forward {
            push_endpoint(&mut out, to);
        }
        out
    }
}

impl Powers {
    /// Whether the connection has no power at all (whom it connects to does not count). It needs no
    /// approval then, unless it had powers that were approved ([`Powers::approved_by`]).
    pub fn is_empty(&self) -> bool {
        self.jump.is_none()
            && !self.forward_agent
            && !self.forward_x11
            && self.key_file.is_none()
            && self.proxy_command.is_none()
            && self.host_keys.is_default()
            && self.tunnels.is_empty()
            && !self.share_folder
            && !self.share_printers
            && !self.share_smart_cards
            && !self.share_microphone
            && !self.vnc_clipboard
            && self.vnc_ca_file.is_none()
    }

    /// Whether these powers are approved by what this computer knows of the connection: exactly these
    /// powers were, or there are none at all and never was any question of them ([`Standing`]).
    #[must_use]
    pub fn approved_by(&self, standing: Standing) -> bool {
        match standing {
            Standing::Approved(digest) => digest == self.digest(),
            Standing::Never => self.is_empty(),
            Standing::Withdrawn => false,
        }
    }

    /// The digest of these powers (the module's documentation): equal for powers that mean the
    /// same, different for any change.
    pub fn digest(&self) -> PowersDigest {
        PowersDigest::of(&self.to_bytes())
    }

    /// The encoding the digest is taken over (the module's documentation), for local state to keep
    /// beside an approval: [`crate::WasApproved::from_bytes`] reads it again.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.encode(self.proxy_command.as_ref().map(command_digest).as_ref())
    }

    /// The encoding with `command` as the digest of the proxy command, whatever these powers say of it.
    pub(crate) fn encode(&self, command: Option<&[u8; 32]>) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        if !self.is_empty() || command.is_some() {
            self.recipient.encode(&mut out);
        }
        match &self.jump {
            Some(JumpPower::Through(hops)) => {
                for hop in hops {
                    out.push(0x01);
                    let hop = hop.encode();
                    push_len(&mut out, hop.len());
                    out.extend_from_slice(&hop);
                }
            }
            Some(JumpPower::Unusable {
                jump: Some(jump), ..
            }) => {
                out.push(0x0F);
                out.extend_from_slice(jump.as_uuid().as_bytes());
            }
            Some(JumpPower::Unusable { jump: None, .. }) => out.push(0x17),
            None => {}
        }
        if self.forward_agent {
            out.push(0x02);
        }
        if self.forward_x11 {
            out.push(0x03);
            if self.x11_full_access {
                out.push(0x18);
            }
        }
        if let Some(key_file) = &self.key_file {
            out.push(0x04);
            push_text(&mut out, key_file.as_str());
        }
        if let Some(command) = command {
            out.push(0x05);
            out.extend_from_slice(command);
        }
        push_host_keys(&mut out, &self.host_keys);
        let mut tunnels: Vec<Vec<u8>> = self.tunnels.iter().map(TunnelPower::encode).collect();
        tunnels.sort();
        for tunnel in tunnels {
            out.push(0x06);
            push_len(&mut out, tunnel.len());
            out.extend_from_slice(&tunnel);
        }
        for (tag, on) in [
            (0x07, self.share_folder),
            (0x08, self.share_printers),
            (0x09, self.share_smart_cards),
            (0x15, self.share_microphone),
            (0x0A, self.vnc_clipboard),
        ] {
            if on {
                out.push(tag);
            }
        }
        if let Some(ca_file) = &self.vnc_ca_file {
            out.push(0x16);
            push_text(&mut out, ca_file.as_str());
        }
        out
    }
}

/// What is kept of a proxy command.
pub(crate) fn command_digest(command: &ProxyCommand) -> [u8; 32] {
    Blake2b256::digest(command.as_str()).into()
}

/// The host-key settings that are set, as the module's documentation says.
pub(crate) fn push_host_keys(out: &mut Vec<u8>, host_keys: &HostKeySettings) {
    if let Some(alias) = &host_keys.alias {
        out.push(0x0B);
        push_text(out, &alias.as_str().to_ascii_lowercase());
    }
    let revoked = (!host_keys.revoked.is_empty()).then_some(&host_keys.revoked);
    let lists: [(u8, Option<&Vec<HostKeyFile>>); 3] = [
        (0x0C, host_keys.user_known_hosts.as_ref()),
        (0x0D, host_keys.global_known_hosts.as_ref()),
        (0x0E, revoked),
    ];
    for (tag, files) in lists {
        let Some(files) = files else { continue };
        out.push(tag);
        push_len(out, files.len());
        for file in files {
            push_text(out, file.as_str());
        }
    }
    if host_keys.accept_ssh_rsa {
        out.push(0x19);
    }
}

/// Text: its length, then its bytes.
pub(crate) fn push_text(out: &mut Vec<u8>, text: &str) {
    push_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

/// A length, 4 bytes big-endian. Every length written here is far below 4 GiB (the longest text is
/// 1,024 characters, at most 4 KiB of UTF-8; a tunnel's encoding holds two hosts and two ports, a
/// hop's a host, a user and at most three lists of 32 paths), so it always fits; the saturating
/// conversion only keeps this function free of a panic.
fn push_len(out: &mut Vec<u8>, len: usize) {
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
}

fn push_endpoint(out: &mut Vec<u8>, endpoint: &Endpoint) {
    push_text(out, &canonical_host(&endpoint.host));
    out.extend_from_slice(&endpoint.port.get().to_be_bytes());
}

/// A host as it is compared and kept, in the digest and in local state: a name in lower case with its
/// final dot kept (`db` and `db.` are different names under a resolver's search domains); an address
/// as the standard library writes it (already canonical), an IPv6 zone after `%`.
pub fn canonical_host(host: &Host) -> String {
    match host {
        Host::Name(name) => name.to_ascii_lowercase(),
        _ => host.to_string(),
    }
}

/// The BLAKE2b-256 digest of a connection's powers ([`Powers::digest`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PowersDigest([u8; 32]);

impl PowersDigest {
    /// The digest of an encoding.
    pub(crate) fn of(encoded: &[u8]) -> Self {
        Self(Blake2b256::digest(encoded).into())
    }

    /// The digest's bytes, to keep in local state.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A digest kept in local state.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for PowersDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PowersDigest(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

/// The BLAKE2b-256 digest of everything a host of the user's own `~/.ssh/config` is reached through and
/// does on this computer (`asya_connect_ssh_config::ResolvedHost::approval_digest`). A type of its own,
/// so that it is never looked up among the approvals of saved connections.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigDigest([u8; 32]);

impl ConfigDigest {
    /// The digest of an encoding, which has to begin with what it is of.
    pub fn of(encoded: &[u8]) -> Self {
        Self(Blake2b256::digest(encoded).into())
    }

    /// The digest's bytes, to keep in local state.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A digest kept in local state.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for ConfigDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConfigDigest(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

/// What this computer knows of the user's word on a connection's powers.
///
/// An enum with no conversion from an `Option`, as "there is no approval" is two things: a connection
/// without powers that was never asked about opens without a question, and one whose approval the user
/// took back does not. Whoever writes its file could otherwise take the jump host or the list of revoked
/// keys out after the Withdraw, and nobody would be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The user was never asked about it.
    Never,
    /// The user approved some and took that back. It approves nothing, not even no powers at all.
    Withdrawn,
    /// The user approved the powers with this digest.
    Approved(PowersDigest),
}

/// What a credential is sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialService {
    /// An SSH server: a connection, or a jump host.
    Ssh,
    /// An RDP server.
    Rdp,
    /// A VNC server.
    Vnc,
    /// A Remote Desktop Gateway, which signs the user in by itself.
    RdpGateway,
}

impl CredentialService {
    /// Every service.
    pub const ALL: [Self; 4] = [Self::Ssh, Self::Rdp, Self::Vnc, Self::RdpGateway];

    /// The name kept in local state: `ssh`, `rdp`, `vnc`, `rdp-gateway`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::RdpGateway => "rdp-gateway",
        }
    }

    /// The service of that name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|service| service.as_str() == name)
    }
}

impl From<Protocol> for CredentialService {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::Ssh => Self::Ssh,
            Protocol::Rdp => Self::Rdp,
            Protocol::Vnc => Self::Vnc,
        }
    }
}

/// Where this computer has its certificates signed: the user's own setting, never a file's.
///
/// Every part is the text of a value that `asya-connect-hashivault` parsed (`VaultAddress`,
/// `Namespace`, `MountPath`), never what the user typed: that crate decides what an address is, and
/// writes the same one always in the same way. Two ways of writing one server would otherwise be asked
/// about twice, and what is allowed would not be what is connected to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultSigner {
    /// The server's address (`hashivault::VaultAddress`, as it displays itself).
    pub server: VaultAddress,
    /// Its namespace, when it has one (Vault Enterprise, OpenBao; `hashivault::Namespace::as_str`).
    pub namespace: Option<VaultNamespace>,
    /// Where its SSH secrets engine is (`hashivault::MountPath`, as it displays itself).
    pub mount: VaultMount,
}

/// A certificate that HashiCorp Vault or OpenBao signs for one connect.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultCertificate {
    /// Who signs it.
    pub signer: VaultSigner,
    /// The role it is signed for, which the connection or its folder names.
    pub role: VaultRole,
}

/// What the user is signed in with, by name: never the secret itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UsedCredential {
    /// A credential of that name.
    Named(CredentialName),
    /// A certificate signed for a role.
    Certificate(VaultCertificate),
}

/// A credential and where it is sent: what the user allows, and what local state keeps. The port is
/// part of it, as another port of the same host may be another person's server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCredential {
    /// What is sent.
    pub credential: UsedCredential,
    /// The service.
    pub service: CredentialService,
    /// The host. Names are compared without case.
    pub host: Host,
    /// The port, the service's own when the file names none.
    pub port: Port,
}

/// A credential a connect sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSend<'a> {
    /// The connection it signs in for: the one that is opened, or a jump host.
    pub connection: ConnectionRef,
    /// The credential, and where it is sent.
    pub sent: SentCredential,
    /// Who names the credential: the connection, or the folder it takes it from.
    pub from: Origin<'a>,
}

/// The powers of one connection a connect uses, to ask about and to look up in local state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPowers {
    /// Whose they are: the connection itself, or one of its jump hosts.
    pub connection: ConnectionRef,
    /// What to show. Empty when it has none (any more).
    pub powers: Powers,
    /// What to keep and compare.
    pub digest: PowersDigest,
}

/// Why there is no list of what a connect needs: the connection is not opened then.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalsError {
    /// There is no usable way to it.
    #[error(transparent)]
    Way(#[from] JumpError),
    /// Something it uses is known to have changed, and its source cannot read it: what would be
    /// approved is not what is there.
    #[error(transparent)]
    NotCurrent(#[from] NotCurrent),
    /// It signs in with a certificate, and nobody is set up to sign one.
    #[error(transparent)]
    NoSigner(#[from] NoSigner),
}

/// A connection signs in with a certificate of a HashiCorp Vault role, and no Vault is set up on
/// this computer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "This connection signs in with a certificate for the role {role}. Set up HashiCorp Vault in the \
     settings first."
)]
pub struct NoSigner {
    /// Whose sign-in it is: the connection's, or a jump host's.
    pub connection: ConnectionRef,
    /// The role it names.
    pub role: VaultRole,
}

/// Everything one connect needs the user to have allowed ([`Effective::approvals`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectApprovals<'a> {
    powers: Vec<ConnectionPowers>,
    credentials: Vec<CredentialSend<'a>>,
}

/// A credential that is sent and was not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingCredential<'c, 'a> {
    /// Whose sign-in it is for, and who names it.
    pub send: &'c CredentialSend<'a>,
    /// It with the secret its name leads to: what the question shows, and what local state keeps when
    /// the user says yes. Nothing else is to be kept: the name may lead elsewhere by then.
    pub allow: AllowedCredential,
}

/// A credential that is sent, and whose name leads nobody knows where now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownCredential<'c, 'a> {
    /// Whose sign-in it is for, and who names it.
    pub send: &'c CredentialSend<'a>,
    /// What has to come first.
    pub first: NotReady,
}

/// What one connect needs and the user has not allowed. The connection is opened only when it is
/// empty.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct MissingApprovals<'c, 'a> {
    /// The connections whose powers are to be approved. One with no powers is here because it had
    /// other ones when it was approved: what it lost is what to say.
    pub powers: Vec<&'c ConnectionPowers>,
    /// The credentials to be allowed.
    pub credentials: Vec<MissingCredential<'c, 'a>>,
    /// The credentials of which it is not known what they are. The connect stops here: this comes first
    /// (the vault is unlocked, the name set up), and then everything is looked up again.
    pub unknown: Vec<UnknownCredential<'c, 'a>>,
}

impl MissingApprovals<'_, '_> {
    /// Whether nothing is missing.
    pub fn is_empty(&self) -> bool {
        self.powers.is_empty() && self.credentials.is_empty() && self.unknown.is_empty()
    }
}

impl<'a> ConnectApprovals<'a> {
    /// Every connection on the way with its powers, the outermost jump host first and the
    /// connection itself last; also those without powers, which may have had some.
    pub fn powers(&self) -> &[ConnectionPowers] {
        &self.powers
    }

    /// Every credential that is sent on the way, in the same order; an RDP connection's gateway
    /// comes before the connection.
    pub fn credentials(&self) -> &[CredentialSend<'a>] {
        &self.credentials
    }

    /// What is not allowed yet. `standing` says what this computer knows of a connection's approval,
    /// whatever its powers are now; `lookup` says what the name of a credential leads to now
    /// (`asya_connect_credentials::Places::permission`), and `allowed` whether the user allowed it, with
    /// that secret, for this service, host and port.
    ///
    /// # Errors
    /// What one of the three could not find out. It is never taken for "no": an approval that could
    /// not be read may be the one that says a connection lost its jump host.
    pub fn missing<E>(
        &self,
        standing: impl Fn(ConnectionRef) -> Result<Standing, E>,
        lookup: impl Fn(&SentCredential) -> Result<Permission, E>,
        allowed: impl Fn(&AllowedCredential) -> Result<bool, E>,
    ) -> Result<MissingApprovals<'_, 'a>, E> {
        let mut missing = MissingApprovals {
            powers: Vec::new(),
            credentials: Vec::new(),
            unknown: Vec::new(),
        };
        for needed in &self.powers {
            if !needed.powers.approved_by(standing(needed.connection)?) {
                missing.powers.push(needed);
            }
        }
        for send in &self.credentials {
            match lookup(&send.sent)? {
                Permission::NotNeeded => {}
                Permission::Needed(allow) => {
                    if !allowed(&allow)? {
                        missing.credentials.push(MissingCredential { send, allow });
                    }
                }
                Permission::NotKnown(first) => {
                    missing.unknown.push(UnknownCredential { send, first });
                }
            }
        }
        Ok(missing)
    }
}

impl<'a> Effective<'a> {
    /// Everything that opening this connection of `source` needs the user to have allowed: the
    /// powers of it and of every jump host on its way, and the credentials they send. `index` holds
    /// the connections of every open source, and `signer` is the Vault the user has set up for SSH
    /// certificates, if any.
    ///
    /// # Errors
    /// [`ApprovalsError`] when there is no usable way, when something on it is known to have changed
    /// and cannot be read ([`ConnectionIndex::current`]), or a certificate on it is one that nobody can
    /// sign: the connection is not opened then, so there is nothing to approve.
    pub fn approvals(
        &self,
        source: SourceId,
        index: &ConnectionIndex<'a>,
        signer: Option<&VaultSigner>,
    ) -> Result<ConnectApprovals<'a>, ApprovalsError> {
        let mut way: Vec<(SourceId, Self)> = index
            .route(source, self)?
            .into_iter()
            .map(|hop| (hop.at.source, hop.connection))
            .collect();
        way.push((source, *self));
        index.current_way(way.iter().map(|(source, hop)| hop.at(*source)))?;
        let mut credentials = Vec::new();
        for (source, connection) in &way {
            credentials.extend(connection.credentials(*source, signer)?);
        }
        Ok(ConnectApprovals {
            powers: way
                .iter()
                .map(|(source, connection)| {
                    let powers = connection.powers(*source, index);
                    ConnectionPowers {
                        connection: connection.at(*source),
                        digest: powers.digest(),
                        powers,
                    }
                })
                .collect(),
            credentials,
        })
    }

    fn at(&self, source: SourceId) -> ConnectionRef {
        ConnectionRef {
            source,
            id: self.saved().id,
        }
    }

    /// The credentials this connection of `source` sends, its jump hosts' not among them: to the
    /// Remote Desktop Gateway it goes through, if it has one, and to its server. One it is asked
    /// for at every connection has no name and is not listed, nor is a key file, which is a power.
    /// `signer` is as in [`Effective::approvals`].
    ///
    /// # Errors
    /// [`NoSigner`] when it signs in with a certificate and `signer` is `None`.
    pub fn credentials(
        &self,
        source: SourceId,
        signer: Option<&VaultSigner>,
    ) -> Result<Vec<CredentialSend<'a>>, NoSigner> {
        let saved = self.saved();
        let sign_in = self.sign_in();
        let own = match sign_in.value {
            SignIn::Credential(name) => Some((UsedCredential::Named(name.clone()), sign_in.from)),
            SignIn::VaultCertificate(role) => {
                let signer = signer.ok_or_else(|| NoSigner {
                    connection: self.at(source),
                    role: role.clone(),
                })?;
                let certificate = VaultCertificate {
                    signer: signer.clone(),
                    role: role.clone(),
                };
                Some((UsedCredential::Certificate(certificate), sign_in.from))
            }
            SignIn::Agent | SignIn::KeyFile(_) | SignIn::Ask => None,
        };
        let send =
            |(credential, from): (UsedCredential, Origin<'a>), service, host: &Host, port| {
                CredentialSend {
                    connection: self.at(source),
                    sent: SentCredential {
                        credential,
                        service,
                        host: host.clone(),
                        port,
                    },
                    from,
                }
            };
        let gateway = match &saved.settings {
            Settings::Rdp(rdp) => rdp.gateway.as_ref(),
            Settings::Ssh(_) | Settings::Vnc(_) => None,
        };
        let to_gateway = gateway.and_then(|gateway| {
            // Without one of its own it gets the connection's, its folder's too.
            let named = gateway.credential.as_ref();
            let named = named
                .map(|name| (UsedCredential::Named(name.clone()), Origin::Connection))
                .or_else(|| own.clone())?;
            let port = gateway.effective_port();
            Some(send(
                named,
                CredentialService::RdpGateway,
                &gateway.host,
                port,
            ))
        });
        let to_server = own.map(|own| {
            let service = saved.protocol().into();
            send(own, service, &saved.host, saved.effective_port())
        });
        Ok(to_gateway.into_iter().chain(to_server).collect())
    }

    /// The settings of this connection of `source` that act on the user's computer (the module's
    /// table), for its editor; `index` holds the connections of every open source, for the jump
    /// hosts. Whether the connection may be opened is [`Effective::approvals`], which knows its
    /// jump hosts' powers too.
    pub fn powers(&self, source: SourceId, index: &ConnectionIndex<'_>) -> Powers {
        let named = self.jump();
        let has_way = named.value.is_some() || named.from == Origin::NotRead;
        let jump = has_way.then(|| match index.route(source, self) {
            Ok(route) => JumpPower::Through(
                route
                    .into_iter()
                    .map(|hop| HopPower {
                        connection: hop.at,
                        recipient: Recipient::of(&hop.connection),
                        host_keys: match &hop.connection.saved().settings {
                            Settings::Ssh(ssh) => ssh.host_keys.clone(),
                            // A hop is always SSH: the route refuses every other.
                            Settings::Rdp(_) | Settings::Vnc(_) => HostKeySettings::default(),
                        },
                    })
                    .collect(),
            ),
            Err(error) => JumpPower::Unusable {
                jump: named.value,
                error,
            },
        });
        let mut powers = Powers {
            recipient: Recipient::of(self),
            jump,
            forward_agent: false,
            forward_x11: false,
            x11_full_access: false,
            key_file: None,
            proxy_command: None,
            host_keys: HostKeySettings::default(),
            tunnels: Vec::new(),
            share_folder: false,
            share_printers: false,
            share_smart_cards: false,
            share_microphone: false,
            vnc_clipboard: false,
            vnc_ca_file: None,
        };
        if let SignIn::KeyFile(path) = self.sign_in().value {
            powers.key_file = Some(path.clone());
        }
        match &self.saved().settings {
            Settings::Ssh(ssh) => {
                powers.forward_agent = ssh.forward_agent;
                powers.forward_x11 = ssh.forward_x11;
                powers.x11_full_access = ssh.forward_x11 && ssh.x11_full_access;
                powers.proxy_command = ssh.proxy_command.clone();
                powers.host_keys = ssh.host_keys.clone();
                powers.tunnels = ssh
                    .tunnels
                    .iter()
                    .filter(|t| t.enabled)
                    .map(TunnelPower::of)
                    .collect();
            }
            Settings::Rdp(rdp) => {
                powers.share_folder = rdp.share.folder;
                powers.share_printers = rdp.share.printers;
                powers.share_smart_cards = rdp.share.smart_cards;
                powers.share_microphone = rdp.share.microphone;
            }
            Settings::Vnc(vnc) => {
                powers.vnc_clipboard = vnc.clipboard;
                powers.vnc_ca_file = vnc.ca_file.clone();
            }
        }
        powers
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use crate::connection::{Connection, RdpGateway, RdpSettings, SshSignIn};
    use crate::effective::{FolderAbove, FolderDefaults, OrFolder};
    use crate::folder::Folder;
    use crate::jump::SourceConnections;
    use crate::secret_place::{CredentialKind, SecretPlace};
    use crate::text::{Description, HostKeyAlias, Name};
    use crate::unread::{Unread, UnreadPart};

    /// The powers of a connection in no folder whose jump host, if any, is in no source.
    fn alone(c: &Connection) -> Powers {
        c.effective(&[])
            .powers(source(1), &ConnectionIndex::default())
    }

    /// The index of connections in no folder.
    fn index_of<'a>(connections: &[(SourceId, &'a Connection)]) -> ConnectionIndex<'a> {
        ConnectionIndex::new(
            connections
                .iter()
                .map(|(source, c)| (*source, SourceConnections::from_iter([c.effective(&[])]))),
        )
    }

    fn source(n: u8) -> SourceId {
        SourceId::parse(&format!("0193b2c4-0000-7000-8000-0000000000{n:02x}")).unwrap()
    }

    fn files(paths: &[&str]) -> Vec<HostKeyFile> {
        paths
            .iter()
            .map(|p| HostKeyFile::new(*p).unwrap())
            .collect()
    }

    fn ssh() -> Connection {
        Connection::new(
            Name::new("web-01").unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            Protocol::Ssh,
        )
    }

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        }
    }

    fn tunnel(listen: &str, port: u16, forward: Forward) -> Tunnel {
        Tunnel {
            id: TunnelId::generate(),
            listen: endpoint(listen, port),
            forward,
            description: None,
            start: TunnelStart::WithSession,
            enabled: true,
        }
    }

    fn ssh_mut(c: &mut Connection) -> &mut crate::connection::SshSettings {
        match &mut c.settings {
            Settings::Ssh(ssh) => ssh,
            _ => unreachable!(),
        }
    }

    fn key_file(path: &str) -> OrFolder<SshSignIn> {
        OrFolder::Own(SshSignIn::KeyFile(KeyPath::new(path).unwrap()))
    }

    fn user(name: &str) -> OrFolder<Option<UserName>> {
        OrFolder::some(UserName::new(name).unwrap())
    }

    /// A connection with every SSH power set.
    fn powerful() -> Connection {
        let mut c = ssh();
        c.jump = OrFolder::some(ConnectionId::generate());
        let s = ssh_mut(&mut c);
        s.forward_agent = true;
        s.forward_x11 = true;
        s.x11_full_access = true;
        s.sign_in = key_file("~/.ssh/id_ed25519");
        s.proxy_command = Some(ProxyCommand::new("ssh -W %h:%p jump.example.org").unwrap());
        s.tunnels = vec![
            tunnel(
                "127.0.0.1",
                5432,
                Forward::Local {
                    to: endpoint("db.example.org", 5432),
                },
            ),
            tunnel("0.0.0.0", 1080, Forward::Socks),
            tunnel(
                "127.0.0.1",
                8080,
                Forward::Remote {
                    to: endpoint("localhost", 80),
                },
            ),
        ];
        c
    }

    #[test]
    fn a_plain_connection_has_no_powers() {
        assert!(alone(&ssh()).is_empty());
        let mut c = ssh();
        ssh_mut(&mut c).sign_in = OrFolder::Own(SshSignIn::Agent);
        assert!(alone(&c).is_empty());
        let mut rdp = Connection::new(
            Name::new("desk").unwrap(),
            Host::parse("192.0.2.10").unwrap(),
            Protocol::Rdp,
        );
        // Clipboard and sound are shared by default and are not powers.
        assert!(alone(&rdp).is_empty());
        if let Settings::Rdp(RdpSettings { share, .. }) = &mut rdp.settings {
            share.printers = true;
        }
        assert!(alone(&rdp).share_printers && !alone(&rdp).is_empty());
    }

    #[test]
    fn every_power_is_listed_and_disabled_tunnels_are_not() {
        let mut c = powerful();
        let powers = alone(&c);
        assert!(powers.jump.is_some() && powers.forward_agent && powers.forward_x11);
        assert!(powers.x11_full_access);
        assert!(powers.key_file.is_some() && powers.proxy_command.is_some());
        let reach: Vec<_> = powers.tunnels.iter().map(TunnelPower::reach).collect();
        assert_eq!(
            reach,
            [
                TunnelReach::ThisComputer,
                TunnelReach::Network,
                TunnelReach::IntoThisComputer
            ]
        );
        ssh_mut(&mut c).tunnels[1].enabled = false;
        assert_eq!(alone(&c).tunnels.len(), 2);
    }

    #[test]
    fn the_digest_ignores_what_is_not_a_power() {
        let c = powerful();
        let digest = alone(&c).digest();
        let mut same = c.clone();
        same.name = Name::new("renamed").unwrap();
        same.host = Host::parse("Web-01.EXAMPLE.org").unwrap();
        same.port = Some(Port::SSH);
        same.notes = Some(crate::text::Notes::new("notes").unwrap());
        let s = ssh_mut(&mut same);
        // Tunnel order, ids and descriptions, and the case of host names.
        s.tunnels.reverse();
        for t in &mut s.tunnels {
            t.id = TunnelId::generate();
            t.description = Some(Description::new("described").unwrap());
        }
        s.tunnels[2].forward = Forward::Local {
            to: endpoint("DB.Example.org", 5432),
        };
        // A disabled tunnel never starts.
        let mut off = tunnel("0.0.0.0", 2222, Forward::Socks);
        off.enabled = false;
        s.tunnels.push(off);
        assert_eq!(alone(&same).digest(), digest);
    }

    #[test]
    fn any_change_of_a_power_changes_the_digest() {
        let base = powerful();
        let digest = alone(&base).digest();
        type Edit = Box<dyn Fn(&mut Connection)>;
        let changes: Vec<Edit> = vec![
            Box::new(|c| c.jump = OrFolder::Own(None)),
            Box::new(|c| c.jump = OrFolder::some(ConnectionId::generate())),
            Box::new(|c| ssh_mut(c).forward_agent = false),
            Box::new(|c| ssh_mut(c).forward_x11 = false),
            Box::new(|c| ssh_mut(c).x11_full_access = false),
            Box::new(|c| ssh_mut(c).sign_in = OrFolder::Own(SshSignIn::Agent)),
            Box::new(|c| ssh_mut(c).sign_in = key_file("~/.ssh/other")),
            Box::new(|c| ssh_mut(c).proxy_command = None),
            Box::new(|c| ssh_mut(c).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap())),
            Box::new(|c| ssh_mut(c).tunnels[0].start = TunnelStart::ByHand),
            Box::new(|c| ssh_mut(c).tunnels[0].enabled = false),
            Box::new(|c| ssh_mut(c).tunnels[0].listen = endpoint("0.0.0.0", 5432)),
            Box::new(|c| ssh_mut(c).tunnels[0].listen = endpoint("127.0.0.1", 5433)),
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Local {
                    to: endpoint("db2.example.org", 5432),
                }
            }),
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Remote {
                    to: endpoint("db.example.org", 5432),
                }
            }),
            Box::new(|c| ssh_mut(c).tunnels[1].forward = Forward::Socks),
            Box::new(|c| {
                ssh_mut(c)
                    .tunnels
                    .push(tunnel("127.0.0.1", 9000, Forward::Socks))
            }),
            Box::new(|c| {
                c.settings = Settings::Rdp(RdpSettings::default());
            }),
            // How the host key is looked up; no file at all is not the default files.
            Box::new(|c| {
                ssh_mut(c).host_keys.alias = Some(HostKeyAlias::new("bastion").unwrap());
            }),
            Box::new(|c| ssh_mut(c).host_keys.user_known_hosts = Some(Vec::new())),
            Box::new(|c| ssh_mut(c).host_keys.user_known_hosts = Some(files(&["/a"]))),
            Box::new(|c| ssh_mut(c).host_keys.user_known_hosts = Some(files(&["/a", "/b"]))),
            Box::new(|c| ssh_mut(c).host_keys.user_known_hosts = Some(files(&["/b", "/a"]))),
            Box::new(|c| ssh_mut(c).host_keys.global_known_hosts = Some(Vec::new())),
            Box::new(|c| ssh_mut(c).host_keys.global_known_hosts = Some(files(&["/a"]))),
            Box::new(|c| ssh_mut(c).host_keys.revoked = files(&["/a"])),
            Box::new(|c| ssh_mut(c).host_keys.accept_ssh_rsa = true),
            // Whom the powers go to.
            Box::new(|c| c.host = Host::parse("attacker.example.net").unwrap()),
            Box::new(|c| c.port = Some(Port::new(2222).unwrap())),
            Box::new(|c| c.user = user("root")),
            // `db` and `db.` are different names under search domains.
            Box::new(|c| {
                ssh_mut(c).tunnels[0].forward = Forward::Local {
                    to: endpoint("db.example.org.", 5432),
                }
            }),
        ];
        let mut seen = vec![digest];
        for (index, change) in changes.iter().enumerate() {
            let mut c = base.clone();
            change(&mut c);
            let changed = alone(&c).digest();
            // Tunnel 1 is already SOCKS: that change is no change.
            if index == 15 {
                assert_eq!(changed, digest);
                continue;
            }
            assert!(!seen.contains(&changed), "change {index} kept a digest");
            seen.push(changed);
        }
        let mut rdp = Connection::new(
            Name::new("desk").unwrap(),
            Host::parse("192.0.2.10").unwrap(),
            Protocol::Rdp,
        );
        let mut digests = vec![alone(&rdp).digest()];
        for flip in 0..4 {
            if let Settings::Rdp(RdpSettings { share, .. }) = &mut rdp.settings {
                match flip {
                    0 => share.folder = true,
                    1 => share.printers = true,
                    2 => share.smart_cards = true,
                    _ => share.microphone = true,
                }
            }
            let digest = alone(&rdp).digest();
            assert!(!digests.contains(&digest));
            digests.push(digest);
        }
    }

    #[test]
    fn host_key_settings_are_powers_and_the_alias_is_without_case() {
        let mut c = ssh();
        ssh_mut(&mut c).host_keys.alias = Some(HostKeyAlias::new("Bastion").unwrap());
        assert!(!alone(&c).is_empty(), "an alias alone needs approval");
        let digest = alone(&c).digest();
        ssh_mut(&mut c).host_keys.alias = Some(HostKeyAlias::new("bastion").unwrap());
        assert_eq!(alone(&c).digest(), digest);
    }

    #[test]
    fn full_access_to_the_screen_is_a_power_only_with_the_windows() {
        let mut c = ssh();
        ssh_mut(&mut c).x11_full_access = true;
        assert!(alone(&c).is_empty(), "without X11 it says nothing");
        assert_eq!(alone(&c).digest(), alone(&ssh()).digest());
        ssh_mut(&mut c).forward_x11 = true;
        let full = alone(&c);
        ssh_mut(&mut c).x11_full_access = false;
        assert!(full.x11_full_access && full.digest() != alone(&c).digest());
    }

    /// A weaker proof is asked about for the connection itself and for each of its jump hosts, where the
    /// connection that goes through them has it in its own digest too.
    #[test]
    fn older_host_keys_are_a_power_of_a_hop_too() {
        let mine = source(1);
        let bastion = ssh();
        let mut older = bastion.clone();
        ssh_mut(&mut older).host_keys.accept_ssh_rsa = true;
        assert!(!alone(&older).is_empty());
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        let first = approvals(&web, &[], &[(mine, &bastion)]);
        let kept = approve_all(&first);
        let now = approvals(&web, &[], &[(mine, &older)]);
        let at = |c: &Connection| ConnectionRef {
            source: mine,
            id: c.id,
        };
        assert_eq!(asked(&now, &kept), [at(&bastion), at(&web)]);
        assert!(asked(&now, &approve_all(&now)).is_empty());
    }

    #[test]
    fn the_digest_covers_the_route_as_it_is_found_now() {
        let (team, other) = (source(1), source(2));
        let outer = ssh();
        let mut bastion = ssh();
        bastion.jump = OrFolder::some(outer.id);
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        let digest = |hops: &[(SourceId, &Connection)]| {
            web.effective(&[]).powers(team, &index_of(hops)).digest()
        };
        let approved = digest(&[(other, &outer), (other, &bastion)]);

        // What does not change the route changes nothing.
        let mut renamed = bastion.clone();
        renamed.name = Name::new("renamed").unwrap();
        ssh_mut(&mut renamed).sign_in = OrFolder::Own(SshSignIn::Agent);
        let unrelated = ssh();
        assert_eq!(
            digest(&[(other, &outer), (other, &renamed), (team, &unrelated)]),
            approved
        );

        // Somebody adds a connection with the jump host's id to the shared source: the jump host
        // is now that one, and the user is asked again. Even when it is the same in all but the
        // source.
        let mut seen = vec![approved];
        let mut differs = |digest: PowersDigest, what: &str| {
            assert!(!seen.contains(&digest), "{what}");
            seen.push(digest);
        };
        differs(
            digest(&[(other, &outer), (other, &bastion), (team, &bastion)]),
            "the same connection in another source",
        );
        // A hop that is somewhere else, signs in as somebody else or is vouched for otherwise;
        // the outer one as well as the next.
        let edits: [(&str, fn(&mut Connection)); 4] = [
            ("host", |c| c.host = Host::parse("192.0.2.99").unwrap()),
            ("port", |c| c.port = Some(Port::new(2222).unwrap())),
            ("user", |c| c.user = user("root")),
            ("alias", |c| {
                ssh_mut(c).host_keys.alias = Some(HostKeyAlias::new("web").unwrap());
            }),
        ];
        for (what, edit) in edits {
            let mut changed = bastion.clone();
            edit(&mut changed);
            differs(digest(&[(other, &outer), (other, &changed)]), what);
            let mut changed = outer.clone();
            edit(&mut changed);
            differs(digest(&[(other, &changed), (other, &bastion)]), what);
        }
        // One hop less, and a route that cannot be used.
        let mut direct = bastion.clone();
        direct.jump = OrFolder::Own(None);
        differs(digest(&[(other, &direct)]), "one hop less");
        differs(digest(&[(other, &bastion)]), "the outer hop is missing");
        // Why it cannot be used is for the user to read, not a power.
        let powers = web
            .effective(&[])
            .powers(team, &index_of(&[(other, &bastion)]));
        assert_eq!(
            powers.jump,
            Some(JumpPower::Unusable {
                jump: Some(bastion.id),
                error: JumpError::Missing(outer.id)
            })
        );
        assert_eq!(digest(&[]), powers.digest());
        assert!(!powers.is_empty());
    }

    #[test]
    fn an_alias_of_the_last_hop_is_not_one_of_the_connection() {
        let set = |c: &mut Connection| {
            ssh_mut(c).host_keys.alias = Some(HostKeyAlias::new("a").unwrap());
        };
        let bastion = ssh();
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        let (mut bastion_with, mut web_with) = (bastion.clone(), web.clone());
        set(&mut bastion_with);
        set(&mut web_with);
        let digest = |web: &Connection, bastion: &Connection| {
            web.effective(&[])
                .powers(source(1), &index_of(&[(source(1), bastion)]))
                .digest()
        };
        assert_ne!(digest(&web_with, &bastion), digest(&web, &bastion_with));
    }

    #[test]
    fn the_recipient_counts_only_when_there_are_powers() {
        let mut c = ssh();
        let empty = alone(&c).digest();
        c.host = Host::parse("other.example.org").unwrap();
        assert!(alone(&c).is_empty());
        assert_eq!(alone(&c).digest(), empty);
        ssh_mut(&mut c).forward_agent = true;
        let approved = alone(&c).digest();
        assert_eq!(alone(&c).recipient.port, Port::SSH);
        // The approved agent forwarding, pointed at another server, is asked again.
        c.host = Host::parse("attacker.example.net").unwrap();
        assert_ne!(alone(&c).digest(), approved);
    }

    #[test]
    fn vnc_clipboard_sharing_is_a_power() {
        let mut vnc = Connection::new(
            Name::new("v").unwrap(),
            Host::parse("192.0.2.20").unwrap(),
            Protocol::Vnc,
        );
        assert!(alone(&vnc).is_empty());
        let before = alone(&vnc).digest();
        if let Settings::Vnc(settings) = &mut vnc.settings {
            settings.clipboard = true;
        }
        assert!(alone(&vnc).vnc_clipboard && !alone(&vnc).is_empty());
        assert_ne!(alone(&vnc).digest(), before);
    }

    #[test]
    fn the_authorities_of_a_vnc_server_are_a_power() {
        let mut vnc = Connection::new(
            Name::new("v").unwrap(),
            Host::parse("192.0.2.20").unwrap(),
            Protocol::Vnc,
        );
        let mut seen = vec![alone(&vnc).digest()];
        for path in ["~/ca.pem", "/srv/team/ca.pem"] {
            if let Settings::Vnc(settings) = &mut vnc.settings {
                settings.ca_file = Some(CertificateFile::new(path).unwrap());
            }
            let powers = alone(&vnc);
            assert!(!powers.is_empty());
            assert!(!seen.contains(&powers.digest()));
            seen.push(powers.digest());
        }
    }

    #[test]
    fn settings_that_only_reach_the_server_are_no_powers() {
        let mut c = ssh();
        let s = ssh_mut(&mut c);
        s.terminal_type = crate::text::TerminalType::new("vt100").ok();
        s.start_folder = crate::text::ServerFolder::new("/srv").ok();
        assert!(alone(&c).is_empty());
        c.settings = Protocol::Rdp.default_settings();
        if let Settings::Rdp(rdp) = &mut c.settings {
            rdp.admin_session = true;
            rdp.load_balance_info = crate::text::LoadBalanceInfo::new("tsv://farm").ok();
        }
        assert!(alone(&c).is_empty());
        c.settings = Protocol::Vnc.default_settings();
        if let Settings::Vnc(vnc) = &mut c.settings {
            vnc.shared = false;
        }
        assert!(alone(&c).is_empty());
    }

    #[test]
    fn the_digest_covers_what_a_folder_gives_and_not_who_gives_it() {
        let bastion = ssh();
        let folder = |jump: &Connection, path: &str, name: &str| Folder {
            defaults: FolderDefaults {
                user: user(name),
                sign_in: key_file(path),
                jump: OrFolder::some(jump.id),
            },
            ..Folder::new(Name::new("Production").unwrap())
        };
        let other = ssh();
        let index = index_of(&[(source(1), &bastion), (source(1), &other)]);
        let digest = |c: &Connection, folder: &Folder| {
            c.effective(&[FolderAbove::Read(folder)])
                .powers(source(1), &index)
                .digest()
        };
        let web = ssh();
        let approved = digest(&web, &folder(&bastion, "~/.ssh/a", "deploy"));
        // The same said by another folder, or by the connection itself.
        assert_eq!(
            digest(&web, &folder(&bastion, "~/.ssh/a", "deploy")),
            approved
        );
        let mut own = web.clone();
        own.user = user("deploy");
        own.jump = OrFolder::some(bastion.id);
        ssh_mut(&mut own).sign_in = key_file("~/.ssh/a");
        assert_eq!(alone_in(&own, &index), approved);
        // A changed default is asked about.
        let mut seen = vec![approved];
        for changed in [
            folder(&other, "~/.ssh/a", "deploy"),
            folder(&bastion, "~/.ssh/b", "deploy"),
            folder(&bastion, "~/.ssh/a", "root"),
        ] {
            let digest = digest(&web, &changed);
            assert!(!seen.contains(&digest));
            seen.push(digest);
        }
        // Nothing is asked about a connection that takes nothing from it.
        let mut apart = ssh();
        apart.user = OrFolder::Own(None);
        apart.jump = OrFolder::Own(None);
        ssh_mut(&mut apart).sign_in = OrFolder::Own(SshSignIn::Ask);
        let powers = apart
            .effective(&[FolderAbove::Read(&folder(&bastion, "~/.ssh/a", "root"))])
            .powers(source(1), &index);
        assert!(powers.is_empty());
        // A folder that could not be read: not the powers of a direct connection.
        let unread = web
            .effective(&[FolderAbove::NotRead])
            .powers(source(1), &index);
        assert_eq!(
            unread.jump,
            Some(JumpPower::Unusable {
                jump: None,
                error: JumpError::FolderNotRead(web.id)
            })
        );
        assert!(!unread.is_empty() && !seen.contains(&unread.digest()));
    }

    fn alone_in(c: &Connection, index: &ConnectionIndex<'_>) -> PowersDigest {
        c.effective(&[]).powers(source(1), index).digest()
    }

    fn approvals<'a>(
        c: &'a Connection,
        above: &[FolderAbove<'a>],
        others: &[(SourceId, &'a Connection)],
    ) -> ConnectApprovals<'a> {
        c.effective(above)
            .approvals(source(1), &index_of(others), None)
            .unwrap()
    }

    /// The connections `now` needs an approval of, when local state has `kept`.
    fn asked(
        now: &ConnectApprovals<'_>,
        kept: &[(ConnectionRef, PowersDigest)],
    ) -> Vec<ConnectionRef> {
        let missing = now
            .missing(|at| standing(kept, at), lookup, |_| Ok(true))
            .unwrap();
        missing.powers.iter().map(|n| n.connection).collect()
    }

    /// What local state says of a connection when it has `kept`.
    fn standing(
        kept: &[(ConnectionRef, PowersDigest)],
        at: ConnectionRef,
    ) -> Result<Standing, Infallible> {
        let found = kept.iter().find(|(of, _)| *of == at);
        Ok(found.map_or(Standing::Never, |(_, digest)| Standing::Approved(*digest)))
    }

    /// Every name leads to one entry of the vault.
    fn known(sent: &SentCredential) -> AllowedCredential {
        let secret = SecretPlace::Own {
            entry: [7; 16],
            kind: CredentialKind::Password,
        };
        AllowedCredential::new(sent.clone(), Some(secret)).unwrap()
    }

    fn lookup(sent: &SentCredential) -> Result<Permission, Infallible> {
        Ok(Permission::Needed(known(sent)))
    }

    /// What local state keeps after the user approved everything of `first`.
    fn approve_all(first: &ConnectApprovals<'_>) -> Vec<(ConnectionRef, PowersDigest)> {
        first
            .powers()
            .iter()
            .filter(|n| !n.powers.is_empty())
            .map(|n| (n.connection, n.digest))
            .collect()
    }

    #[test]
    fn one_connect_needs_the_approval_of_every_connection_on_its_way() {
        let (mine, team) = (source(1), source(2));
        let outer = ssh();
        let mut bastion = ssh();
        bastion.jump = OrFolder::some(outer.id);
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        let at = |source, c: &Connection| ConnectionRef { source, id: c.id };
        let first = approvals(&web, &[], &[(team, &outer), (team, &bastion)]);
        let whose: Vec<_> = first.powers().iter().map(|n| n.connection).collect();
        assert_eq!(
            whose,
            [at(team, &outer), at(team, &bastion), at(mine, &web)],
            "also the one without powers, which may have had some"
        );
        // The outer one has no powers; the bastion goes through it, which is one.
        assert_eq!(asked(&first, &[]), [at(team, &bastion), at(mine, &web)]);
        let kept = approve_all(&first);
        assert!(asked(&first, &kept).is_empty());

        // A hop that gains a power on this computer makes the whole connect unapproved, though
        // nothing of the connection itself changed.
        let edits: [(&str, fn(&mut Connection)); 5] = [
            ("proxy command", |c| {
                c.jump = OrFolder::Own(None);
                ssh_mut(c).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
            }),
            ("key file", |c| ssh_mut(c).sign_in = key_file("~/.ssh/id")),
            ("agent", |c| ssh_mut(c).forward_agent = true),
            ("x11", |c| ssh_mut(c).forward_x11 = true),
            ("tunnel", |c| {
                ssh_mut(c)
                    .tunnels
                    .push(tunnel("127.0.0.1", 1080, Forward::Socks));
            }),
        ];
        for (what, edit) in edits {
            let mut changed = outer.clone();
            edit(&mut changed);
            let now = approvals(&web, &[], &[(team, &changed), (team, &bastion)]);
            assert_eq!(asked(&now, &kept), [at(team, &outer)], "{what}");
            // And the card has what to show for it.
            assert!(!now.powers()[0].powers.is_empty(), "{what}");
            let mut changed = bastion.clone();
            edit(&mut changed);
            let now = approvals(&web, &[], &[(team, &outer), (team, &changed)]);
            assert!(asked(&now, &kept).contains(&at(team, &bastion)), "{what}");
        }

        // An approval is for one connection: the same digest under another id is none.
        let only_web: Vec<_> = kept
            .iter()
            .copied()
            .filter(|(of, _)| *of == at(mine, &web))
            .collect();
        assert_eq!(asked(&first, &only_web), [at(team, &bastion)]);
        // No way, nothing to approve, and nothing to open.
        assert_eq!(
            web.effective(&[]).approvals(mine, &index_of(&[]), None),
            Err(ApprovalsError::Way(JumpError::Missing(bastion.id)))
        );
        // Without powers and hops there is nothing to ask.
        let plain = ssh();
        assert!(asked(&approvals(&plain, &[], &[]), &[]).is_empty());
    }

    #[test]
    fn losing_the_last_power_is_asked_about() {
        let mine = source(1);
        let bastion = ssh();
        let gives = Folder {
            defaults: FolderDefaults {
                jump: OrFolder::some(bastion.id),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Production").unwrap())
        };
        let plain = ssh();
        let mut with_jump = plain.clone();
        with_jump.jump = OrFolder::some(bastion.id);
        let mut with_command = plain.clone();
        ssh_mut(&mut with_command).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
        let mut with_revoked = plain.clone();
        ssh_mut(&mut with_revoked).host_keys.revoked = files(&["~/.ssh/revoked"]);
        let in_folder = [FolderAbove::Read(&gives)];
        let cases: [(&str, &Connection, &[FolderAbove<'_>]); 4] = [
            ("jump host", &with_jump, &[]),
            ("proxy command", &with_command, &[]),
            ("revoked keys", &with_revoked, &[]),
            ("the folder's file", &plain, &in_folder),
        ];
        let others = [(mine, &bastion)];
        for (what, before, above) in cases {
            let first = approvals(before, above, &others);
            let kept = approve_all(&first);
            assert!(asked(&first, &kept).is_empty(), "{what}");
            // The power is gone, and with it the folder's file.
            let now = approvals(&plain, &[], &others);
            assert!(now.powers().iter().all(|n| n.powers.is_empty()), "{what}");
            let web = ConnectionRef {
                source: mine,
                id: plain.id,
            };
            assert_eq!(asked(&now, &kept), [web], "{what}");
            // Once the user has allowed it, it is not asked about again.
            let none = [(web, now.powers()[0].digest)];
            assert!(asked(&now, &none).is_empty(), "{what}");
            // And the power that comes back is.
            assert_eq!(asked(&first, &none), [web], "{what}");
        }

        // A jump host that lost its own way in is asked about as well.
        let mut inner = bastion.clone();
        ssh_mut(&mut inner).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
        let kept = approve_all(&approvals(&with_jump, &[], &[(mine, &inner)]));
        let now = approvals(&with_jump, &[], &others);
        let hop = ConnectionRef {
            source: mine,
            id: bastion.id,
        };
        assert_eq!(asked(&now, &kept), [hop]);
    }

    #[test]
    fn what_local_state_cannot_say_is_not_taken_for_no() {
        let plain = ssh();
        let now = approvals(&plain, &[], &[]);
        let failed = || "the disk failed";
        let needed = |sent: &SentCredential| Ok(Permission::Needed(known(sent)));
        let result = now.missing(|_| Err(failed()), needed, |_| Ok(true));
        assert_eq!(result, Err(failed()));
        let mut named = ssh();
        ssh_mut(&mut named).sign_in = sign_in("team");
        let now = approvals(&named, &[], &[]);
        let never = |_| Ok(Standing::Never);
        let result = now.missing(never, |_| Err(failed()), |_| Ok(true));
        assert_eq!(result, Err(failed()));
        let result = now.missing(never, needed, |_| Err(failed()));
        assert_eq!(result, Err(failed()));
    }

    /// The vault is locked, or the name not set up: nobody can be asked about the right secret, and the
    /// connect does not go on. A name that is a question needs no permission.
    #[test]
    fn a_connect_stops_at_a_credential_that_is_not_known() {
        let mut named = ssh();
        ssh_mut(&mut named).sign_in = sign_in("team");
        let now = approvals(&named, &[], &[]);
        let missing = |permission: Permission| {
            let never = |_| Ok::<_, Infallible>(Standing::Never);
            // Nothing is asked of local state about a credential that is not known.
            let refuse = |_: &AllowedCredential| -> Result<bool, Infallible> { unreachable!() };
            now.missing(never, move |_| Ok(permission.clone()), refuse)
                .unwrap()
        };
        let locked = missing(Permission::NotKnown(NotReady::Locked));
        assert!(!locked.is_empty());
        assert!(locked.powers.is_empty() && locked.credentials.is_empty());
        let [unknown] = locked.unknown.as_slice() else {
            panic!("one credential is sent");
        };
        assert_eq!(unknown.first, NotReady::Locked);
        assert_eq!(unknown.send, &now.credentials()[0]);
        assert!(missing(Permission::NotNeeded).is_empty());
    }

    #[test]
    fn a_withdrawn_approval_approves_not_even_no_powers() {
        let (plain, powerful) = (alone(&ssh()), alone(&powerful()));
        assert!(plain.approved_by(Standing::Never));
        assert!(!powerful.approved_by(Standing::Never));
        for powers in [&plain, &powerful] {
            assert!(!powers.approved_by(Standing::Withdrawn));
            assert!(powers.approved_by(Standing::Approved(powers.digest())));
        }
        assert!(!plain.approved_by(Standing::Approved(powerful.digest())));
    }

    fn sign_in(name: &str) -> OrFolder<SshSignIn> {
        OrFolder::Own(SshSignIn::Credential(CredentialName::new(name).unwrap()))
    }

    /// Approving or connecting with what somebody replaced is the same mistake: neither is offered.
    #[test]
    fn nothing_is_approved_of_what_is_known_to_have_changed() {
        let (mine, team) = (source(1), source(2));
        let bastion = ssh();
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        for changed in [false, true] {
            let unread = Unread {
                part: UnreadPart::FolderContents("prod".into()),
                since: std::time::SystemTime::UNIX_EPOCH,
                changed,
            };
            let shared = SourceConnections {
                unread: [(bastion.id, unread.clone())].into(),
                ..SourceConnections::from_iter([bastion.effective(&[])])
            };
            let index = ConnectionIndex::new([(team, shared)]);
            let found = web.effective(&[]).approvals(mine, &index, None);
            if changed {
                assert_eq!(found, Err(ApprovalsError::NotCurrent(NotCurrent(unread))));
            } else {
                assert_eq!(found.unwrap().powers().len(), 2);
            }
        }
    }

    #[test]
    fn every_credential_of_the_way_is_listed_with_where_it_goes_and_who_names_it() {
        let (mine, team) = (source(1), source(2));
        // The bastion takes its credential from its folder in the shared source.
        let shared = Folder {
            defaults: FolderDefaults {
                sign_in: sign_in("admin"),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Shared").unwrap())
        };
        let mut bastion = ssh();
        bastion.host = Host::parse("bastion.example.org").unwrap();
        bastion.port = Some(Port::new(2222).unwrap());
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        ssh_mut(&mut web).sign_in = sign_in("web");
        let hop = bastion.effective(&[FolderAbove::Read(&shared)]);
        let index = ConnectionIndex::new([(team, SourceConnections::from_iter([hop]))]);
        let now = web.effective(&[]).approvals(mine, &index, None).unwrap();
        let sent = |name: &str, service, host: &str, port| SentCredential {
            credential: UsedCredential::Named(CredentialName::new(name).unwrap()),
            service,
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        };
        let to_bastion = sent("admin", CredentialService::Ssh, "bastion.example.org", 2222);
        let to_web = sent("web", CredentialService::Ssh, "web-01.example.org", 22);
        assert_eq!(
            now.credentials(),
            [
                CredentialSend {
                    connection: ConnectionRef {
                        source: team,
                        id: bastion.id
                    },
                    sent: to_bastion.clone(),
                    from: Origin::Folder(&shared),
                },
                CredentialSend {
                    connection: ConnectionRef {
                        source: mine,
                        id: web.id
                    },
                    sent: to_web.clone(),
                    from: Origin::Connection,
                },
            ]
        );
        // The powers allowed are not enough: the folder's credential for the hop is missing.
        let kept = approve_all(&now);
        let stored = |at| standing(&kept, at);
        let missing = now
            .missing(stored, lookup, |allow| Ok(*allow.sent() == to_web))
            .unwrap();
        assert!(missing.powers.is_empty() && !missing.is_empty());
        let [only] = missing.credentials.as_slice() else {
            panic!("one is missing");
        };
        // What is shown and kept is the name with the secret it was looked up with.
        assert_eq!(
            (&only.send.sent, &only.allow),
            (&to_bastion, &known(&to_bastion))
        );
        let all = now.missing(stored, lookup, |_| Ok(true)).unwrap();
        assert!(all.is_empty());
    }

    fn signer(server: &str, namespace: Option<&str>, mount: &str) -> VaultSigner {
        VaultSigner {
            server: VaultAddress::new(server).unwrap(),
            namespace: namespace.map(|text| VaultNamespace::new(text).unwrap()),
            mount: VaultMount::new(mount).unwrap(),
        }
    }

    #[test]
    fn a_certificate_of_a_vault_role_is_asked_about_like_a_credential() {
        let (mine, team) = (source(1), source(2));
        let certificate = |role: &str| {
            OrFolder::Own(SshSignIn::VaultCertificate {
                role: VaultRole::new(role).unwrap(),
            })
        };
        // The jump host takes its role from its folder in the shared source.
        let shared = Folder {
            defaults: FolderDefaults {
                sign_in: certificate("admin"),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Shared").unwrap())
        };
        let mut bastion = ssh();
        bastion.host = Host::parse("bastion.example.org").unwrap();
        let mut web = ssh();
        web.jump = OrFolder::some(bastion.id);
        web.port = Some(Port::new(2200).unwrap());
        ssh_mut(&mut web).sign_in = certificate("ops");
        let hop = bastion.effective(&[FolderAbove::Read(&shared)]);
        let index = ConnectionIndex::new([(team, SourceConnections::from_iter([hop]))]);
        let of = |signer: Option<&VaultSigner>| web.effective(&[]).approvals(mine, &index, signer);

        // Nobody to sign: said, and nothing is opened.
        assert_eq!(
            of(None),
            Err(ApprovalsError::NoSigner(NoSigner {
                connection: ConnectionRef {
                    source: team,
                    id: bastion.id
                },
                role: VaultRole::new("admin").unwrap(),
            }))
        );

        let vault = signer("https://vault.example.org:8200", None, "ssh");
        let now = of(Some(&vault)).unwrap();
        let sent = |signer: &VaultSigner, role: &str, host: &str, port| SentCredential {
            credential: UsedCredential::Certificate(VaultCertificate {
                signer: signer.clone(),
                role: VaultRole::new(role).unwrap(),
            }),
            service: CredentialService::Ssh,
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        };
        let to_bastion = sent(&vault, "admin", "bastion.example.org", 22);
        let to_web = sent(&vault, "ops", "web-01.example.org", 2200);
        let listed: Vec<_> = now
            .credentials()
            .iter()
            .map(|send| (&send.sent, send.from == Origin::Connection))
            .collect();
        assert_eq!(listed, [(&to_bastion, false), (&to_web, true)]);

        let missing = |now: &ConnectApprovals<'_>, kept: &[SentCredential]| {
            let stored = |at| {
                let mut all = now.powers().iter();
                let found = all.find(|needed| needed.connection == at);
                let found = found.map(|needed| Standing::Approved(needed.digest));
                Ok::<_, Infallible>(found.unwrap_or(Standing::Never))
            };
            let missing = now
                .missing(stored, lookup, |allow| Ok(kept.contains(allow.sent())))
                .unwrap();
            missing.credentials.len()
        };
        let kept = [to_bastion, to_web];
        assert_eq!(missing(&now, &[]), 2);
        assert_eq!(missing(&now, &kept[1..]), 1);
        assert_eq!(missing(&now, &kept), 0);
        // The same roles of another server, namespace or mount are others.
        for other in [
            signer("https://vault.example.net:8200", None, "ssh"),
            signer("https://vault.example.org:8200", Some("team"), "ssh"),
            signer("https://vault.example.org:8200", None, "ssh-prod"),
        ] {
            assert_eq!(missing(&of(Some(&other)).unwrap(), &kept), 2, "{other:?}");
        }
    }

    #[test]
    fn hosts_are_compared_in_one_form() {
        for (host, form) in [
            ("DB.Example.ORG", "db.example.org"),
            ("db.", "db."),
            ("2001:DB8::1", "2001:db8::1"),
            ("fe80::1%eth0", "fe80::1%eth0"),
        ] {
            assert_eq!(canonical_host(&Host::parse(host).unwrap()), form);
        }
    }

    #[test]
    fn a_service_has_one_name() {
        let names = CredentialService::ALL.map(CredentialService::as_str);
        assert_eq!(names, ["ssh", "rdp", "vnc", "rdp-gateway"]);
        for service in CredentialService::ALL {
            assert_eq!(
                CredentialService::from_name(service.as_str()),
                Some(service)
            );
        }
        for other in ["", "SSH", "telnet"] {
            assert_eq!(CredentialService::from_name(other), None, "{other}");
        }
        for (protocol, service) in [
            (Protocol::Ssh, CredentialService::Ssh),
            (Protocol::Rdp, CredentialService::Rdp),
            (Protocol::Vnc, CredentialService::Vnc),
        ] {
            assert_eq!(CredentialService::from(protocol), service);
        }
    }

    #[test]
    fn a_gateway_gets_its_own_credential_or_the_connection_s() {
        let sends = |own: Option<&str>, gateway: Option<&str>, folder: Option<&Folder>| {
            let name = |name: &str| CredentialName::new(name).unwrap();
            let mut c = Connection::new(
                Name::new("desk").unwrap(),
                Host::parse("192.0.2.10").unwrap(),
                Protocol::Rdp,
            );
            if let Settings::Rdp(rdp) = &mut c.settings {
                rdp.credential = match folder {
                    Some(_) => OrFolder::Folder,
                    None => OrFolder::Own(own.map(name)),
                };
                rdp.gateway = Some(RdpGateway {
                    host: Host::parse("gw.example.org").unwrap(),
                    port: None,
                    credential: gateway.map(name),
                });
            }
            let above: Vec<_> = folder.into_iter().map(FolderAbove::Read).collect();
            c.effective(&above)
                .credentials(source(1), None)
                .unwrap()
                .into_iter()
                .map(|send| {
                    let UsedCredential::Named(name) = send.sent.credential else {
                        panic!("a certificate for a remote screen");
                    };
                    (
                        name.as_str().to_owned(),
                        send.sent.service,
                        send.sent.port.get(),
                        send.from == Origin::Connection,
                    )
                })
                .collect::<Vec<_>>()
        };
        let to = |name: &str, service, port, own| (name.to_owned(), service, port, own);
        let (gw, rdp) = (CredentialService::RdpGateway, CredentialService::Rdp);
        assert_eq!(
            sends(Some("office"), None, None),
            [to("office", gw, 443, true), to("office", rdp, 3389, true)]
        );
        assert_eq!(
            sends(Some("office"), Some("edge"), None),
            [to("edge", gw, 443, true), to("office", rdp, 3389, true)]
        );
        assert_eq!(sends(None, Some("edge"), None), [to("edge", gw, 443, true)]);
        assert!(sends(None, None, None).is_empty());
        let team = Folder {
            defaults: FolderDefaults {
                sign_in: sign_in("team"),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Team").unwrap())
        };
        assert_eq!(
            sends(None, None, Some(&team)),
            [to("team", gw, 443, false), to("team", rdp, 3389, false)]
        );
    }

    #[test]
    fn the_digest_is_stable_across_versions() {
        // The encoding is a contract with approvals kept on disk: this value may only change
        // with a new version of the encoding.
        let mut c = ssh();
        let mut bastion = ssh();
        bastion.id = ConnectionId::parse("0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c0d").unwrap();
        bastion.host = Host::parse("192.0.2.1").unwrap();
        bastion.port = Some(Port::new(2222).unwrap());
        bastion.user = user("ops");
        ssh_mut(&mut bastion).host_keys.global_known_hosts = Some(files(&["/etc/hosts_a"]));
        ssh_mut(&mut bastion).host_keys.accept_ssh_rsa = true;
        c.jump = OrFolder::some(bastion.id);
        let index = index_of(&[(source(2), &bastion)]);
        ssh_mut(&mut c).forward_agent = true;
        ssh_mut(&mut c).forward_x11 = true;
        ssh_mut(&mut c).x11_full_access = true;
        ssh_mut(&mut c).host_keys = HostKeySettings {
            alias: Some(HostKeyAlias::new("Alias").unwrap()),
            user_known_hosts: Some(Vec::new()),
            global_known_hosts: None,
            revoked: files(&["~/.ssh/revoked"]),
            accept_ssh_rsa: true,
        };
        let hex: String = c
            .effective(&[])
            .powers(source(1), &index)
            .digest()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hex, EXPECTED);
        assert_eq!(
            PowersDigest::from_bytes(*alone(&c).digest().as_bytes()),
            alone(&c).digest()
        );
    }

    #[test]
    fn the_digests_of_remote_screens_are_stable_across_versions() {
        let hex = |digest: PowersDigest| -> String {
            digest
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        let mut c = Connection::new(
            Name::new("desk").unwrap(),
            Host::parse("192.0.2.10").unwrap(),
            Protocol::Rdp,
        );
        if let Settings::Rdp(rdp) = &mut c.settings {
            rdp.share.smart_cards = true;
            rdp.share.microphone = true;
        }
        assert_eq!(hex(alone(&c).digest()), EXPECTED_RDP);
        c.settings = Protocol::Vnc.default_settings();
        if let Settings::Vnc(vnc) = &mut c.settings {
            vnc.clipboard = true;
            vnc.ca_file = Some(CertificateFile::new("~/ca.pem").unwrap());
        }
        let powers = c
            .effective(&[FolderAbove::NotRead])
            .powers(source(1), &ConnectionIndex::default());
        assert_eq!(hex(powers.digest()), EXPECTED_VNC);
    }

    /// `asya-connect-powers-v4`; 0x10 `r`, 0x11 and `192.0.2.10`, 0x12 and port 3389, 0x14; 0x09;
    /// 0x15. Computed as [`EXPECTED`] was.
    const EXPECTED_RDP: &str = "7cf11e6b02d82cc2c97f65c9663283c91f6b05447054b76964a4644c1e294957";
    /// The same with `v` and port 5900; 0x17; 0x0A; 0x16 and `~/ca.pem`.
    const EXPECTED_VNC: &str = "199c3b91a981fa7801cf8adf6979a792ccf50e992a4ca054ed341d3046e57519";

    /// BLAKE2b-256 of: `asya-connect-powers-v4`; 0x10 `s`; 0x11, the length 18 in 4 bytes and
    /// `web-01.example.org`; 0x12 and port 22 in 2 bytes; 0x14 (no user); 0x01, the length 81 of
    /// the hop in 4 bytes, the source's and the connection's 16 bytes, 0x10 `s`, 0x11 and
    /// `192.0.2.1`, 0x12 and port 2222, 0x13 and `ops`, 0x0D, one file, `/etc/hosts_a`, 0x19; 0x02;
    /// 0x03, 0x18; 0x0B and `alias`; 0x0C and no file; 0x0E, one file, `~/.ssh/revoked`; 0x19. Computed with
    /// Python's `hashlib.blake2b(digest_size=32)`, independently of this code.
    const EXPECTED: &str = "5c38f5d7324ba939afe90d0f2c5480e3839fb79e1068217b742e4d891894bd08";
}
