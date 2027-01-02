//! What an approval was given for, read again from the encoding of the powers
//! ([`crate::Powers::to_bytes`], written down in `powers`), and what is different since: the
//! approval card's "Changed since allowed" and "Was".
//!
//! The digest alone says *that* something changed. To say what, local state keeps the encoding
//! beside it. It holds no more than the digest covers, so what is read from it is for showing only:
//! hosts and aliases are in lower case, a tunnel has neither its description nor its id, and why a
//! jump host could not be used is not in it. Of a proxy command there is only a digest, as the command
//! can have a password in it: the card says "Changed" and not what it was. Whether something is
//! approved is the digest's answer alone ([`Powers::approved_by`]).

use std::mem;

use uuid::Uuid;

use crate::connection::{Forward, Protocol, TunnelStart};
use crate::host::{Endpoint, Host, Port};
use crate::host_keys::{HostKeySettings, MAX_HOST_KEY_FILES};
use crate::id::{ConnectionId, SourceId, TunnelId};
use crate::jump::{ConnectionRef, JumpError};
use crate::powers::{
    DOMAIN, HopPower, JumpPower, Powers, PowersDigest, Recipient, TunnelPower, command_digest,
    push_host_keys,
};
use crate::text::{CertificateFile, HostKeyAlias, HostKeyFile, KeyPath, UserName};

/// What an approval was given for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasApproved {
    /// No powers: the user took the last one away, or said so when asked.
    Nothing,
    /// These. Each tunnel has an id made while reading, as its own is not kept; an unusable jump
    /// host is said to be missing, whatever it was.
    Powers(Box<ApprovedPowers>),
}

/// The powers an approval was given for, as far as they are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedPowers {
    /// Everything but the proxy command.
    powers: Powers,
    /// BLAKE2b-256 of the proxy command.
    command: Option<[u8; 32]>,
}

impl ApprovedPowers {
    /// The powers, to show. The proxy command is always missing: see
    /// [`ApprovedPowers::had_proxy_command`].
    pub fn powers(&self) -> &Powers {
        &self.powers
    }

    /// Whether there was a proxy command. What it said is not kept.
    pub fn had_proxy_command(&self) -> bool {
        self.command.is_some()
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.powers.encode(self.command.as_ref())
    }

    /// As [`Powers::part`].
    fn part(&self, kind: PowerKind) -> Option<Vec<u8>> {
        match kind {
            PowerKind::ProxyCommand => self.command.map(Vec::from),
            kind => self.powers.part(kind),
        }
    }
}

impl WasApproved {
    /// Reads what [`Powers::to_bytes`] wrote. `None` for anything else, an encoding of another
    /// version among it: what was approved is then not known, and the digest still answers.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut read = Reader(bytes.strip_prefix(DOMAIN)?);
        if read.0.is_empty() {
            return Some(Self::Nothing);
        }
        let mut powers = ApprovedPowers {
            powers: none(read.recipient()?),
            command: None,
        };
        while let Some(tag) = read.byte() {
            read.power(tag, &mut powers)?;
        }
        // One set of powers has one encoding: what says the same in another way was not written
        // by us.
        (powers.to_bytes() == bytes).then(|| Self::Powers(Box::new(powers)))
    }

    /// The encoding it is read from.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Nothing => DOMAIN.to_vec(),
            Self::Powers(powers) => powers.to_bytes(),
        }
    }

    /// The digest of what was approved, to compare with the one that was kept.
    pub fn digest(&self) -> PowersDigest {
        PowersDigest::of(&self.to_bytes())
    }
}

/// A power of the approval card, one row of it; tunnels are apart ([`TunnelDifference`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PowerKind {
    /// The jump hosts it goes through: which, where, as whom, and how their keys are looked up.
    Jump,
    /// SSH agent forwarding.
    ForwardAgent,
    /// X11 forwarding.
    ForwardX11,
    /// Full access to the screen and the keyboard for the programs behind those windows.
    FullX11,
    /// The key file.
    KeyFile,
    /// The proxy command.
    ProxyCommand,
    /// How the host key is looked up.
    HostKeys,
    /// A server that has only an `ssh-rsa` host key is accepted.
    OlderHostKeys,
    /// The shared folder.
    ShareFolder,
    /// The shared printers.
    SharePrinters,
    /// The shared smart cards.
    ShareSmartCards,
    /// The shared microphone.
    ShareMicrophone,
    /// The shared clipboard of VNC.
    VncClipboard,
    /// The file of the authorities that vouch for a VNC server.
    VncCaFile,
}

impl PowerKind {
    /// Every kind, in the order of the card.
    pub const ALL: [Self; 14] = [
        Self::Jump,
        Self::ProxyCommand,
        Self::KeyFile,
        Self::ForwardAgent,
        Self::ForwardX11,
        Self::FullX11,
        Self::HostKeys,
        Self::OlderHostKeys,
        Self::ShareFolder,
        Self::SharePrinters,
        Self::ShareSmartCards,
        Self::ShareMicrophone,
        Self::VncClipboard,
        Self::VncCaFile,
    ];
}

/// How a power is different from what was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Difference {
    /// It was not there.
    New,
    /// It was there and said something else.
    Changed,
    /// It was there and is gone.
    Lost,
}

/// How one tunnel is different: a place in each of the two lists of tunnels. A tunnel of the same
/// kind that listens at the same place is the same tunnel, changed; both are `Some` then.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TunnelDifference {
    /// Its place in the tunnels there are now; `None` for one that is gone.
    pub now: Option<usize>,
    /// Its place in the tunnels that were approved; `None` for a new one.
    pub was: Option<usize>,
}

/// What is different from what was approved ([`Powers::changes_since`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PowersChange {
    /// Whether the powers go to another server, port or user now ("Was: port 5432").
    pub recipient: bool,
    /// The powers that are different, in the card's order.
    pub powers: Vec<(PowerKind, Difference)>,
    /// The tunnels that are different: those there are now in their order, then those gone.
    pub tunnels: Vec<TunnelDifference>,
}

impl PowersChange {
    /// Whether nothing is different, which is when the digests are equal.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl Powers {
    /// What is different in these powers from what was approved. Compared is what they mean, as in
    /// the digest: two ways of writing one host are no change.
    pub fn changes_since(&self, was: &WasApproved) -> PowersChange {
        let was = match was {
            WasApproved::Nothing => None,
            WasApproved::Powers(was) => Some(was.as_ref()),
        };
        let mut change = PowersChange {
            // Whom no powers go to says nothing.
            recipient: was.is_some_and(|was| {
                !self.is_empty() && recipient_bytes(self) != recipient_bytes(&was.powers)
            }),
            ..PowersChange::default()
        };
        for kind in PowerKind::ALL {
            let before = was.and_then(|was| was.part(kind));
            let difference = match (before, self.part(kind)) {
                (None, Some(_)) => Difference::New,
                (Some(_), None) => Difference::Lost,
                (Some(before), Some(now)) if before != now => Difference::Changed,
                _ => continue,
            };
            change.powers.push((kind, difference));
        }
        change.tunnels = tunnel_differences(
            &self.tunnels,
            was.map_or(&[], |was| was.powers.tunnels.as_slice()),
        );
        change
    }

    /// What a power says, in the encoding of the digest; `None` when it is not there.
    fn part(&self, kind: PowerKind) -> Option<Vec<u8>> {
        let on = |on: bool| on.then(Vec::new);
        let text = |text: Option<&str>| text.map(|text| text.as_bytes().to_vec());
        match kind {
            PowerKind::Jump => self.jump.as_ref().map(|jump| match jump {
                JumpPower::Through(hops) => hops.iter().flat_map(HopPower::encode).collect(),
                // Shorter than any hop, so it is never equal to one.
                JumpPower::Unusable { jump, .. } => {
                    jump.map_or_else(Vec::new, |jump| jump.as_uuid().as_bytes().to_vec())
                }
            }),
            PowerKind::ForwardAgent => on(self.forward_agent),
            PowerKind::ForwardX11 => on(self.forward_x11),
            PowerKind::FullX11 => on(self.forward_x11 && self.x11_full_access),
            PowerKind::KeyFile => text(self.key_file.as_ref().map(KeyPath::as_str)),
            PowerKind::ProxyCommand => self
                .proxy_command
                .as_ref()
                .map(|command| command_digest(command).to_vec()),
            PowerKind::HostKeys => {
                // What is accepted has a row of its own.
                let looked_up = HostKeySettings {
                    accept_ssh_rsa: false,
                    ..self.host_keys.clone()
                };
                (!looked_up.is_default()).then(|| {
                    let mut out = Vec::new();
                    push_host_keys(&mut out, &looked_up);
                    out
                })
            }
            PowerKind::OlderHostKeys => on(self.host_keys.accept_ssh_rsa),
            PowerKind::ShareFolder => on(self.share_folder),
            PowerKind::SharePrinters => on(self.share_printers),
            PowerKind::ShareSmartCards => on(self.share_smart_cards),
            PowerKind::ShareMicrophone => on(self.share_microphone),
            PowerKind::VncClipboard => on(self.vnc_clipboard),
            PowerKind::VncCaFile => text(self.vnc_ca_file.as_ref().map(CertificateFile::as_str)),
        }
    }
}

fn recipient_bytes(powers: &Powers) -> Vec<u8> {
    let mut out = Vec::new();
    powers.recipient.encode(&mut out);
    out
}

/// Each tunnel of `now` with the one of `was` it was; the equal ones are left out.
fn tunnel_differences(now: &[TunnelPower], was: &[TunnelPower]) -> Vec<TunnelDifference> {
    let mut left: Vec<(usize, &TunnelPower)> = was.iter().enumerate().collect();
    let mut take = |same: &dyn Fn(&TunnelPower) -> bool| {
        let at = left.iter().position(|(_, tunnel)| same(*tunnel))?;
        Some(left.remove(at).0)
    };
    // The equal ones first: of two that listen at one place, one may be as it was.
    let other: Vec<(usize, &TunnelPower)> = now
        .iter()
        .enumerate()
        .filter(|(_, tunnel)| {
            let encoded = tunnel.encode();
            take(&|was| was.encode() == encoded).is_none()
        })
        .collect();
    let mut differences: Vec<TunnelDifference> = other
        .into_iter()
        .map(|(at, tunnel)| TunnelDifference {
            now: Some(at),
            was: take(&|was| is_same_tunnel(was, tunnel)),
        })
        .collect();
    differences.extend(left.into_iter().map(|(at, _)| TunnelDifference {
        now: None,
        was: Some(at),
    }));
    differences
}

/// Whether two tunnels are of one kind and listen at the same place.
fn is_same_tunnel(one: &TunnelPower, other: &TunnelPower) -> bool {
    mem::discriminant(&one.forward) == mem::discriminant(&other.forward)
        && one.listen.port == other.listen.port
        && crate::powers::canonical_host(&one.listen.host)
            == crate::powers::canonical_host(&other.listen.host)
}

/// No powers, for `recipient`.
fn none(recipient: Recipient) -> Powers {
    Powers {
        recipient,
        jump: None,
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
    }
}

/// What is left to read. Nothing is allocated for a length before that many bytes are there.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn expect(&mut self, tag: u8) -> Option<()> {
        (self.byte()? == tag).then_some(())
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn length(&mut self) -> Option<usize> {
        let bytes: [u8; 4] = self.take(4)?.try_into().ok()?;
        usize::try_from(u32::from_be_bytes(bytes)).ok()
    }

    /// What follows with its length before it.
    fn block(&mut self) -> Option<Reader<'a>> {
        let len = self.length()?;
        self.take(len).map(Reader)
    }

    pub(crate) fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.block()?.0).ok()
    }

    fn uuid(&mut self) -> Option<Uuid> {
        Some(Uuid::from_bytes(self.take(16)?.try_into().ok()?))
    }

    fn port(&mut self) -> Option<Port> {
        let bytes: [u8; 2] = self.take(2)?.try_into().ok()?;
        Port::new(u16::from_be_bytes(bytes)).ok()
    }

    fn endpoint(&mut self) -> Option<Endpoint> {
        Some(Endpoint {
            host: Host::parse(self.text()?).ok()?,
            port: self.port()?,
        })
    }

    fn recipient(&mut self) -> Option<Recipient> {
        self.expect(0x10)?;
        let protocol = match self.byte()? {
            b's' => Protocol::Ssh,
            b'r' => Protocol::Rdp,
            b'v' => Protocol::Vnc,
            _ => return None,
        };
        self.expect(0x11)?;
        let host = Host::parse(self.text()?).ok()?;
        self.expect(0x12)?;
        let port = self.port()?;
        let user = match self.byte()? {
            0x13 => Some(UserName::new(self.text()?).ok()?),
            0x14 => None,
            _ => return None,
        };
        Some(Recipient {
            protocol,
            host,
            port,
            user,
        })
    }

    /// Reads the host-key setting `tag` into `settings`; `None` also for another tag.
    fn host_key(&mut self, tag: u8, settings: &mut HostKeySettings) -> Option<()> {
        match tag {
            0x0B => settings.alias = Some(HostKeyAlias::new(self.text()?).ok()?),
            0x0C => settings.user_known_hosts = Some(self.files()?),
            0x0D => settings.global_known_hosts = Some(self.files()?),
            0x0E => settings.revoked = self.files()?,
            0x19 => settings.accept_ssh_rsa = true,
            _ => return None,
        }
        Some(())
    }

    fn files(&mut self) -> Option<Vec<HostKeyFile>> {
        let count = self.length()?;
        if count > MAX_HOST_KEY_FILES {
            return None;
        }
        (0..count)
            .map(|_| HostKeyFile::new(self.text()?).ok())
            .collect()
    }

    fn hop(mut self) -> Option<HopPower> {
        let connection = ConnectionRef {
            source: SourceId::from_uuid(self.uuid()?).ok()?,
            id: ConnectionId::from_uuid(self.uuid()?).ok()?,
        };
        let recipient = self.recipient()?;
        let mut host_keys = HostKeySettings::default();
        while let Some(tag) = self.byte() {
            self.host_key(tag, &mut host_keys)?;
        }
        Some(HopPower {
            connection,
            recipient,
            host_keys,
        })
    }

    fn tunnel(mut self) -> Option<TunnelPower> {
        let kind = self.byte()?;
        let start = match self.byte()? {
            b'W' => TunnelStart::WithSession,
            b'H' => TunnelStart::ByHand,
            _ => return None,
        };
        let listen = self.endpoint()?;
        let forward = match kind {
            b'L' => Forward::Local {
                to: self.endpoint()?,
            },
            b'R' => Forward::Remote {
                to: self.endpoint()?,
            },
            b'S' => Forward::Socks,
            _ => return None,
        };
        self.0.is_empty().then(|| TunnelPower {
            id: TunnelId::generate(),
            listen,
            forward,
            start,
        })
    }

    /// Reads the power `tag` into `powers`.
    fn power(&mut self, tag: u8, approved: &mut ApprovedPowers) -> Option<()> {
        let powers = &mut approved.powers;
        match tag {
            0x01 => {
                let hop = self.block()?.hop()?;
                match &mut powers.jump {
                    Some(JumpPower::Through(hops)) => hops.push(hop),
                    other => *other = Some(JumpPower::Through(vec![hop])),
                }
            }
            0x0F => {
                let jump = ConnectionId::from_uuid(self.uuid()?).ok()?;
                powers.jump = Some(JumpPower::Unusable {
                    jump: Some(jump),
                    error: JumpError::Missing(jump),
                });
            }
            0x02 => powers.forward_agent = true,
            0x03 => powers.forward_x11 = true,
            0x18 => powers.x11_full_access = true,
            0x04 => powers.key_file = Some(KeyPath::new(self.text()?).ok()?),
            0x05 => approved.command = Some(self.take(32)?.try_into().ok()?),
            0x06 => powers.tunnels.push(self.block()?.tunnel()?),
            0x07 => powers.share_folder = true,
            0x08 => powers.share_printers = true,
            0x09 => powers.share_smart_cards = true,
            0x15 => powers.share_microphone = true,
            0x0A => powers.vnc_clipboard = true,
            0x16 => powers.vnc_ca_file = Some(CertificateFile::new(self.text()?).ok()?),
            // `0x17` among them: whether there is a jump host was not known, which nobody approves.
            other => self.host_key(other, &mut powers.host_keys)?,
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::connection::{Connection, Settings, Tunnel};
    use crate::effective::OrFolder;
    use crate::jump::{ConnectionIndex, SourceConnections};
    use crate::text::{Name, ProxyCommand};

    fn source() -> SourceId {
        SourceId::parse("0193b2c4-0000-7000-8000-000000000001").unwrap()
    }

    fn ssh() -> Connection {
        Connection::new(
            Name::new("web-01").unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            Protocol::Ssh,
        )
    }

    fn powers(connection: &Connection) -> Powers {
        connection
            .effective(&[])
            .powers(source(), &ConnectionIndex::default())
    }

    fn was(powers: &Powers) -> WasApproved {
        WasApproved::from_bytes(&powers.to_bytes()).unwrap()
    }

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        }
    }

    fn tunnel(listen: u16, target: u16) -> Tunnel {
        Tunnel {
            id: TunnelId::generate(),
            listen: endpoint("127.0.0.1", listen),
            forward: Forward::Local {
                to: endpoint("db.example.org", target),
            },
            description: None,
            start: TunnelStart::ByHand,
            enabled: true,
        }
    }

    fn with_tunnels(tunnels: Vec<Tunnel>) -> Powers {
        let mut connection = ssh();
        if let Settings::Ssh(ssh) = &mut connection.settings {
            ssh.tunnels = tunnels;
        }
        powers(&connection)
    }

    #[test]
    fn a_changed_port_and_a_new_power_are_told_apart() {
        let mut connection = ssh();
        if let Settings::Ssh(ssh) = &mut connection.settings {
            ssh.forward_agent = true;
        }
        let before = was(&powers(&connection));
        connection.port = Some(Port::new(2222).unwrap());
        if let Settings::Ssh(ssh) = &mut connection.settings {
            ssh.forward_x11 = true;
            ssh.forward_agent = false;
        }
        let change = powers(&connection).changes_since(&before);
        assert!(change.recipient);
        assert_eq!(
            change.powers,
            [
                (PowerKind::ForwardAgent, Difference::Lost),
                (PowerKind::ForwardX11, Difference::New)
            ]
        );
        let WasApproved::Powers(before) = before else {
            panic!("there were powers");
        };
        assert_eq!(before.powers().recipient.port, Port::SSH);
    }

    #[test]
    fn the_two_stronger_powers_have_rows_of_their_own() {
        let with = |x11: bool, full: bool, older: bool| {
            let mut connection = ssh();
            if let Settings::Ssh(ssh) = &mut connection.settings {
                ssh.forward_x11 = x11;
                ssh.x11_full_access = full;
                ssh.host_keys.accept_ssh_rsa = older;
            }
            powers(&connection)
        };
        let windows = was(&with(true, false, false));
        let change = with(true, true, true).changes_since(&windows);
        assert_eq!(
            change.powers,
            [
                (PowerKind::FullX11, Difference::New),
                (PowerKind::OlderHostKeys, Difference::New)
            ]
        );
        // Without the windows there is no access to lose but theirs.
        let lost = with(false, true, false).changes_since(&was(&with(true, true, false)));
        assert_eq!(
            lost.powers,
            [
                (PowerKind::ForwardX11, Difference::Lost),
                (PowerKind::FullX11, Difference::Lost)
            ]
        );
        // Each kind is in the card once.
        for (at, kind) in PowerKind::ALL.iter().enumerate() {
            assert!(!PowerKind::ALL[at + 1..].contains(kind));
        }
    }

    #[test]
    fn a_jump_host_that_takes_older_keys_is_another_way() {
        let hop = ssh();
        let mut older = hop.clone();
        if let Settings::Ssh(ssh) = &mut older.settings {
            ssh.host_keys.accept_ssh_rsa = true;
        }
        let mut target = ssh();
        target.jump = OrFolder::some(hop.id);
        let through = |hop: &Connection| {
            let held = SourceConnections::from_iter([hop.effective(&[])]);
            let index = ConnectionIndex::new([(source(), held)]);
            target.effective(&[]).powers(source(), &index)
        };
        let before = was(&through(&hop));
        let now = through(&older);
        let change = now.changes_since(&before);
        assert_eq!(change.powers, [(PowerKind::Jump, Difference::Changed)]);
        let WasApproved::Powers(read) = was(&now) else {
            panic!("there is a jump host");
        };
        let Some(JumpPower::Through(hops)) = &read.powers().jump else {
            panic!("it is usable");
        };
        assert!(hops[0].host_keys.accept_ssh_rsa);
    }

    #[test]
    fn a_proxy_command_is_known_to_be_another_and_never_kept() {
        let with = |command: &str| {
            let mut connection = ssh();
            if let Settings::Ssh(ssh) = &mut connection.settings {
                ssh.proxy_command = Some(ProxyCommand::new(command).unwrap());
            }
            powers(&connection)
        };
        let first = with("relay --proxy-auth user:hunter2 %h");
        let kept = first.to_bytes();
        assert!(!kept.windows(7).any(|part| part == b"hunter2"));
        let before = was(&first);
        assert!(!format!("{before:?}").contains("hunter2"));
        assert!(first.changes_since(&before).is_empty());
        let changed = with("relay %h").changes_since(&before);
        assert_eq!(
            changed.powers,
            [(PowerKind::ProxyCommand, Difference::Changed)]
        );
        let gone = powers(&ssh()).changes_since(&before);
        assert_eq!(gone.powers, [(PowerKind::ProxyCommand, Difference::Lost)]);
        let WasApproved::Powers(before) = before else {
            panic!("there was a command");
        };
        assert!(before.had_proxy_command());
        assert_eq!(before.powers().proxy_command, None);
    }

    #[test]
    fn tunnels_are_known_by_where_they_listen() {
        let before = was(&with_tunnels(vec![
            tunnel(1, 10),
            tunnel(2, 20),
            tunnel(3, 30),
        ]));
        let now = with_tunnels(vec![tunnel(4, 40), tunnel(2, 21), tunnel(1, 10)]);
        let change = now.changes_since(&before);
        // The encoding has them sorted, as they are here.
        assert_eq!(
            change.tunnels,
            [
                TunnelDifference {
                    now: Some(0),
                    was: None
                },
                TunnelDifference {
                    now: Some(1),
                    was: Some(1)
                },
                TunnelDifference {
                    now: None,
                    was: Some(2)
                },
            ]
        );
        assert!(change.powers.is_empty() && !change.recipient);
    }

    #[test]
    fn a_change_from_and_to_nothing_is_about_the_powers_alone() {
        let plain = powers(&ssh());
        assert_eq!(was(&plain), WasApproved::Nothing);
        assert!(plain.changes_since(&WasApproved::Nothing).is_empty());
        let tunnelled = with_tunnels(vec![tunnel(1, 10)]);
        let gained = tunnelled.changes_since(&WasApproved::Nothing);
        assert!(!gained.recipient);
        assert_eq!(gained.tunnels.len(), 1);
        let lost = plain.changes_since(&was(&tunnelled));
        assert!(!lost.recipient);
        assert_eq!(lost.tunnels[0].now, None);
    }

    #[test]
    fn what_is_not_ours_is_not_read() {
        let bytes = with_tunnels(vec![tunnel(1, 10), tunnel(2, 20)]).to_bytes();
        for end in 0..bytes.len() {
            let read = WasApproved::from_bytes(&bytes[..end]);
            // Only whole records are powers: fewer of them are others.
            if let Some(WasApproved::Powers(powers)) = read {
                assert_eq!(powers.to_bytes(), &bytes[..end]);
            }
        }
        let mut longer = bytes.clone();
        longer.push(0x17);
        assert_eq!(WasApproved::from_bytes(&longer), None);
        // The same power twice, and powers in another order.
        // Full access without the windows.
        for tail in [&[0x02, 0x02][..], &[0x03, 0x02], &[0x18], &[0x19, 0x19]] {
            let mut other = with_tunnels(vec![]).to_bytes();
            assert_eq!(other, DOMAIN);
            powers(&ssh()).recipient.encode(&mut other);
            other.extend_from_slice(tail);
            assert_eq!(WasApproved::from_bytes(&other), None);
        }
        assert_eq!(WasApproved::from_bytes(b"asya-connect-powers-v3"), None);
        assert_eq!(WasApproved::from_bytes(b""), None);
    }

    proptest! {
        /// What is kept says what was approved, for connections of every kind with jump hosts.
        #[test]
        fn what_was_approved_is_read_as_it_was(
            mut target in crate::strategies::connection(),
            other in crate::strategies::connection(),
            hop in crate::strategies::connection(),
            goes_through in any::<bool>(),
        ) {
            let hop = Connection { jump: OrFolder::Folder, ..hop };
            if goes_through && hop.id != target.id {
                target.jump = OrFolder::some(hop.id);
            }
            let held = SourceConnections::from_iter([hop.effective(&[])]);
            let index = ConnectionIndex::new([(source(), held)]);
            let powers = target.effective(&[]).powers(source(), &index);
            let before = WasApproved::from_bytes(&powers.to_bytes()).unwrap();
            prop_assert!(powers.changes_since(&before).is_empty());
            prop_assert_eq!(before.digest(), powers.digest());
            match &before {
                WasApproved::Nothing => prop_assert!(powers.is_empty()),
                WasApproved::Powers(read) => prop_assert_eq!(read.to_bytes(), powers.to_bytes()),
            }
            // Nothing is different exactly when the digest is the same.
            let others = other.effective(&[]).powers(source(), &index);
            prop_assert_eq!(
                others.changes_since(&before).is_empty(),
                others.digest() == powers.digest()
            );
        }

        #[test]
        fn nothing_read_makes_it_stop(mut bytes in vec(any::<u8>(), 0..200), ours in any::<bool>()) {
            if ours {
                bytes.splice(0..0, DOMAIN.iter().copied());
            }
            if let Some(WasApproved::Powers(powers)) = WasApproved::from_bytes(&bytes) {
                prop_assert_eq!(powers.to_bytes(), bytes);
            }
        }
    }
}
