//! What a connection takes from the folders it is in, and what it comes to with them (DESIGN
//! `folder-properties.png`): the user name, the way to sign in and the jump host.
//!
//! A connection file says each of the three itself, or leaves it to its folder ([`OrFolder`]).
//! What it leaves is looked up in the folders above it, the nearest first: the first one that
//! says it decides, also when it says "none" ("Ask every time", "No jump host"). When none does,
//! it is as if there were no folders: no user name, asked at every connection, a direct one.
//!
//! Three rules keep a default from doing what nobody meant:
//!
//! - **A jump host does not go through itself.** A default that names the connection itself is
//!   passed over, and the next folder up is asked: the bastion of a folder usually is in it.
//! - **A proxy command is a way of its own.** An SSH connection that has one and names no jump
//!   host takes none from its folder, as OpenSSH uses one or the other.
//! - **A sign-in the protocol does not have is not replaced.** RDP and VNC sign in with a
//!   credential or ask; where the nearest folder that says it says an agent, a key file or a
//!   certificate, they ask. The credential of a folder further up is not sent instead.
//!
//! **A folder whose file could not be read** ([`FolderAbove::NotRead`]) may say any of the three.
//! What was left to it is then not known ([`Origin::NotRead`]): the connection asks who signs in,
//! and it is not opened at all, since it might have to go through a jump host
//! ([`crate::JumpError::FolderNotRead`]).
//!
//! Everything that connects, or says what connecting would do, works on an [`Effective`] and not
//! on a [`Connection`]: the jump hosts ([`crate::ConnectionIndex`]), the powers and their digest
//! ([`Effective::powers`]). A folder file in a shared source changes where connections go as much
//! as their own files do.

use crate::connection::{Connection, Settings, SshSignIn};
use crate::folder::Folder;
use crate::id::{ConnectionId, FolderId};
use crate::text::{CredentialName, KeyPath, UserName, VaultRole};

/// A value a connection or a folder says itself, or leaves to the folder it is in.
///
/// It is not an `Option` on purpose: "nothing said" and "none" are two answers, and only the
/// first takes a folder's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OrFolder<T> {
    /// Not said here: as the folder has it.
    #[default]
    Folder,
    /// Said here, whatever the folder has.
    Own(T),
}

impl<T> OrFolder<T> {
    /// What is said here, if anything is.
    pub fn own(&self) -> Option<&T> {
        match self {
            Self::Folder => None,
            Self::Own(value) => Some(value),
        }
    }
}

impl<T> OrFolder<Option<T>> {
    /// `value`, said here.
    pub fn some(value: T) -> Self {
        Self::Own(Some(value))
    }

    /// `value`, said here when there is one; left to the folder otherwise.
    pub fn from_option(value: Option<T>) -> Self {
        match value {
            Some(value) => Self::some(value),
            None => Self::Folder,
        }
    }

    /// The value said here. `None` both for "none" and for what is left to the folder: for what
    /// is used, see [`Effective`].
    pub fn named(&self) -> Option<&T> {
        self.own().and_then(Option::as_ref)
    }
}

/// What a folder says for the connections in it that don't say otherwise. Each value left to the
/// folder is as in the folder above.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FolderDefaults {
    /// The user to sign in as; `Own(None)` names none.
    pub user: OrFolder<Option<UserName>>,
    /// How to sign in. RDP and VNC connections take a credential and ask otherwise (the module's
    /// documentation).
    pub sign_in: OrFolder<SshSignIn>,
    /// The SSH connection to go through, by its id, looked up from the folder's source;
    /// `Own(None)` is a direct connection.
    pub jump: OrFolder<Option<ConnectionId>>,
}

impl FolderDefaults {
    /// Whether the folder says nothing for its connections.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// One folder above a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderAbove<'a> {
    /// Its file was read.
    Read(&'a Folder),
    /// It has a file that could not be used: what it says is not known. (A folder without a file
    /// says nothing, and is simply left out.)
    NotRead,
}

/// Where a value comes from, for the editor's "deploy, from Production".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin<'a> {
    /// The connection says it itself.
    Connection,
    /// This folder says it.
    Folder(&'a Folder),
    /// Nobody says it: there is no user name, no jump host, and sign-in asks.
    Nobody,
    /// A folder that would have been asked could not be read.
    NotRead,
}

/// A value and where it comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found<'a, T> {
    /// The value.
    pub value: T,
    /// Who says it.
    pub from: Origin<'a>,
}

/// How a connection of any protocol signs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignIn<'a> {
    /// A credential by name.
    Credential(&'a CredentialName),
    /// A certificate signed by HashiCorp Vault / OpenBao for this role (SSH).
    VaultCertificate(&'a VaultRole),
    /// The user's ssh-agent (SSH).
    Agent,
    /// A private key file on this computer (SSH).
    KeyFile(&'a KeyPath),
    /// Asked at every connection.
    Ask,
}

impl<'a> From<&'a SshSignIn> for SignIn<'a> {
    fn from(sign_in: &'a SshSignIn) -> Self {
        match sign_in {
            SshSignIn::Credential(name) => Self::Credential(name),
            SshSignIn::VaultCertificate { role } => Self::VaultCertificate(role),
            SshSignIn::Agent => Self::Agent,
            SshSignIn::KeyFile(path) => Self::KeyFile(path),
            SshSignIn::Ask => Self::Ask,
        }
    }
}

/// A connection with what its folders give it. Made only by [`Connection::effective`], so what it
/// says always is what the rules of the module's documentation come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Effective<'a> {
    saved: &'a Connection,
    user: Found<'a, Option<&'a UserName>>,
    sign_in: Found<'a, SignIn<'a>>,
    jump: Found<'a, Option<ConnectionId>>,
}

impl<'a> Effective<'a> {
    /// The connection as it is saved: for everything a folder has no default for.
    pub fn saved(&self) -> &'a Connection {
        self.saved
    }

    /// The user to sign in as; `None` means asked for (or, for SSH, the local user name).
    pub fn user(&self) -> Found<'a, Option<&'a UserName>> {
        self.user
    }

    /// How it signs in.
    pub fn sign_in(&self) -> Found<'a, SignIn<'a>> {
        self.sign_in
    }

    /// The id of the SSH connection to go through; `None` connects directly, unless it is from
    /// [`Origin::NotRead`]: then the way is not known. [`crate::ConnectionIndex::route`] knows the
    /// difference, and finds the whole way.
    pub fn jump(&self) -> Found<'a, Option<ConnectionId>> {
        self.jump
    }

    /// Whether it takes anything from `folder`: "31 take something from it".
    pub fn takes_from(&self, folder: FolderId) -> bool {
        [self.user.from, self.sign_in.from, self.jump.from]
            .iter()
            .any(|from| matches!(from, Origin::Folder(f) if f.id == folder))
    }
}

/// The value the connection says, or the first one `above` says; `says` gives a folder's answer.
fn find<'a, T>(
    own: Option<T>,
    above: &[FolderAbove<'a>],
    nobody: T,
    says: impl Fn(&'a Folder) -> Option<T>,
) -> Found<'a, T> {
    if let Some(value) = own {
        return Found {
            value,
            from: Origin::Connection,
        };
    }
    for folder in above.iter().copied() {
        match folder {
            FolderAbove::NotRead => {
                return Found {
                    value: nobody,
                    from: Origin::NotRead,
                };
            }
            FolderAbove::Read(folder) => {
                if let Some(value) = says(folder) {
                    return Found {
                        value,
                        from: Origin::Folder(folder),
                    };
                }
            }
        }
    }
    Found {
        value: nobody,
        from: Origin::Nobody,
    }
}

impl Connection {
    /// The connection with what the folders above it give it, the nearest first (the module's
    /// rules). An empty list is a connection at the top of its source, or one that is in no
    /// source yet.
    pub fn effective<'a>(&'a self, above: &[FolderAbove<'a>]) -> Effective<'a> {
        let user = find(
            self.user.own().map(Option::as_ref),
            above,
            None,
            |folder: &'a Folder| folder.defaults.user.own().map(Option::as_ref),
        );
        let credential =
            |name: Option<&'a CredentialName>| name.map_or(SignIn::Ask, SignIn::Credential);
        let own_sign_in = match &self.settings {
            Settings::Ssh(ssh) => ssh.sign_in.own().map(SignIn::from),
            Settings::Rdp(rdp) => rdp.credential.own().map(|c| credential(c.as_ref())),
            Settings::Vnc(vnc) => vnc.credential.own().map(|c| credential(c.as_ref())),
        };
        let is_ssh = matches!(self.settings, Settings::Ssh(_));
        let sign_in = find(own_sign_in, above, SignIn::Ask, |folder: &'a Folder| {
            folder.defaults.sign_in.own().map(|sign_in| match sign_in {
                SshSignIn::Credential(name) => SignIn::Credential(name),
                other if is_ssh => SignIn::from(other),
                _ => SignIn::Ask,
            })
        });
        let has_proxy_command = matches!(
            &self.settings,
            Settings::Ssh(ssh) if ssh.proxy_command.is_some()
        );
        let own_jump = match self.jump {
            OrFolder::Own(jump) => Some(jump),
            OrFolder::Folder if has_proxy_command => Some(None),
            OrFolder::Folder => None,
        };
        let jump = find(own_jump, above, None, |folder: &'a Folder| {
            folder
                .defaults
                .jump
                .own()
                .copied()
                .filter(|jump| *jump != Some(self.id))
        });
        Effective {
            saved: self,
            user,
            sign_in,
            jump,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Protocol;
    use crate::host::Host;
    use crate::text::{Name, ProxyCommand};

    fn connection(protocol: Protocol) -> Connection {
        Connection::new(
            Name::new("web-01").unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            protocol,
        )
    }

    fn folder(name: &str, defaults: FolderDefaults) -> Folder {
        Folder {
            defaults,
            ..Folder::new(Name::new(name).unwrap())
        }
    }

    fn user(name: &str) -> OrFolder<Option<UserName>> {
        OrFolder::some(UserName::new(name).unwrap())
    }

    fn credential(name: &str) -> CredentialName {
        CredentialName::new(name).unwrap()
    }

    #[test]
    fn without_folders_nothing_is_said_for_a_connection() {
        let c = connection(Protocol::Ssh);
        let e = c.effective(&[]);
        assert_eq!((e.user().value, e.user().from), (None, Origin::Nobody));
        assert_eq!(e.sign_in().value, SignIn::Ask);
        assert_eq!(e.jump().value, None);
    }

    #[test]
    fn the_nearest_folder_that_says_it_decides_each_value_apart() {
        let bastion = ConnectionId::generate();
        let team = folder(
            "Team",
            FolderDefaults {
                user: user("ops"),
                sign_in: OrFolder::Own(SshSignIn::Agent),
                jump: OrFolder::some(bastion),
            },
        );
        let production = folder(
            "Production",
            FolderDefaults {
                user: user("deploy"),
                ..FolderDefaults::default()
            },
        );
        let above = [FolderAbove::Read(&production), FolderAbove::Read(&team)];
        let mut c = connection(Protocol::Ssh);
        let e = c.effective(&above);
        assert_eq!(e.user().value.map(UserName::as_str), Some("deploy"));
        assert_eq!(e.user().from, Origin::Folder(&production));
        assert_eq!(e.sign_in().value, SignIn::Agent);
        assert_eq!(e.sign_in().from, Origin::Folder(&team));
        assert_eq!(e.jump().value, Some(bastion));
        assert!(e.takes_from(production.id) && e.takes_from(team.id));

        // What the connection says itself wins, "none" as much as a value.
        c.user = OrFolder::Own(None);
        c.jump = OrFolder::Own(None);
        if let Settings::Ssh(ssh) = &mut c.settings {
            ssh.sign_in = OrFolder::Own(SshSignIn::Ask);
        }
        let e = c.effective(&above);
        assert_eq!((e.user().value, e.user().from), (None, Origin::Connection));
        assert_eq!(e.sign_in().value, SignIn::Ask);
        assert_eq!(
            (e.jump().value, e.jump().from),
            (None, Origin::Connection),
            "a direct connection"
        );
        assert!(!e.takes_from(production.id) && !e.takes_from(team.id));
    }

    #[test]
    fn a_folder_s_none_stops_the_search_too() {
        let team = folder(
            "Team",
            FolderDefaults {
                user: user("ops"),
                sign_in: OrFolder::Own(SshSignIn::Agent),
                jump: OrFolder::some(ConnectionId::generate()),
            },
        );
        let lab = folder(
            "Lab",
            FolderDefaults {
                user: OrFolder::Own(None),
                sign_in: OrFolder::Own(SshSignIn::Ask),
                jump: OrFolder::Own(None),
            },
        );
        let c = connection(Protocol::Ssh);
        let e = c.effective(&[FolderAbove::Read(&lab), FolderAbove::Read(&team)]);
        assert_eq!(
            (e.user().value, e.user().from),
            (None, Origin::Folder(&lab))
        );
        assert_eq!(e.sign_in().value, SignIn::Ask);
        assert_eq!(
            (e.jump().value, e.jump().from),
            (None, Origin::Folder(&lab))
        );
    }

    #[test]
    fn a_jump_host_does_not_go_through_itself() {
        let bastion = connection(Protocol::Ssh);
        let outer = ConnectionId::generate();
        let defaults = |jump| FolderDefaults {
            jump: OrFolder::some(jump),
            ..FolderDefaults::default()
        };
        let production = folder("Production", defaults(bastion.id));
        let team = folder("Team", defaults(outer));
        let e = bastion.effective(&[FolderAbove::Read(&production)]);
        assert_eq!((e.jump().value, e.jump().from), (None, Origin::Nobody));
        // The next folder up is asked, as for anything a folder does not say.
        let e = bastion.effective(&[FolderAbove::Read(&production), FolderAbove::Read(&team)]);
        assert_eq!(e.jump().value, Some(outer));
        // Another connection of the folder takes it.
        let web = connection(Protocol::Ssh);
        let e = web.effective(&[FolderAbove::Read(&production), FolderAbove::Read(&team)]);
        assert_eq!(e.jump().value, Some(bastion.id));
    }

    #[test]
    fn a_proxy_command_takes_no_jump_host_from_the_folder() {
        let bastion = ConnectionId::generate();
        let production = folder(
            "Production",
            FolderDefaults {
                jump: OrFolder::some(bastion),
                ..FolderDefaults::default()
            },
        );
        let mut c = connection(Protocol::Ssh);
        if let Settings::Ssh(ssh) = &mut c.settings {
            ssh.proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
        }
        let e = c.effective(&[FolderAbove::Read(&production)]);
        assert_eq!((e.jump().value, e.jump().from), (None, Origin::Connection));
    }

    #[test]
    fn rdp_and_vnc_take_a_credential_and_ask_for_any_other_sign_in() {
        let team = folder(
            "Team",
            FolderDefaults {
                sign_in: OrFolder::Own(SshSignIn::Credential(credential("team-deploy"))),
                ..FolderDefaults::default()
            },
        );
        let servers = folder(
            "Servers",
            FolderDefaults {
                sign_in: OrFolder::Own(SshSignIn::KeyFile(KeyPath::new("~/.ssh/id").unwrap())),
                ..FolderDefaults::default()
            },
        );
        for protocol in [Protocol::Rdp, Protocol::Vnc] {
            let mut c = connection(protocol);
            let e = c.effective(&[FolderAbove::Read(&team)]);
            let name = credential("team-deploy");
            assert_eq!(e.sign_in().value, SignIn::Credential(&name));
            // The nearer folder replaced the team's credential: it is not sent instead.
            let e = c.effective(&[FolderAbove::Read(&servers), FolderAbove::Read(&team)]);
            assert_eq!(e.sign_in().value, SignIn::Ask);
            assert_eq!(e.sign_in().from, Origin::Folder(&servers));
            let own = OrFolder::some(credential("own"));
            match &mut c.settings {
                Settings::Rdp(rdp) => rdp.credential = own,
                Settings::Vnc(vnc) => vnc.credential = own,
                Settings::Ssh(_) => unreachable!(),
            }
            let name = credential("own");
            let e = c.effective(&[FolderAbove::Read(&team)]);
            assert_eq!(e.sign_in().value, SignIn::Credential(&name));
        }
    }

    #[test]
    fn a_folder_that_could_not_be_read_leaves_the_rest_unknown() {
        let team = folder(
            "Team",
            FolderDefaults {
                user: user("ops"),
                sign_in: OrFolder::Own(SshSignIn::Agent),
                jump: OrFolder::some(ConnectionId::generate()),
            },
        );
        let above = [FolderAbove::NotRead, FolderAbove::Read(&team)];
        let mut c = connection(Protocol::Ssh);
        let e = c.effective(&above);
        assert_eq!((e.user().value, e.user().from), (None, Origin::NotRead));
        assert_eq!(
            (e.sign_in().value, e.sign_in().from),
            (SignIn::Ask, Origin::NotRead)
        );
        assert_eq!((e.jump().value, e.jump().from), (None, Origin::NotRead));
        // What the connection, or a nearer folder, says itself does not need it.
        c.jump = OrFolder::Own(None);
        assert_eq!(c.effective(&above).jump().from, Origin::Connection);
        let near = [FolderAbove::Read(&team), FolderAbove::NotRead];
        c.jump = OrFolder::Folder;
        assert_eq!(c.effective(&near).jump().from, Origin::Folder(&team));
    }

    #[test]
    fn nothing_said_and_none_are_two_answers() {
        let nothing: OrFolder<Option<u8>> = OrFolder::default();
        assert_eq!((nothing.own(), nothing.named()), (None, None));
        let none: OrFolder<Option<u8>> = OrFolder::Own(None);
        assert_eq!((none.own(), none.named()), (Some(&None), None));
        assert_eq!(OrFolder::some(1).named(), Some(&1));
        assert_eq!(OrFolder::from_option(None::<u8>), OrFolder::Folder);
        assert_eq!(OrFolder::from_option(Some(1)), OrFolder::some(1));
    }
}
