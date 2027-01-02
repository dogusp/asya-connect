//! What saving a connection in Asya Connect's own editor allows: what the user typed there, and
//! nothing else ([`TypedChange`]).
//!
//! Nobody should be asked about their own typing. But the editor also shows what came from
//! elsewhere: what the connection's file had already, and what its folders give it
//! ([`crate::Effective`]). None of that is typed, and a file in a shared source may have been
//! written by an attacker, so saving must never approve it:
//!
//! - **What was there counts only when it was approved.** When the connection had powers this
//!   computer has no approval for, or had lost some that were approved ([`Powers::approved_by`]),
//!   saving another field approves nothing.
//! - **What a folder gives is not typed.** A jump host, a key file or a user name from a folder is
//!   approved by saving only when it was approved before, as it is. A new connection never had an
//!   approval, so its folder's jump host is asked about when it is opened.
//! - **Both are as they were at the moment of saving**: the connection's file as it was when it was
//!   written over, and the folders' files as they were then. A folder somebody changed while the
//!   editor was open is so seen as changed by somebody, not by the user.
//!
//! The last rule is why this is a type and not a function of two connections: a `TypedChange` comes
//! from the save itself (`Source::create_typed_connection` and `Source::save_typed_connection` in
//! `crates/sources`), has one set of folders for before and after, and a new connection is another
//! thing than one whose earlier file is not known. An import, a copy, a move and a restored item
//! are saved by other calls, which give none.
//!
//! **A folder's defaults** ([`TypedFolder`]) reach connections the user did not look at, which somebody
//! else may have written. So typing them approves less: a connection whose powers were approved, and
//! are different only by what was typed, stays approved. One that gets its first power by it asks when
//! it is opened (DESIGN, "4 connections will ask before they use your computer"): its host was never
//! approved for anything. In the connection's own editor the first power a user types is approved
//! together with the host that was in the file already: there the user has that host before their eyes,
//! in the same window, while the page of a folder shows none of the hosts it reaches.
//!
//! A credential typed for a folder goes to every host below it, and so is allowed for none of them: each
//! is asked about at its first connect.
//!
//! **A credential is allowed with what its name leads to** ([`AllowedCredential`]), so whoever asks
//! [`TypedChange::allowed`] says that too. While the vault is locked nobody knows it: then nothing is
//! allowed by saving, and the first connect asks. One that is allowed because it was allowed somewhere
//! else says so ([`ChosenCredential::went_on_from`]), as the user may have taken that back by the time
//! it is kept.
//!
//! **Saved first, allowed after.** The save is on the disk when its `TypedChange` exists, and what it
//! allowed is written into local state by a second step. A crash between the two leaves a connection
//! that asks. The other way round would leave something allowed that no file says.

use crate::connection::{Connection, RdpGateway, Settings};
use crate::effective::{Effective, FolderAbove, Found, Origin, SignIn};
use crate::folder::Folder;
use crate::id::SourceId;
use crate::jump::ConnectionIndex;
use crate::powers::{
    CredentialSend, CredentialService, Powers, SentCredential, Standing, VaultSigner,
};
use crate::secret_place::{AllowedCredential, Permission};

/// A connection saved in the editor, with what its file and its folders said at that moment (the
/// module's documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct TypedChange {
    before: Before,
    after: Connection,
    /// The folders above it, the nearest first; `None` for one whose file could not be used.
    folders: Vec<Option<Folder>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Before {
    /// There was none.
    New,
    /// What the file said.
    Was(Box<Connection>),
    /// There was a file, and what it said is not known.
    Unknown,
}

/// What saving allowed, for local state to keep.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[must_use]
pub struct AllowedBySaving {
    /// The connection's powers are approved: keep these in place of the ones it had. They may be
    /// none, after the user removed the last. `None`: the approval it has, if any, stays as it is.
    pub powers: Option<Powers>,
    /// The credentials and the Vault roles the user chose for these services, hosts and ports.
    pub credentials: Vec<ChosenCredential>,
}

/// A credential that saving allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenCredential {
    /// What is allowed.
    pub allow: AllowedCredential,
    /// The permission it goes on from, when the user did not type the name but took it to another host
    /// or service. It is allowed only while this one is. `None` for a name that was typed.
    pub went_on_from: Option<AllowedCredential>,
}

impl TypedChange {
    /// A connection made in the editor. `folders` are those above it, the nearest first, read at
    /// the moment of saving; `None` stands for one whose file could not be used, and one without a
    /// file is left out.
    pub fn made(after: Connection, folders: Vec<Option<Folder>>) -> Self {
        Self {
            before: Before::New,
            after,
            folders,
        }
    }

    /// A connection edited there. `before` is what the file said that was written over, or `None`
    /// when it could not be read as a connection: then saving allows nothing. `folders` is as in
    /// [`TypedChange::made`].
    pub fn edited(
        before: Option<Connection>,
        after: Connection,
        folders: Vec<Option<Folder>>,
    ) -> Self {
        Self {
            before: before.map_or(Before::Unknown, |before| Before::Was(Box::new(before))),
            after,
            folders,
        }
    }

    /// What saving this connection of `source` allowed. `index` holds the connections of every open
    /// source, `standing` is what this computer knows of the connection's approval, whatever it was
    /// given for, and `signer` is the Vault the user has set up for SSH certificates, if any. `lookup`
    /// and `allowed` are as in [`crate::ConnectApprovals::missing`]; what is not known is not allowed by
    /// saving.
    ///
    /// A role typed while no Vault is set up is not allowed by it, as nobody can say whose role it
    /// is: it is asked about at the first connect.
    ///
    /// # Errors
    /// What `lookup` or `allowed` could not find out: then nothing was allowed by saving.
    pub fn allowed<E>(
        &self,
        source: SourceId,
        index: &ConnectionIndex<'_>,
        standing: Standing,
        signer: Option<&VaultSigner>,
        lookup: impl Fn(&SentCredential) -> Result<Permission, E>,
        allowed: impl Fn(&AllowedCredential) -> Result<bool, E>,
    ) -> Result<AllowedBySaving, E> {
        let above: Vec<FolderAbove<'_>> = self
            .folders
            .iter()
            .map(|folder| {
                folder
                    .as_ref()
                    .map_or(FolderAbove::NotRead, FolderAbove::Read)
            })
            .collect();
        let before = match &self.before {
            Before::New => None,
            Before::Was(before) => Some(before.effective(&above)),
            Before::Unknown => return Ok(AllowedBySaving::default()),
        };
        let after = self.after.effective(&above);
        let powers = after.powers(source, index);
        let typed = match &before {
            None => standing == Standing::Never && inherits_nothing(&after),
            Some(before) => {
                let had = before.powers(source, index);
                had.approved_by(standing) && inherits_only_approved(before, &had, &after)
            }
        };
        let mut credentials = Vec::new();
        let sent_before = match &before {
            Some(before) => before.credentials(source, signer).unwrap_or_default(),
            None => Vec::new(),
        };
        for send in after.credentials(source, signer).unwrap_or_default() {
            let went_on_from = |had: &SentCredential| -> Result<Option<AllowedCredential>, E> {
                match lookup(had)? {
                    Permission::Needed(had) => Ok(allowed(&had)?.then_some(had)),
                    Permission::NotNeeded | Permission::NotKnown(_) => Ok(None),
                }
            };
            let went_on_from =
                match chosen(before.as_ref(), &sent_before, &after, &send, went_on_from)? {
                    Chosen::No => continue,
                    Chosen::Typed => None,
                    Chosen::WentOn(had) => Some(had),
                };
            if let Permission::Needed(allow) = lookup(&send.sent)? {
                credentials.push(ChosenCredential {
                    allow,
                    went_on_from,
                });
            }
        }
        Ok(AllowedBySaving {
            powers: (typed && !powers.approved_by(standing)).then_some(powers),
            credentials,
        })
    }
}

/// A folder whose `folder.toml` was saved in Asya Connect's own editor, with what the file said before
/// (the module's documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct TypedFolder {
    before: Option<Folder>,
    after: Folder,
}

/// What a typed folder does to one connection below it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum ByFolder {
    /// Whether it asks when it is opened is as it was.
    Same,
    /// Its powers were approved and what changed was typed: keep these in place of the ones it had.
    Approved(Box<Powers>),
    /// It was good to open, or asked for other powers, and now asks for these.
    Asks,
}

impl TypedFolder {
    /// `before` is what the folder's file said that was written over; `None` when it had none.
    pub fn edited(before: Option<Folder>, after: Folder) -> Self {
        Self { before, after }
    }

    /// What the file said; `None` when there was none.
    pub fn before(&self) -> Option<&Folder> {
        self.before.as_ref()
    }

    /// What was typed.
    pub fn after(&self) -> &Folder {
        &self.after
    }

    /// What it does to a connection of `source` below the folder. `before` and `after` are the
    /// connection with [`TypedFolder::before`] and [`TypedFolder::after`] themselves in the folder's
    /// place, and everything else the same: what a copy of them gives counts as another folder's, and
    /// asks. `index` and `standing` are as in [`TypedChange::allowed`].
    pub fn on(
        &self,
        before: &Effective<'_>,
        after: &Effective<'_>,
        source: SourceId,
        index: &ConnectionIndex<'_>,
        standing: Standing,
    ) -> ByFolder {
        let (had, has) = (before.powers(source, index), after.powers(source, index));
        if had.digest() == has.digest() || has.approved_by(standing) {
            return ByFolder::Same;
        }
        // Without powers there was nothing to approve: neither its host nor its user name was.
        let was_approved = !had.is_empty() && had.approved_by(standing);
        if was_approved && gets_only_typed(&self.after, before, after) {
            ByFolder::Approved(Box::new(has))
        } else {
            ByFolder::Asks
        }
    }
}

/// Whether every power and user name a folder gives `after` is given by `typed`, or was given
/// before: a value taken out of the typed folder may let another one's through. The folder is known by
/// being the same value, not by its id, which whoever writes a folder above it can copy.
fn gets_only_typed(typed: &Folder, before: &Effective<'_>, after: &Effective<'_>) -> bool {
    let elsewhere = |from: Origin<'_>| match from {
        Origin::Folder(folder) => !std::ptr::eq(folder, typed),
        Origin::NotRead => true,
        Origin::Connection | Origin::Nobody => false,
    };
    let (user, sign_in, jump) = (after.user(), after.sign_in(), after.jump());
    jump.from != Origin::NotRead
        && (!elsewhere(user.from) || user.value == before.user().value)
        && (!elsewhere(sign_in.from)
            || !is_key_file(&sign_in)
            || sign_in.value == before.sign_in().value)
        && (!elsewhere(jump.from) || jump.value == before.jump().value)
}

/// Whether `found` is given by a folder, or might be by one that could not be read.
fn is_inherited<T>(found: &Found<'_, T>) -> bool {
    matches!(found.from, Origin::Folder(_) | Origin::NotRead)
}

/// The key file it signs in with, which is the power in a sign-in.
fn is_key_file(sign_in: &Found<'_, SignIn<'_>>) -> bool {
    matches!(sign_in.value, SignIn::KeyFile(_))
}

/// Whether no folder gives `after` a power, or the user name its powers go to.
fn inherits_nothing(after: &Effective<'_>) -> bool {
    let (user, sign_in, jump) = (after.user(), after.sign_in(), after.jump());
    !(is_inherited(&user) && user.value.is_some())
        && !(is_inherited(&sign_in) && is_key_file(&sign_in))
        && !(is_inherited(&jump) && (jump.value.is_some() || jump.from == Origin::NotRead))
}

/// Whether everything a folder gives `after` is what `before` had, whose powers `had` are approved.
fn inherits_only_approved(before: &Effective<'_>, had: &Powers, after: &Effective<'_>) -> bool {
    if inherits_nothing(after) {
        return true;
    }
    // Without powers there was nothing to approve, so the user name was not approved either.
    if had.is_empty() || after.jump().from == Origin::NotRead {
        return false;
    }
    let (user, sign_in, jump) = (after.user(), after.sign_in(), after.jump());
    (!is_inherited(&user) || user.value == before.user().value)
        && (!is_inherited(&sign_in)
            || !is_key_file(&sign_in)
            || sign_in.value == before.sign_in().value)
        && (!is_inherited(&jump) || jump.value == before.jump().value)
}

/// Whether the user chose a credential for where it goes.
enum Chosen {
    No,
    /// They typed its name, or where it goes, with nothing there before.
    Typed,
    /// It was named already, and this was allowed: they took it elsewhere.
    WentOn(AllowedCredential),
}

/// Whether the user chose the credential of `send`, one that `after` sends, for where it goes.
/// `sent_before` is what `before` sent, and `allowed` gives the permission of one of those, if it has
/// one.
fn chosen<E>(
    before: Option<&Effective<'_>>,
    sent_before: &[CredentialSend<'_>],
    after: &Effective<'_>,
    send: &CredentialSend<'_>,
    allowed: impl Fn(&SentCredential) -> Result<Option<AllowedCredential>, E>,
) -> Result<Chosen, E> {
    if send.from != Origin::Connection {
        return Ok(Chosen::No);
    }
    let Some(before) = before else {
        return Ok(Chosen::Typed);
    };
    // It was named already, by whoever wrote the file: the user only changed where it goes, the
    // protocol, or something else. That it may be sent is what they said of it before, if they did.
    let mut named = false;
    for had in sent_before {
        if had.from == Origin::Connection && had.sent.credential == send.sent.credential {
            if let Some(had) = allowed(&had.sent)? {
                return Ok(Chosen::WentOn(had));
            }
            named = true;
        }
    }
    // A gateway gets the connection's credential without a word. One that was there already was not
    // typed with it.
    let to_gateway = send.sent.service == CredentialService::RdpGateway;
    if named || (to_gateway && gateway(before) == gateway(after)) {
        return Ok(Chosen::No);
    }
    Ok(Chosen::Typed)
}

fn gateway<'a>(connection: &Effective<'a>) -> Option<&'a RdpGateway> {
    match &connection.saved().settings {
        Settings::Rdp(rdp) => rdp.gateway.as_ref(),
        Settings::Ssh(_) | Settings::Vnc(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;
    use crate::connection::{Protocol, SshSettings, SshSignIn};
    use crate::effective::{FolderDefaults, OrFolder};
    use crate::host::Host;
    use crate::id::ConnectionId;
    use crate::powers::{PowersDigest, UsedCredential};
    use crate::secret_place::{CredentialKind, NotReady, SecretPlace};
    use crate::text::{
        CredentialName, KeyPath, Name, ProxyCommand, UserName, VaultAddress, VaultMount, VaultRole,
    };

    fn source() -> SourceId {
        SourceId::parse("0193b2c4-0000-7000-8000-000000000001").unwrap()
    }

    fn connection(protocol: Protocol) -> Connection {
        Connection::new(
            Name::new("web-01").unwrap(),
            Host::parse("web-01.example.org").unwrap(),
            protocol,
        )
    }

    fn ssh_mut(c: &mut Connection) -> &mut SshSettings {
        match &mut c.settings {
            Settings::Ssh(ssh) => ssh,
            _ => unreachable!(),
        }
    }

    fn with_command(c: &Connection) -> Connection {
        let mut c = c.clone();
        ssh_mut(&mut c).proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
        c
    }

    fn with_agent(c: &Connection) -> Connection {
        let mut c = c.clone();
        ssh_mut(&mut c).forward_agent = true;
        c
    }

    fn user(name: &str) -> OrFolder<Option<UserName>> {
        OrFolder::some(UserName::new(name).unwrap())
    }

    fn key_file(path: &str) -> OrFolder<SshSignIn> {
        OrFolder::Own(SshSignIn::KeyFile(KeyPath::new(path).unwrap()))
    }

    fn credential(name: &str) -> CredentialName {
        CredentialName::new(name).unwrap()
    }

    fn folder(defaults: FolderDefaults) -> Option<Folder> {
        Some(Folder {
            defaults,
            ..Folder::new(Name::new("Production").unwrap())
        })
    }

    fn digest(c: &Connection, folders: &[Option<Folder>]) -> PowersDigest {
        let above: Vec<_> = folders
            .iter()
            .map(|f| f.as_ref().map_or(FolderAbove::NotRead, FolderAbove::Read))
            .collect();
        c.effective(&above)
            .powers(source(), &ConnectionIndex::default())
            .digest()
    }

    /// What saving approved, when `approved` was before and nothing was withdrawn.
    fn powers(change: &TypedChange, approved: Option<PowersDigest>) -> Option<PowersDigest> {
        powers_after(change, approved.map_or(Standing::Never, Standing::Approved))
    }

    fn powers_after(change: &TypedChange, standing: Standing) -> Option<PowersDigest> {
        change
            .allowed(
                source(),
                &ConnectionIndex::default(),
                standing,
                None,
                lookup,
                |_| Ok(false),
            )
            .unwrap()
            .powers
            .map(|powers| powers.digest())
    }

    /// Every name leads to an entry of the vault.
    fn lookup(sent: &SentCredential) -> Result<Permission, Infallible> {
        Ok(Permission::Needed(known(sent)))
    }

    fn known(sent: &SentCredential) -> AllowedCredential {
        let kind = CredentialKind::Password;
        let secret = SecretPlace::Own {
            entry: [7; 16],
            kind,
        };
        AllowedCredential::new(sent.clone(), Some(secret)).unwrap()
    }

    fn edited(before: &Connection, after: &Connection, folders: &[Option<Folder>]) -> TypedChange {
        TypedChange::edited(Some(before.clone()), after.clone(), folders.to_vec())
    }

    #[test]
    fn what_was_typed_is_approved_and_nothing_that_came_along() {
        let plain = connection(Protocol::Ssh);
        let agent = with_agent(&plain);
        let both = with_command(&agent);
        let of = |c: &Connection| digest(c, &[]);
        let made = TypedChange::made(both.clone(), Vec::new());
        assert_eq!(powers(&made, None), Some(of(&both)), "made in the editor");
        assert_eq!(powers(&edited(&plain, &both, &[]), None), Some(of(&both)));
        let more = edited(&agent, &both, &[]);
        assert_eq!(powers(&more, Some(of(&agent))), Some(of(&both)));
        // The agent forwarding was there, and nobody had allowed it.
        assert_eq!(powers(&more, None), None);
        assert_eq!(powers(&edited(&agent, &agent, &[]), None), None);
        // An approval for something else is none.
        assert_eq!(powers(&more, Some(of(&with_command(&plain)))), None);
        // Nothing to keep: without powers, or already approved.
        let nothing = TypedChange::made(plain.clone(), Vec::new());
        assert_eq!(powers(&nothing, None), None);
        let same = edited(&agent, &agent, &[]);
        assert_eq!(powers(&same, Some(of(&agent))), None);
    }

    #[test]
    fn removing_the_last_power_in_the_editor_is_approved_and_losing_it_elsewhere_is_not() {
        let plain = connection(Protocol::Ssh);
        let command = with_command(&plain);
        let approved = Some(digest(&command, &[]));
        // The user took it out: kept as the approval of no powers.
        let removed = edited(&command, &plain, &[]);
        assert_eq!(powers(&removed, approved), Some(digest(&plain, &[])));
        // Somebody else took it out, and the user saves another field.
        let mut renamed = plain.clone();
        renamed.name = Name::new("renamed").unwrap();
        assert_eq!(powers(&edited(&plain, &renamed, &[]), approved), None);
        assert_eq!(
            powers(&edited(&plain, &with_agent(&plain), &[]), approved),
            None
        );
    }

    #[test]
    fn a_new_connection_does_not_approve_what_its_folder_gives() {
        let jump = OrFolder::some(ConnectionId::generate());
        let gives = [
            FolderDefaults {
                jump,
                ..FolderDefaults::default()
            },
            FolderDefaults {
                sign_in: key_file("~/.ssh/team"),
                ..FolderDefaults::default()
            },
            FolderDefaults {
                user: user("deploy"),
                ..FolderDefaults::default()
            },
        ];
        // What the user typed beside it is not approved alone: one approval is for all of it.
        let typed = with_agent(&connection(Protocol::Ssh));
        for defaults in gives {
            let change = TypedChange::made(typed.clone(), vec![folder(defaults.clone())]);
            assert_eq!(powers(&change, None), None, "{defaults:?}");
        }
        let unread = TypedChange::made(typed.clone(), vec![None]);
        assert_eq!(powers(&unread, None), None);

        // Said by the user instead of left to the folder, it is typed.
        let mut own = typed;
        own.jump = jump;
        own.user = user("deploy");
        ssh_mut(&mut own).sign_in = key_file("~/.ssh/team");
        let folders = [folder(FolderDefaults {
            jump: OrFolder::some(ConnectionId::generate()),
            sign_in: key_file("~/.ssh/other"),
            user: user("root"),
        })];
        let change = TypedChange::made(own.clone(), folders.to_vec());
        assert_eq!(powers(&change, None), Some(digest(&own, &folders)));
    }

    #[test]
    fn a_folder_that_changed_while_the_editor_was_open_is_not_approved_by_saving() {
        let jump = |id| {
            [folder(FolderDefaults {
                jump: OrFolder::some(id),
                ..FolderDefaults::default()
            })]
        };
        let (bastion, other) = (ConnectionId::generate(), ConnectionId::generate());
        let before = connection(Protocol::Ssh);
        let after = with_agent(&before);
        let (then, now) = (jump(bastion), jump(other));
        let approved = Some(digest(&before, &then));
        // As it was when it was approved: only the typing is new.
        assert_eq!(
            powers(&edited(&before, &after, &then), approved),
            Some(digest(&after, &then))
        );
        // Another jump host, none any more, and a file that cannot be read.
        assert_eq!(powers(&edited(&before, &after, &now), approved), None);
        assert_eq!(powers(&edited(&before, &after, &[]), approved), None);
        assert_eq!(powers(&edited(&before, &after, &[None]), approved), None);
    }

    #[test]
    fn leaving_a_value_to_the_folder_does_not_approve_the_folder_s() {
        let folders = [folder(FolderDefaults {
            jump: OrFolder::some(ConnectionId::generate()),
            ..FolderDefaults::default()
        })];
        let mut own = with_agent(&connection(Protocol::Ssh));
        own.jump = OrFolder::some(ConnectionId::generate());
        let mut left = own.clone();
        left.jump = OrFolder::Folder;
        let approved = Some(digest(&own, &folders));
        assert_eq!(powers(&edited(&own, &left, &folders), approved), None);
        // And the user name of a folder is not approved with the first power.
        let folders = [folder(FolderDefaults {
            user: user("root"),
            ..FolderDefaults::default()
        })];
        let plain = connection(Protocol::Ssh);
        let change = edited(&plain, &with_agent(&plain), &folders);
        assert_eq!(powers(&change, None), None);
    }

    #[test]
    fn nothing_is_allowed_over_a_file_that_could_not_be_read() {
        let mut after = with_command(&connection(Protocol::Ssh));
        ssh_mut(&mut after).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let change = TypedChange::edited(None, after, Vec::new());
        let allowed = change
            .allowed(
                source(),
                &ConnectionIndex::default(),
                Standing::Never,
                None,
                lookup,
                |_| Ok(true),
            )
            .unwrap();
        assert_eq!(allowed, AllowedBySaving::default());
    }

    /// The names and services of the credentials saving allowed; `already` are allowed before.
    fn chosen_with(
        change: &TypedChange,
        already: &[SentCredential],
        signer: Option<&VaultSigner>,
    ) -> Vec<(String, CredentialService)> {
        change
            .allowed(
                source(),
                &ConnectionIndex::default(),
                Standing::Never,
                signer,
                lookup,
                |had| Ok(already.contains(had.sent())),
            )
            .unwrap()
            .credentials
            .iter()
            .map(|chosen| {
                // What it goes on from is one that was allowed.
                let from = chosen.went_on_from.as_ref();
                assert!(from.is_none_or(|from| already.contains(from.sent())));
                let sent = chosen.allow.sent();
                match &sent.credential {
                    UsedCredential::Named(name) => (name.as_str().to_owned(), sent.service),
                    UsedCredential::Certificate(certificate) => {
                        (format!("role {}", certificate.role.as_str()), sent.service)
                    }
                }
            })
            .collect()
    }

    fn chosen(
        change: &TypedChange,
        already: &[SentCredential],
    ) -> Vec<(String, CredentialService)> {
        chosen_with(change, already, None)
    }

    fn first_sent(c: &Connection, signer: Option<&VaultSigner>) -> SentCredential {
        let mut sends = c.effective(&[]).credentials(source(), signer).unwrap();
        sends.remove(0).sent
    }

    #[test]
    fn a_role_chosen_in_the_editor_is_allowed_and_one_that_was_there_is_not() {
        let signer = VaultSigner {
            server: VaultAddress::new("https://vault.example.org:8200").unwrap(),
            namespace: None,
            mount: VaultMount::new("ssh").unwrap(),
        };
        let vault = Some(&signer);
        let role = |role: &str| {
            OrFolder::Own(SshSignIn::VaultCertificate {
                role: VaultRole::new(role).unwrap(),
            })
        };
        let of = |role: &str| vec![(format!("role {role}"), CredentialService::Ssh)];
        let asks = connection(Protocol::Ssh);
        let mut ops = asks.clone();
        ssh_mut(&mut ops).sign_in = role("ops");
        let made = TypedChange::made(ops.clone(), Vec::new());
        assert_eq!(chosen_with(&made, &[], vault), of("ops"));
        assert_eq!(
            chosen_with(&edited(&asks, &ops, &[]), &[], vault),
            of("ops")
        );
        // Nobody is set up to sign: whose role it would be is not known.
        assert!(chosen_with(&made, &[], None).is_empty());
        // The file had it, and the user typed something else.
        let change = edited(&ops, &with_agent(&ops), &[]);
        assert!(chosen_with(&change, &[], vault).is_empty());
        assert_eq!(
            chosen_with(&change, &[first_sent(&ops, vault)], vault),
            of("ops")
        );
        // Another role in place of it is typed.
        let mut admin = ops.clone();
        ssh_mut(&mut admin).sign_in = role("admin");
        let change = edited(&ops, &admin, &[]);
        assert_eq!(chosen_with(&change, &[], vault), of("admin"));
        // So is a credential in place of a role nobody can sign.
        let mut team = ops.clone();
        ssh_mut(&mut team).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let named = vec![("team".to_owned(), CredentialService::Ssh)];
        assert_eq!(chosen(&edited(&ops, &team, &[]), &[]), named);
        // The folder's is not chosen by making a connection in it.
        let folders = vec![folder(FolderDefaults {
            sign_in: role("ops"),
            ..FolderDefaults::default()
        })];
        assert!(chosen_with(&TypedChange::made(asks, folders), &[], vault).is_empty());
    }

    #[test]
    fn a_credential_chosen_in_the_editor_is_allowed_and_one_that_was_there_is_not() {
        let sign_in = |name: &str| OrFolder::Own(SshSignIn::Credential(credential(name)));
        let ssh = |name: &str| vec![(name.to_owned(), CredentialService::Ssh)];
        let asks = connection(Protocol::Ssh);
        let mut team = asks.clone();
        ssh_mut(&mut team).sign_in = sign_in("team");
        let made = TypedChange::made(team.clone(), Vec::new());
        assert_eq!(chosen(&made, &[]), ssh("team"));
        assert_eq!(chosen(&edited(&asks, &team, &[]), &[]), ssh("team"));
        // Another host for a credential the file named: only when it was allowed where it went.
        let mut elsewhere = team.clone();
        elsewhere.host = Host::parse("other.example.org").unwrap();
        let change = edited(&team, &elsewhere, &[]);
        assert!(chosen(&change, &[]).is_empty());
        let sent = first_sent(&team, None);
        assert_eq!(chosen(&change, &[sent]), ssh("team"));
        // The folder's is not chosen by making a connection in it.
        let folders = vec![folder(FolderDefaults {
            sign_in: sign_in("team"),
            ..FolderDefaults::default()
        })];
        assert!(chosen(&TypedChange::made(asks, folders), &[]).is_empty());
    }

    #[test]
    fn a_gateway_that_was_there_does_not_get_the_credential_typed_for_the_server() {
        let gateway = |host: &str| {
            Some(RdpGateway {
                host: Host::parse(host).unwrap(),
                port: None,
                credential: None,
            })
        };
        let with = |name: Option<&str>, gateway: Option<RdpGateway>| {
            let mut c = connection(Protocol::Rdp);
            if let Settings::Rdp(rdp) = &mut c.settings {
                rdp.credential = OrFolder::Own(name.map(credential));
                rdp.gateway = gateway;
            }
            c
        };
        let rdp = ("office".to_owned(), CredentialService::Rdp);
        let to_gateway = ("office".to_owned(), CredentialService::RdpGateway);
        let before = with(None, gateway("gw.example.org"));
        let after = with(Some("office"), gateway("gw.example.org"));
        assert_eq!(chosen(&edited(&before, &after, &[]), &[]), [rdp.clone()]);
        let after = with(Some("office"), gateway("gw2.example.org"));
        assert_eq!(
            chosen(&edited(&before, &after, &[]), &[]),
            [to_gateway, rdp]
        );
    }

    /// Somebody put a credential into an RDP connection, and the user changes the connection's kind, or
    /// gives it a gateway: the name was not typed by them.
    #[test]
    fn a_credential_that_was_there_is_not_chosen_for_another_service() {
        let mut planted = connection(Protocol::Rdp);
        if let Settings::Rdp(rdp) = &mut planted.settings {
            rdp.credential = OrFolder::Own(Some(credential("bank")));
        }
        let mut ssh = planted.clone();
        ssh.settings = Protocol::Ssh.default_settings();
        ssh_mut(&mut ssh).sign_in = OrFolder::Own(SshSignIn::Credential(credential("bank")));
        let mut through = planted.clone();
        if let Settings::Rdp(rdp) = &mut through.settings {
            rdp.gateway = Some(RdpGateway {
                host: Host::parse("gw.example.org").unwrap(),
                port: None,
                credential: None,
            });
        }
        let mut named = through.clone();
        if let Settings::Rdp(rdp) = &mut named.settings {
            rdp.gateway.as_mut().unwrap().credential = Some(credential("bank"));
        }
        let was = first_sent(&planted, None);
        for after in [&ssh, &through, &named] {
            let change = edited(&planted, after, &[]);
            assert!(chosen(&change, &[]).is_empty());
            // Allowed where it was, it is the user's own choice where they take it.
            let sends = after.effective(&[]).credentials(source(), None).unwrap();
            assert_eq!(chosen(&change, &[was.clone()]).len(), sends.len());
        }
        // Another name is typed.
        ssh_mut(&mut ssh).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let team = [("team".to_owned(), CredentialService::Ssh)];
        assert_eq!(chosen(&edited(&planted, &ssh, &[]), &[]), team);
    }

    #[test]
    fn a_credential_whose_secret_is_not_known_is_not_allowed_by_saving() {
        let mut team = connection(Protocol::Ssh);
        ssh_mut(&mut team).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        for permission in [
            Permission::NotKnown(NotReady::Locked),
            Permission::NotNeeded,
        ] {
            let allowed = TypedChange::made(with_agent(&team), Vec::new())
                .allowed(
                    source(),
                    &ConnectionIndex::default(),
                    Standing::Never,
                    None,
                    |_| Ok::<_, Infallible>(permission.clone()),
                    |_| Ok(true),
                )
                .unwrap();
            assert!(allowed.credentials.is_empty());
            assert!(
                allowed.powers.is_some(),
                "the vault has nothing to do with it"
            );
        }
    }

    /// The name was there, and the user only took it to another host: what is allowed says which
    /// permission it rests on. A name that was typed rests on none.
    #[test]
    fn a_credential_taken_elsewhere_names_the_permission_it_goes_on_from() {
        let mut team = connection(Protocol::Ssh);
        ssh_mut(&mut team).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let mut elsewhere = team.clone();
        elsewhere.host = Host::parse("other.example.org").unwrap();
        let credentials = |change: TypedChange, allowed: bool| {
            change
                .allowed(
                    source(),
                    &ConnectionIndex::default(),
                    Standing::Never,
                    None,
                    lookup,
                    |_| Ok(allowed),
                )
                .unwrap()
                .credentials
        };
        let was = known(&first_sent(&team, None));
        let now = known(&first_sent(&elsewhere, None));
        let went_on = credentials(edited(&team, &elsewhere, &[]), true);
        assert_eq!(
            went_on,
            [ChosenCredential {
                allow: now,
                went_on_from: Some(was.clone()),
            }]
        );
        assert!(credentials(edited(&team, &elsewhere, &[]), false).is_empty());
        let typed = credentials(TypedChange::made(team, Vec::new()), true);
        assert_eq!(
            typed,
            [ChosenCredential {
                allow: was,
                went_on_from: None,
            }]
        );
    }

    #[test]
    fn after_a_withdraw_nothing_is_approved_by_what_was_there() {
        let plain = connection(Protocol::Ssh);
        // Nor is a connection of the same id that is made anew.
        let made = TypedChange::made(with_agent(&plain), Vec::new());
        assert_eq!(powers_after(&made, Standing::Withdrawn), None);
        for (before, after) in [
            (&plain, with_agent(&plain)),
            (&with_agent(&plain), plain.clone()),
        ] {
            let change = edited(before, &after, &[]);
            assert_eq!(powers_after(&change, Standing::Withdrawn), None);
        }
    }

    /// What the typed folder `after`, in place of `before`, does to `c`, with `above` over it.
    fn by_folder(
        c: &Connection,
        (before, after): (&Option<Folder>, &Folder),
        above: &[Option<Folder>],
        approved: bool,
    ) -> ByFolder {
        let change = TypedFolder::edited(before.clone(), after.clone());
        fn read<'a>(own: Option<&'a Folder>, above: &'a [Option<Folder>]) -> Vec<FolderAbove<'a>> {
            let above = above
                .iter()
                .map(|f| f.as_ref().map_or(FolderAbove::NotRead, FolderAbove::Read));
            own.map(FolderAbove::Read)
                .into_iter()
                .chain(above)
                .collect()
        }
        let then = c.effective(&read(change.before(), above));
        let now = c.effective(&read(Some(change.after()), above));
        let standing = if approved {
            let powers = then.powers(source(), &ConnectionIndex::default());
            Standing::Approved(powers.digest())
        } else {
            Standing::Never
        };
        change.on(&then, &now, source(), &ConnectionIndex::default(), standing)
    }

    #[test]
    fn a_typed_folder_keeps_what_was_approved_and_approves_nothing_else() {
        let plain = connection(Protocol::Ssh);
        let agent = with_agent(&plain);
        let empty = folder(FolderDefaults::default()).unwrap();
        let jumps = Folder {
            defaults: FolderDefaults {
                jump: OrFolder::some(ConnectionId::generate()),
                user: user("deploy"),
                sign_in: key_file("~/.ssh/team"),
            },
            ..empty.clone()
        };
        let before = Some(empty.clone());
        // Approved before: what was typed is approved with it, and taking it out again too.
        for (from, to) in [
            (&before, &jumps),
            (&None, &jumps),
            (&Some(jumps.clone()), &empty),
        ] {
            let ByFolder::Approved(powers) = by_folder(&agent, (from, to), &[], true) else {
                panic!("not approved");
            };
            assert_eq!(powers.digest(), digest(&agent, &[Some(to.clone())]));
            // What was not approved is not by this.
            assert_eq!(by_folder(&agent, (from, to), &[], false), ByFolder::Asks);
        }
        // The first power of a connection nobody looked at.
        assert_eq!(
            by_folder(&plain, (&before, &jumps), &[], false),
            ByFolder::Asks
        );
        assert_eq!(
            by_folder(&plain, (&before, &jumps), &[], true),
            ByFolder::Asks
        );
        // Its name alone changed.
        let mut renamed = jumps.clone();
        renamed.name = Name::new("Live").unwrap();
        let from = Some(jumps.clone());
        for approved in [false, true] {
            assert_eq!(
                by_folder(&agent, (&from, &renamed), &[], approved),
                ByFolder::Same
            );
        }
        // A user name for a connection without powers changes nothing that is asked about.
        let named = Folder {
            defaults: FolderDefaults {
                user: user("deploy"),
                ..FolderDefaults::default()
            },
            ..empty.clone()
        };
        assert_eq!(
            by_folder(&plain, (&before, &named), &[], false),
            ByFolder::Same
        );
    }

    #[test]
    fn what_another_folder_gives_through_a_typed_one_is_not_approved() {
        let agent = with_agent(&connection(Protocol::Ssh));
        let empty = folder(FolderDefaults::default()).unwrap();
        let with_jump = |folder: &Folder| Folder {
            defaults: FolderDefaults {
                jump: OrFolder::some(ConnectionId::generate()),
                ..FolderDefaults::default()
            },
            ..folder.clone()
        };
        let own = Some(with_jump(&empty));
        let over = with_jump(&Folder::new(Name::new("Team").unwrap()));
        // Taking the folder's own jump host out lets the one above it through.
        // Also when that one has the same id: a file above can say any.
        let same_id = Folder {
            id: empty.id,
            ..over.clone()
        };
        for above in [Some(over.clone()), Some(same_id), None] {
            let result = by_folder(&agent, (&own, &empty), &[above], true);
            assert_eq!(result, ByFolder::Asks);
        }
        // What came from there before is as it was, and the typed user name beside it is approved.
        let named = Folder {
            defaults: FolderDefaults {
                user: user("deploy"),
                ..FolderDefaults::default()
            },
            ..empty.clone()
        };
        let result = by_folder(&agent, (&Some(empty), &named), &[Some(over)], true);
        assert!(matches!(result, ByFolder::Approved(_)));
    }

    #[test]
    fn what_cannot_be_found_out_allows_nothing() {
        let mut before = connection(Protocol::Ssh);
        ssh_mut(&mut before).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let after = with_agent(&before);
        let change = edited(&before, &after, &[]);
        let result = |place: Result<Permission, &'static str>, allowed| {
            change.allowed(
                source(),
                &ConnectionIndex::default(),
                Standing::Never,
                None,
                |_| place.clone(),
                |_| allowed,
            )
        };
        let failed = Err("the disk failed");
        let place = Permission::Needed(known(&first_sent(&before, None)));
        assert_eq!(result(Ok(place), Err("the disk failed")), failed);
        assert_eq!(result(Err("the disk failed"), Ok(true)), failed);
    }
}
