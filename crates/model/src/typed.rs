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

use crate::connection::{Connection, RdpGateway, Settings};
use crate::effective::{Effective, FolderAbove, Found, Origin, SignIn};
use crate::folder::Folder;
use crate::id::SourceId;
use crate::jump::ConnectionIndex;
use crate::powers::{
    CredentialSend, CredentialService, Powers, PowersDigest, SentCredential, VaultSigner,
};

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
    /// The connection's powers are approved: keep this digest in place of the one it had. It may be
    /// the one of no powers, after the user removed the last. `None`: the approval it has, if any,
    /// stays as it is.
    pub powers: Option<PowersDigest>,
    /// The credentials and the Vault roles the user chose for these services, hosts and ports.
    pub credentials: Vec<SentCredential>,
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
    /// source, `stored` is the digest of the approval the connection has on this computer, whatever
    /// it was given for, `signer` is the Vault the user has set up for SSH certificates, if any, and
    /// `allowed` says whether a credential is allowed already.
    ///
    /// A role typed while no Vault is set up is not allowed by it, as nobody can say whose role it
    /// is: it is asked about at the first connect.
    ///
    /// # Errors
    /// What `allowed` could not find out: then nothing was allowed by saving.
    pub fn allowed<E>(
        &self,
        source: SourceId,
        index: &ConnectionIndex<'_>,
        stored: Option<&PowersDigest>,
        signer: Option<&VaultSigner>,
        allowed: impl Fn(&SentCredential) -> Result<bool, E>,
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
            None => stored.is_none() && inherits_nothing(&after),
            Some(before) => {
                let had = before.powers(source, index);
                had.approved_by(stored) && inherits_only_approved(before, &had, &after)
            }
        };
        let mut credentials = Vec::new();
        let sent_before = match &before {
            Some(before) => before.credentials(source, signer).unwrap_or_default(),
            None => Vec::new(),
        };
        for send in after.credentials(source, signer).unwrap_or_default() {
            if is_chosen(before.as_ref(), &sent_before, &after, &send, &allowed)? {
                credentials.push(send.sent);
            }
        }
        Ok(AllowedBySaving {
            powers: (typed && !powers.approved_by(stored)).then(|| powers.digest()),
            credentials,
        })
    }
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

/// Whether the user chose the credential of `send`, one that `after` sends, for where it goes.
/// `sent_before` is what `before` sent.
fn is_chosen<E>(
    before: Option<&Effective<'_>>,
    sent_before: &[CredentialSend<'_>],
    after: &Effective<'_>,
    send: &CredentialSend<'_>,
    allowed: impl Fn(&SentCredential) -> Result<bool, E>,
) -> Result<bool, E> {
    if send.from != Origin::Connection {
        return Ok(false);
    }
    let Some(before) = before else {
        return Ok(true);
    };
    let same = sent_before.iter().find(|had| {
        had.from == Origin::Connection
            && had.sent.service == send.sent.service
            && had.sent.credential == send.sent.credential
    });
    match same {
        // It was named already, by whoever wrote the file: the user only changed where it goes, or
        // something else.
        Some(had) => allowed(&had.sent),
        // A gateway gets the connection's credential without a word. One that was there already was
        // not typed with it.
        None if send.sent.service == CredentialService::RdpGateway => {
            Ok(gateway(before) != gateway(after))
        }
        None => Ok(true),
    }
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
    use crate::powers::UsedCredential;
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

    fn powers(change: &TypedChange, stored: Option<PowersDigest>) -> Option<PowersDigest> {
        let none = |_: &SentCredential| Ok::<_, Infallible>(false);
        change
            .allowed(
                source(),
                &ConnectionIndex::default(),
                stored.as_ref(),
                None,
                none,
            )
            .unwrap()
            .powers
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
            .allowed(source(), &ConnectionIndex::default(), None, None, |_| {
                Ok::<_, Infallible>(true)
            })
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
                None,
                signer,
                |sent| Ok::<_, Infallible>(already.contains(sent)),
            )
            .unwrap()
            .credentials
            .into_iter()
            .map(|sent| match sent.credential {
                UsedCredential::Named(name) => (name.as_str().to_owned(), sent.service),
                UsedCredential::Certificate(certificate) => {
                    (format!("role {}", certificate.role.as_str()), sent.service)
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

    #[test]
    fn what_cannot_be_found_out_allows_nothing() {
        let mut before = connection(Protocol::Ssh);
        ssh_mut(&mut before).sign_in = OrFolder::Own(SshSignIn::Credential(credential("team")));
        let after = with_agent(&before);
        let result = edited(&before, &after, &[]).allowed(
            source(),
            &ConnectionIndex::default(),
            None,
            None,
            |_| Err("the disk failed"),
        );
        assert_eq!(result, Err("the disk failed"));
    }
}
