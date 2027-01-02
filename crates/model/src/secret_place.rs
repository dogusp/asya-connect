//! Where a secret is, as far as a name leads to it: what a permission to send a credential was given
//! for ([`AllowedCredential`]).
//!
//! A permission says "`bank` may go to `db.example.org`, port 22". What the name `bank` leads to is the
//! user's own setting, and it can change: the settings are edited or copied from another computer, the
//! vault's entry is replaced by another one. The new secret was never allowed there. So each permission
//! for a named credential is kept with its [`SecretPlace`], and counts only while the name leads to the
//! same one. **A place is where to look, never what is there.**
//!
//! The user's password changed in the same entry, or under the same path, is the same place: that is
//! what a credential by name is for.
//!
//! [`SecretPlace::to_bytes`] is how local state keeps it, one encoding for one place: `1`, then `o`, the
//! entry's 16 bytes and the kind; or `h`, the kind, the address, `0` or `1` and the namespace, the
//! mount, the path, the field, and `0` or `1` and the field with the user name. A kind is one byte (`p`, `k`, `f`, `t`); every text is its length (4
//! bytes, big-endian) and its UTF-8 bytes.

use crate::approved::Reader;
use crate::error::FieldProblem;
use crate::powers::{SentCredential, UsedCredential, push_text};
use crate::text::{VaultAddress, VaultMount, VaultNamespace, is_plain_line};

/// What a credential is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A password.
    Password,
    /// An SSH private key.
    SshKey,
    /// The passphrase of a key that is kept elsewhere.
    KeyPassphrase,
    /// A token.
    Token,
}

impl CredentialKind {
    /// Every kind.
    pub const ALL: &'static [Self] = &[
        Self::Password,
        Self::SshKey,
        Self::KeyPassphrase,
        Self::Token,
    ];

    /// Its word in the settings.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SshKey => "ssh-key",
            Self::KeyPassphrase => "key-passphrase",
            Self::Token => "token",
        }
    }

    const fn byte(self) -> u8 {
        match self {
            Self::Password => b'p',
            Self::SshKey => b'k',
            Self::KeyPassphrase => b'f',
            Self::Token => b't',
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.byte() == byte)
    }
}

/// The path of a secret inside its mount (`ops/prod-admin`): 1 to 4,096 characters, in parts between
/// `/` of which none is empty, `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KvPath(String);

impl KvPath {
    /// The most characters.
    pub const MAX_CHARS: usize = 4096;

    /// A path, checked.
    pub fn new(path: impl Into<String>) -> Result<Self, FieldProblem> {
        let path = line(path.into(), Self::MAX_CHARS)?;
        if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
            return Err(FieldProblem::InvalidCharacter {
                allowed: "names with one / between them",
            });
        }
        Ok(Self(path))
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name of a field of a secret (`password`): 1 to 256 characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldName(String);

impl FieldName {
    /// The most characters.
    pub const MAX_CHARS: usize = 256;

    /// A name, checked.
    pub fn new(name: impl Into<String>) -> Result<Self, FieldProblem> {
        line(name.into(), Self::MAX_CHARS).map(Self)
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn line(text: String, max: usize) -> Result<String, FieldProblem> {
    if text.is_empty() {
        Err(FieldProblem::Empty)
    } else if text.chars().nth(max).is_some() {
        Err(FieldProblem::TooLong { max })
    } else if !is_plain_line(&text) {
        Err(FieldProblem::InvalidCharacter {
            allowed: "visible characters on one line",
        })
    } else {
        Ok(text)
    }
}

/// The secret a credential's name leads to, by where it is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretPlace {
    /// An entry of the user's own vault.
    Own {
        /// The entry's id, which it keeps when it is renamed and no other entry ever gets.
        entry: [u8; 16],
        /// What it is.
        kind: CredentialKind,
    },
    /// A field of a secret in HashiCorp Vault or OpenBao.
    HashiCorpVault(Box<VaultSecret>),
}

/// A field of a secret in HashiCorp Vault or OpenBao, with the server it is at.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VaultSecret {
    /// The server, as the settings write it: written in another way, it is asked about again.
    pub server: VaultAddress,
    /// The namespace there.
    pub namespace: Option<VaultNamespace>,
    /// The mount.
    pub mount: VaultMount,
    /// The secret in it.
    pub path: KvPath,
    /// The field that is sent.
    pub field: FieldName,
    /// The field with the user name, when one is sent with it.
    pub user_field: Option<FieldName>,
    /// What it is.
    pub kind: CredentialKind,
}

impl SecretPlace {
    /// What it is.
    pub fn kind(&self) -> CredentialKind {
        match self {
            Self::Own { kind, .. } => *kind,
            Self::HashiCorpVault(secret) => secret.kind,
        }
    }

    /// The encoding of the module's documentation.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![1];
        match self {
            Self::Own { entry, kind } => {
                out.push(b'o');
                out.extend_from_slice(entry);
                out.push(kind.byte());
            }
            Self::HashiCorpVault(secret) => {
                out.extend([b'h', secret.kind.byte()]);
                push_text(&mut out, secret.server.as_str());
                let namespace = secret.namespace.as_ref();
                push_optional(&mut out, namespace.map(VaultNamespace::as_str));
                push_text(&mut out, secret.mount.as_str());
                push_text(&mut out, secret.path.as_str());
                push_text(&mut out, secret.field.as_str());
                push_optional(&mut out, secret.user_field.as_ref().map(FieldName::as_str));
            }
        }
        out
    }

    /// Reads what [`SecretPlace::to_bytes`] wrote; `None` for anything else.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut read = Reader(bytes);
        if read.byte()? != 1 {
            return None;
        }
        let place = match read.byte()? {
            b'o' => Self::Own {
                entry: read.take(16)?.try_into().ok()?,
                kind: CredentialKind::from_byte(read.byte()?)?,
            },
            b'h' => {
                let kind = CredentialKind::from_byte(read.byte()?)?;
                let server = VaultAddress::new(read.text()?).ok()?;
                let namespace = match optional(&mut read)? {
                    None => None,
                    Some(text) => Some(VaultNamespace::new(text).ok()?),
                };
                Self::HashiCorpVault(Box::new(VaultSecret {
                    server,
                    namespace,
                    mount: VaultMount::new(read.text()?).ok()?,
                    path: KvPath::new(read.text()?).ok()?,
                    field: FieldName::new(read.text()?).ok()?,
                    user_field: match optional(&mut read)? {
                        None => None,
                        Some(text) => Some(FieldName::new(text).ok()?),
                    },
                    kind,
                }))
            }
            _ => return None,
        };
        read.0.is_empty().then_some(place)
    }
}

fn push_optional(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        None => out.push(0),
        Some(text) => {
            out.push(1);
            push_text(out, text);
        }
    }
}

/// What [`push_optional`] wrote; `None` for anything else.
fn optional<'a>(read: &mut Reader<'a>) -> Option<Option<&'a str>> {
    match read.byte()? {
        0 => Some(None),
        1 => read.text().map(Some),
        _ => None,
    }
}

/// A credential for a server with the secret it stands for: what the user allows, and what is looked up
/// before it is sent.
///
/// It can only be made with the place its name leads to, so that nobody allows or asks about a name
/// alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedCredential {
    sent: SentCredential,
    secret: Option<SecretPlace>,
}

/// Whether the user has to have allowed that a credential goes to a server, and with which secret. It is
/// looked up before every question and every send, so that neither is about a name alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Permission {
    /// No: they are asked for it at each connection, and type it for this server.
    NotNeeded,
    /// Yes. This is what the question shows, what local state is asked about, and what it keeps when they
    /// allow it.
    Needed(AllowedCredential),
    /// What the name leads to is not known now. A typed save allows nothing then, and a connect stops
    /// there: what is missing comes first, and then it is looked up again.
    NotKnown(NotReady),
}

/// What has to come first, before it is known or can be read where a credential is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotReady {
    /// Nobody said what this name is here: the user does now (`setup-name.png`), and it is looked up
    /// again.
    #[error("no credential of this name is set up on this computer")]
    NotSetUp,
    /// The user's vault has to be unlocked to know.
    #[error("the vault is locked")]
    Locked,
    /// It is in HashiCorp Vault, and no server is set.
    #[error("no HashiCorp Vault server is set up")]
    NoServer,
    /// It is in HashiCorp Vault, and the user is not signed in there: not at all, or to another server
    /// than the settings name now.
    #[error("not signed in to HashiCorp Vault")]
    SignedOut,
    /// It is in HashiCorp Vault, and a setting of the server cannot be read: the user sets that again.
    #[error("the settings of the HashiCorp Vault server cannot be read")]
    ServerNotUnderstood,
    /// The settings say something about this name that cannot be read, or may do: the user sets it up
    /// again, or mends the file.
    #[error("where this credential is cannot be read from the settings")]
    NotUnderstood,
    /// It is there and of no use for this ("RDP needs a password").
    #[error("this credential is of another kind than is needed")]
    WrongKind(CredentialKind),
}

impl AllowedCredential {
    /// `sent`, whose name leads to `secret`. `None` for a name without one: what it leads to is not
    /// known then, or is a question that the user answers at each connection, and neither is a
    /// permission to keep. A certificate says itself who signs it and for which role; it needs no
    /// `secret`, and has none.
    pub fn new(sent: SentCredential, secret: Option<SecretPlace>) -> Option<Self> {
        let secret = match &sent.credential {
            UsedCredential::Named(_) => Some(secret?),
            UsedCredential::Certificate(_) => None,
        };
        Some(Self { sent, secret })
    }

    /// The credential and where it goes.
    pub fn sent(&self) -> &SentCredential {
        &self.sent
    }

    /// The secret the name leads to; `None` for a certificate.
    pub fn secret(&self) -> Option<&SecretPlace> {
        self.secret.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;

    use super::*;
    use crate::host::{Host, Port};
    use crate::powers::{CredentialService, VaultCertificate, VaultSigner};
    use crate::text::{CredentialName, VaultRole};

    fn secret() -> VaultSecret {
        VaultSecret {
            server: VaultAddress::new("https://vault.example.org").unwrap(),
            namespace: None,
            mount: VaultMount::new("kv").unwrap(),
            path: KvPath::new("ops/prod-admin").unwrap(),
            field: FieldName::new("password").unwrap(),
            user_field: None,
            kind: CredentialKind::Password,
        }
    }

    fn sent(credential: UsedCredential) -> SentCredential {
        SentCredential {
            credential,
            service: CredentialService::Ssh,
            host: Host::parse("db.example.org").unwrap(),
            port: Port::SSH,
        }
    }

    #[test]
    fn paths_and_fields_are_names_in_one_line() {
        for good in ["prod-admin", "ops/prod-admin", "a b/ü"] {
            assert!(KvPath::new(good).is_ok(), "{good}");
        }
        for bad in ["", "/ops", "ops/", "ops//x", "../x", "ops/./x", "a\nb"] {
            assert!(KvPath::new(bad).is_err(), "{bad:?}");
        }
        assert!(KvPath::new("a".repeat(4097)).is_err());
        assert!(FieldName::new("password").is_ok());
        assert!(FieldName::new("").is_err());
        assert!(FieldName::new("a\u{202E}b").is_err());
        assert!(FieldName::new("a".repeat(257)).is_err());
    }

    /// Every part counts: another one is another place, and each is read as it was written.
    #[test]
    fn every_part_of_a_place_counts() {
        let other = |change: fn(&mut VaultSecret)| {
            let mut secret = secret();
            change(&mut secret);
            SecretPlace::HashiCorpVault(Box::new(secret))
        };
        let own = |entry, kind| SecretPlace::Own { entry, kind };
        let places = [
            other(|_| {}),
            other(|s| s.server = VaultAddress::new("https://vault.example.net").unwrap()),
            other(|s| s.namespace = Some(VaultNamespace::new("team").unwrap())),
            other(|s| s.mount = VaultMount::new("kv2").unwrap()),
            other(|s| s.path = KvPath::new("ops/prod").unwrap()),
            other(|s| s.field = FieldName::new("token").unwrap()),
            other(|s| s.user_field = Some(FieldName::new("user").unwrap())),
            other(|s| s.user_field = Some(FieldName::new("login").unwrap())),
            other(|s| s.kind = CredentialKind::SshKey),
            own([7; 16], CredentialKind::Password),
            own([8; 16], CredentialKind::Password),
            own([7; 16], CredentialKind::Token),
        ];
        for (at, one) in places.iter().enumerate() {
            let bytes = one.to_bytes();
            assert_eq!(SecretPlace::from_bytes(&bytes).as_ref(), Some(one));
            for end in 0..bytes.len() {
                assert_eq!(SecretPlace::from_bytes(&bytes[..end]), None);
            }
            let mut later = places.iter().skip(at + 1);
            assert!(later.all(|other| other != one && other.to_bytes() != bytes));
            let longer = [bytes.as_slice(), &[0]].concat();
            assert_eq!(SecretPlace::from_bytes(&longer), None);
        }
    }

    #[test]
    fn a_name_is_allowed_only_with_what_it_leads_to() {
        let named = sent(UsedCredential::Named(CredentialName::new("bank").unwrap()));
        assert_eq!(AllowedCredential::new(named.clone(), None), None);
        let place = SecretPlace::HashiCorpVault(Box::new(secret()));
        let allowed = AllowedCredential::new(named.clone(), Some(place.clone())).unwrap();
        assert_eq!((allowed.sent(), allowed.secret()), (&named, Some(&place)));

        let certificate = sent(UsedCredential::Certificate(VaultCertificate {
            signer: VaultSigner {
                server: VaultAddress::new("https://vault.example.org").unwrap(),
                namespace: None,
                mount: VaultMount::new("ssh").unwrap(),
            },
            role: VaultRole::new("ops").unwrap(),
        }));
        for secret in [None, Some(place)] {
            let allowed = AllowedCredential::new(certificate.clone(), secret).unwrap();
            assert_eq!(allowed.secret(), None);
        }
    }

    /// The longest place there can be fits the database's column (`crates/state`, 60,000 bytes).
    #[test]
    fn the_longest_place_is_bounded() {
        let long = |max: usize| "\u{1F511}".repeat(max);
        let secret = VaultSecret {
            server: VaultAddress::new(long(VaultAddress::MAX_CHARS)).unwrap(),
            namespace: Some(VaultNamespace::new(long(VaultNamespace::MAX_CHARS)).unwrap()),
            mount: VaultMount::new(long(VaultMount::MAX_CHARS)).unwrap(),
            path: KvPath::new(long(KvPath::MAX_CHARS)).unwrap(),
            field: FieldName::new(long(FieldName::MAX_CHARS)).unwrap(),
            user_field: Some(FieldName::new(long(FieldName::MAX_CHARS)).unwrap()),
            kind: CredentialKind::Password,
        };
        let place = SecretPlace::HashiCorpVault(Box::new(secret));
        let bytes = place.to_bytes();
        // Six lengths and five single bytes beside the texts.
        let texts = 4 * (2064 + 4097 + 4096 + 4096 + 256 + 256);
        assert_eq!(bytes.len(), texts + 6 * 4 + 5);
        assert!(bytes.len() <= 60_000);
        assert_eq!(SecretPlace::from_bytes(&bytes), Some(place));
    }

    proptest! {
        #[test]
        fn nothing_read_makes_it_stop(mut bytes in vec(any::<u8>(), 0..120), ours in any::<bool>()) {
            if ours {
                bytes.splice(0..0, [1, b'h', b'p']);
            }
            if let Some(place) = SecretPlace::from_bytes(&bytes) {
                prop_assert_eq!(place.to_bytes(), bytes);
            }
        }
    }
}
