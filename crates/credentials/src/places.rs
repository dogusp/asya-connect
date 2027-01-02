//! Where the name of a credential leads on this computer.
//!
//! A name leads, in this order, to:
//!
//! 1. **what the user said in the settings** (`[credentials."name"]`): a secret of HashiCorp Vault or
//!    OpenBao, or the question at every connection;
//! 2. **the entry of that name in their own vault**;
//! 3. nowhere: it is not set up here, and the user is asked what it is (`setup-name.png`).
//!
//! The first one wins over the second even when both are there, so that the answer does not depend on
//! whether the vault is open; the list marks it ([`Listed::hides_own`]). What the settings say and
//! cannot be read does not fall through to the second: another secret than the user chose would be
//! sent. Whatever is found, sending it to a server is a question of its own, which local state answers
//! ([`asya_connect_model::SentCredential`]).

use std::collections::BTreeMap;

use asya_connect_model::{
    CredentialName, CredentialService, KeyPath, SignIn, VaultAddress, VaultNamespace, VaultRole,
};
use asya_connect_settings::{CertificateLife, CredentialKind, CredentialPlace, KvPlace, Settings};

/// An entry of the user's own vault, as far as its name says what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnEntry<'a> {
    /// Its name.
    pub name: &'a CredentialName,
    /// What it is.
    pub kind: CredentialKind,
    /// For a passphrase: the key file it opens, as the user wrote it.
    pub key_file: Option<&'a str>,
}

/// The names in the user's own vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnNames<'a> {
    /// There is no vault.
    NoVault,
    /// It is locked, and what is in it is not known.
    Locked,
    /// It is open and has these, each name once.
    Open(&'a [OwnEntry<'a>]),
}

/// What a credential is wanted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantedFor {
    /// To sign in to this service.
    SignIn(CredentialService),
    /// To open a key file.
    KeyFile,
}

impl WantedFor {
    /// Whether a credential of this kind is good for it: a password for all but a key file, a key for
    /// SSH alone, a passphrase for a key file alone. A token signs in to none of these.
    pub fn takes(self, kind: CredentialKind) -> bool {
        matches!(
            (self, kind),
            (Self::SignIn(_), CredentialKind::Password)
                | (Self::SignIn(CredentialService::Ssh), CredentialKind::SshKey)
                | (Self::KeyFile, CredentialKind::KeyPassphrase)
        )
    }
}

/// Where to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meaning<'a> {
    /// Ask the user.
    Ask,
    /// This entry of their own vault.
    Own(OwnEntry<'a>),
    /// A secret of HashiCorp Vault or OpenBao.
    HashiCorpVault {
        /// The mount, the server's own when the place names none.
        mount: &'a str,
        /// Where it is there, and which fields are what.
        place: &'a KvPlace,
    },
    /// A certificate that HashiCorp Vault or OpenBao signs for this role.
    Certificate {
        /// The role.
        role: &'a VaultRole,
        /// Who signs.
        from: CertificatePlace<'a>,
    },
    /// The keys of the user's SSH agent.
    Agent,
    /// This key file. Its passphrase, when it turns out to have one: [`Places::passphrase_of`].
    KeyFile(&'a KeyPath),
}

/// Who signs certificates, as the settings say it. The signer that the user allows
/// ([`asya_connect_model::VaultSigner`]) is made of these after their client parsed them, so that one
/// server written in two ways is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificatePlace<'a> {
    /// The server.
    pub server: &'a VaultAddress,
    /// The namespace there.
    pub namespace: Option<&'a VaultNamespace>,
    /// The mount that signs.
    pub mount: &'a str,
    /// How long the certificate is asked to live.
    pub life: CertificateLife,
}

/// What has to come first.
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
    /// It is in HashiCorp Vault, and the user is not signed in there.
    #[error("not signed in to HashiCorp Vault")]
    SignedOut,
    /// The settings say something about this name that cannot be read: the user sets it up again.
    #[error("where this credential is cannot be read from the settings")]
    NotUnderstood,
    /// It is there and of no use for this ("RDP needs a password").
    #[error("this credential is of another kind than is needed")]
    WrongKind(CredentialKind),
}

/// A row of the list of credentials (the picker, and Settings, "Credentials").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed<'a> {
    /// The name.
    pub name: &'a CredentialName,
    /// Where it leads.
    pub place: ListedPlace<'a>,
    /// Whether the own vault has an entry of this name too, which is not used. Not known while it is
    /// locked, and then `false`.
    pub hides_own: bool,
}

/// Where a name of the list leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedPlace<'a> {
    /// To this entry of the own vault.
    Own(OwnEntry<'a>),
    /// To HashiCorp Vault.
    HashiCorpVault {
        /// The mount.
        mount: &'a str,
        /// The secret.
        place: &'a KvPlace,
    },
    /// To a question at every connection.
    Ask,
    /// The settings say something that cannot be read.
    NotUnderstood,
    /// Nowhere yet: a connection uses this name ("Not set up here").
    NotSetUp,
    /// Perhaps into the own vault, which is locked.
    Locked,
}

impl ListedPlace<'_> {
    /// Whether it can be chosen for `wanted`; one of a wrong kind is shown unavailable. What is not
    /// known yet can be.
    pub fn is_good_for(&self, wanted: WantedFor) -> bool {
        match self {
            Self::Own(entry) => wanted.takes(entry.kind),
            Self::HashiCorpVault { place, .. } => wanted.takes(place.kind),
            Self::Ask | Self::NotUnderstood | Self::NotSetUp | Self::Locked => true,
        }
    }
}

/// All the places there are at one moment. Made anew for each question: it only borrows.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// What the user set.
    pub settings: &'a Settings,
    /// Their own vault.
    pub own: OwnNames<'a>,
    /// Whether they are signed in to HashiCorp Vault.
    pub signed_in: bool,
}

impl<'a> Places<'a> {
    /// What a connection of `service` signs in with.
    ///
    /// # Errors
    /// What has to come first; then it is asked again.
    pub fn sign_in(
        &self,
        sign_in: SignIn<'a>,
        service: CredentialService,
    ) -> Result<Meaning<'a>, NotReady> {
        match sign_in {
            SignIn::Credential(name) => self.named(name, WantedFor::SignIn(service)),
            SignIn::VaultCertificate(role) => {
                let from = self.signer()?;
                Ok(Meaning::Certificate { role, from })
            }
            SignIn::Agent => Ok(Meaning::Agent),
            SignIn::KeyFile(path) => Ok(Meaning::KeyFile(path)),
            SignIn::Ask => Ok(Meaning::Ask),
        }
    }

    /// Where `name` leads, for `wanted`.
    ///
    /// # Errors
    /// What has to come first; then it is asked again.
    pub fn named(&self, name: &CredentialName, wanted: WantedFor) -> Result<Meaning<'a>, NotReady> {
        let (meaning, kind) = match self.settings.credentials.get(name) {
            Some(CredentialPlace::Ask) => return Ok(Meaning::Ask),
            Some(CredentialPlace::NotUnderstood) => return Err(NotReady::NotUnderstood),
            Some(CredentialPlace::HashiCorpVault(place)) => (self.secret(place), place.kind),
            None => {
                let entry = self.own_entry(name)?;
                (Ok(Meaning::Own(entry)), entry.kind)
            }
        };
        // Said before the user signs in for nothing.
        if !wanted.takes(kind) {
            return Err(NotReady::WrongKind(kind));
        }
        meaning
    }

    /// Where the passphrase of a key file is, by the key file its credential names. `None` when no
    /// credential does, and the user is asked. Called once the key turned out to have one: a key
    /// without one needs no open vault.
    ///
    /// Of several the settings' come first, then the own vault's, each by name.
    ///
    /// # Errors
    /// What has to come first. While the vault is locked nobody knows whether it has one.
    pub fn passphrase_of(&self, key: &KeyPath) -> Result<Option<Meaning<'a>>, NotReady> {
        let bound = self
            .settings
            .credentials
            .values()
            .find_map(|place| match place {
                CredentialPlace::HashiCorpVault(place)
                    if place.key_file.as_ref() == Some(key)
                        && WantedFor::KeyFile.takes(place.kind) =>
                {
                    Some(place)
                }
                _ => None,
            });
        if let Some(place) = bound {
            return self.secret(place).map(Some);
        }
        match self.own {
            OwnNames::NoVault => Ok(None),
            OwnNames::Locked => Err(NotReady::Locked),
            OwnNames::Open(entries) => Ok(entries
                .iter()
                .filter(|entry| {
                    entry.key_file == Some(key.as_str())
                        && WantedFor::KeyFile.takes(entry.kind)
                        // That name leads elsewhere.
                        && !self.settings.credentials.contains_key(entry.name)
                })
                .min_by_key(|entry| entry.name)
                .map(|entry| Meaning::Own(*entry))),
        }
    }

    /// Every name there is, by name: those of the settings, of the own vault, and of `used`, which are
    /// the names connections give.
    pub fn list(&self, used: impl IntoIterator<Item = &'a CredentialName>) -> Vec<Listed<'a>> {
        let mut all: BTreeMap<&'a CredentialName, Listed<'a>> = BTreeMap::new();
        let settings = self.settings;
        for (name, place) in &settings.credentials {
            let place = match place {
                CredentialPlace::Ask => ListedPlace::Ask,
                CredentialPlace::NotUnderstood => ListedPlace::NotUnderstood,
                CredentialPlace::HashiCorpVault(place) => ListedPlace::HashiCorpVault {
                    mount: self.mount_of(place),
                    place,
                },
            };
            all.insert(
                name,
                Listed {
                    name,
                    place,
                    hides_own: false,
                },
            );
        }
        if let OwnNames::Open(entries) = self.own {
            for entry in entries {
                all.entry(entry.name)
                    .and_modify(|listed| listed.hides_own = true)
                    .or_insert(Listed {
                        name: entry.name,
                        place: ListedPlace::Own(*entry),
                        hides_own: false,
                    });
            }
        }
        let unknown = match self.own {
            OwnNames::Locked => ListedPlace::Locked,
            OwnNames::NoVault | OwnNames::Open(_) => ListedPlace::NotSetUp,
        };
        for name in used {
            all.entry(name).or_insert(Listed {
                name,
                place: unknown,
                hides_own: false,
            });
        }
        all.into_values().collect()
    }

    fn own_entry(&self, name: &CredentialName) -> Result<OwnEntry<'a>, NotReady> {
        match self.own {
            OwnNames::NoVault => Err(NotReady::NotSetUp),
            OwnNames::Locked => Err(NotReady::Locked),
            OwnNames::Open(entries) => entries
                .iter()
                .find(|entry| entry.name == name)
                .copied()
                .ok_or(NotReady::NotSetUp),
        }
    }

    fn secret(&self, place: &'a KvPlace) -> Result<Meaning<'a>, NotReady> {
        self.server()?;
        Ok(Meaning::HashiCorpVault {
            mount: self.mount_of(place),
            place,
        })
    }

    fn mount_of(&self, place: &'a KvPlace) -> &'a str {
        let settings = self.settings;
        place
            .mount
            .as_ref()
            .map_or(settings.hashicorp_vault.kv_mount(), |mount| mount.as_str())
    }

    fn signer(&self) -> Result<CertificatePlace<'a>, NotReady> {
        let server = self.server()?;
        let vault = &self.settings.hashicorp_vault;
        Ok(CertificatePlace {
            server,
            namespace: vault.namespace.as_ref(),
            mount: vault.ssh_mount(),
            life: vault.certificate_minutes,
        })
    }

    /// The server, when there is one and the user is signed in.
    fn server(&self) -> Result<&'a VaultAddress, NotReady> {
        let settings = self.settings;
        let server = settings
            .hashicorp_vault
            .address
            .as_ref()
            .ok_or(NotReady::NoServer)?;
        if self.signed_in {
            Ok(server)
        } else {
            Err(NotReady::SignedOut)
        }
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_settings::{FieldName, KvPath};

    use super::*;

    const SSH: WantedFor = WantedFor::SignIn(CredentialService::Ssh);
    const RDP: WantedFor = WantedFor::SignIn(CredentialService::Rdp);

    fn name(text: &str) -> CredentialName {
        CredentialName::new(text).unwrap()
    }

    fn kv(kind: CredentialKind) -> KvPlace {
        KvPlace::new(
            KvPath::new("ops/prod-admin").unwrap(),
            kind,
            FieldName::new("password").unwrap(),
        )
    }

    /// Settings with a server, and where these names lead.
    fn settings<const N: usize>(places: [(&str, CredentialPlace); N]) -> Settings {
        let mut settings = Settings::default();
        settings.hashicorp_vault.address =
            Some(VaultAddress::new("https://vault.example.org").unwrap());
        settings.credentials = places
            .into_iter()
            .map(|(text, place)| (name(text), place))
            .collect();
        settings
    }

    fn own(name: &CredentialName, kind: CredentialKind) -> OwnEntry<'_> {
        OwnEntry {
            name,
            kind,
            key_file: None,
        }
    }

    fn places<'a>(settings: &'a Settings, own: OwnNames<'a>) -> Places<'a> {
        Places {
            settings,
            own,
            signed_in: true,
        }
    }

    #[test]
    fn a_name_is_in_the_own_vault_unless_the_user_said_otherwise() {
        let (deploy, admin) = (name("deploy"), name("admin"));
        let entries = [
            own(&deploy, CredentialKind::SshKey),
            own(&admin, CredentialKind::Password),
        ];
        let settings = settings([(
            "admin",
            CredentialPlace::HashiCorpVault(Box::new(kv(CredentialKind::Password))),
        )]);
        let open = places(&settings, OwnNames::Open(&entries));
        assert_eq!(open.named(&deploy, SSH), Ok(Meaning::Own(entries[0])));
        assert_eq!(open.named(&name("other"), SSH), Err(NotReady::NotSetUp));
        // The settings win, locked or not, so the answer is always one.
        for own in [
            OwnNames::Open(&entries),
            OwnNames::Locked,
            OwnNames::NoVault,
        ] {
            let found = places(&settings, own).named(&admin, RDP);
            let place = &kv(CredentialKind::Password);
            assert_eq!(found, Ok(Meaning::HashiCorpVault { mount: "kv", place }));
        }
        let locked = places(&settings, OwnNames::Locked);
        assert_eq!(locked.named(&deploy, SSH), Err(NotReady::Locked));
        let none = places(&settings, OwnNames::NoVault);
        assert_eq!(none.named(&deploy, SSH), Err(NotReady::NotSetUp));
    }

    #[test]
    fn what_cannot_be_read_never_falls_back_to_the_own_vault() {
        let admin = name("admin");
        let entries = [own(&admin, CredentialKind::Password)];
        let settings = settings([("admin", CredentialPlace::NotUnderstood)]);
        let places = places(&settings, OwnNames::Open(&entries));
        assert_eq!(places.named(&admin, SSH), Err(NotReady::NotUnderstood));
    }

    #[test]
    fn a_kind_that_is_of_no_use_is_said_first() {
        use CredentialKind::{KeyPassphrase, Password, SshKey, Token};
        let services = [
            CredentialService::Ssh,
            CredentialService::Rdp,
            CredentialService::Vnc,
            CredentialService::RdpGateway,
        ];
        for service in services {
            let wanted = WantedFor::SignIn(service);
            assert!(wanted.takes(Password));
            assert_eq!(wanted.takes(SshKey), service == CredentialService::Ssh);
            assert!(!wanted.takes(KeyPassphrase) && !wanted.takes(Token));
        }
        let only: Vec<_> = CredentialKind::ALL
            .iter()
            .filter(|kind| WantedFor::KeyFile.takes(**kind))
            .collect();
        assert_eq!(only, [&KeyPassphrase]);

        // Before a sign-in that would be for nothing.
        let settings = settings([("key", CredentialPlace::HashiCorpVault(Box::new(kv(SshKey))))]);
        let signed_out = Places {
            signed_in: false,
            ..places(&settings, OwnNames::NoVault)
        };
        let key = name("key");
        assert_eq!(
            signed_out.named(&key, RDP),
            Err(NotReady::WrongKind(SshKey))
        );
        assert_eq!(signed_out.named(&key, SSH), Err(NotReady::SignedOut));
    }

    #[test]
    fn every_way_to_sign_in_has_a_place() {
        let settings = settings([("guest", CredentialPlace::Ask)]);
        let with = places(&settings, OwnNames::NoVault);
        let ssh = CredentialService::Ssh;
        let (role, key) = (
            VaultRole::new("ops").unwrap(),
            KeyPath::new("~/.ssh/id_ed25519").unwrap(),
        );
        let guest = name("guest");
        for (sign_in, meaning) in [
            (SignIn::Ask, Meaning::Ask),
            (SignIn::Credential(&guest), Meaning::Ask),
            (SignIn::Agent, Meaning::Agent),
            (SignIn::KeyFile(&key), Meaning::KeyFile(&key)),
        ] {
            assert_eq!(with.sign_in(sign_in, ssh), Ok(meaning));
        }
        let certificate = SignIn::VaultCertificate(&role);
        let Ok(Meaning::Certificate { role: found, from }) = with.sign_in(certificate, ssh) else {
            panic!("no certificate");
        };
        assert_eq!((found, from.mount), (&role, "ssh-client-signer"));
        assert_eq!(from.life.minutes(), 10);
        let out = Places {
            signed_in: false,
            ..with
        };
        assert_eq!(out.sign_in(certificate, ssh), Err(NotReady::SignedOut));
        let none = Settings::default();
        let without = places(&none, OwnNames::NoVault);
        assert_eq!(without.sign_in(certificate, ssh), Err(NotReady::NoServer));
    }

    #[test]
    fn a_passphrase_is_found_by_its_key_file() {
        let key = KeyPath::new("~/.ssh/id_ed25519").unwrap();
        let (second, first, password) = (name("b"), name("a"), name("0"));
        let with = |name, kind| OwnEntry {
            key_file: Some("~/.ssh/id_ed25519"),
            ..own(name, kind)
        };
        let entries = [
            with(&second, CredentialKind::KeyPassphrase),
            with(&first, CredentialKind::KeyPassphrase),
            with(&password, CredentialKind::Password),
        ];
        let none = settings([]);
        let open = places(&none, OwnNames::Open(&entries));
        assert_eq!(open.passphrase_of(&key), Ok(Some(Meaning::Own(entries[1]))));
        let other = KeyPath::new("~/.ssh/other").unwrap();
        assert_eq!(open.passphrase_of(&other), Ok(None));
        let locked = places(&none, OwnNames::Locked);
        assert_eq!(locked.passphrase_of(&key), Err(NotReady::Locked));

        // One in HashiCorp Vault goes first and needs no open vault.
        let place = KvPlace {
            key_file: Some(key.clone()),
            ..kv(CredentialKind::KeyPassphrase)
        };
        let bound = settings([("z", CredentialPlace::HashiCorpVault(Box::new(place)))]);
        let locked = places(&bound, OwnNames::Locked);
        assert!(matches!(
            locked.passphrase_of(&key),
            Ok(Some(Meaning::HashiCorpVault { .. }))
        ));
        // An entry whose name leads elsewhere is not used.
        let asked = settings([("a", CredentialPlace::Ask)]);
        let open = places(&asked, OwnNames::Open(&entries));
        assert_eq!(open.passphrase_of(&key), Ok(Some(Meaning::Own(entries[0]))));
    }

    #[test]
    fn the_list_has_every_name_once() {
        let settings = settings([
            ("both", CredentialPlace::Ask),
            (
                "vault",
                CredentialPlace::HashiCorpVault(Box::new(kv(CredentialKind::Password))),
            ),
        ]);
        let (both, mine, missing) = (name("both"), name("mine"), name("missing"));
        let entries = [
            own(&both, CredentialKind::Password),
            own(&mine, CredentialKind::SshKey),
        ];
        let used = [&missing, &mine, &both];
        let list = places(&settings, OwnNames::Open(&entries)).list(used);
        let rows: Vec<_> = list
            .iter()
            .map(|row| (row.name.as_str(), row.hides_own, row.place.is_good_for(RDP)))
            .collect();
        assert_eq!(
            rows,
            [
                ("both", true, true),
                ("mine", false, false),
                ("missing", false, true),
                ("vault", false, true),
            ]
        );
        assert_eq!(list[2].place, ListedPlace::NotSetUp);
        // Nobody knows while the vault is locked.
        let list = places(&settings, OwnNames::Locked).list(used);
        assert_eq!(list[1].place, ListedPlace::Locked);
    }
}
