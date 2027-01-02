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
//! sent. That holds for every name when the whole of it cannot be read
//! ([`Settings::credentials_unknown`]).
//!
//! Whatever is found, sending it to a server is a question of its own, which local state answers.
//! It is asked with the name **and** the place it leads to, so that a name which leads elsewhere later is
//! asked about again: [`Places::permission`] before the user is asked, and [`Places::find`] when the
//! secret is fetched. The second gives the place only with the permission for that very place
//! ([`Found`]), as the settings and the vault can change between the two.

use std::collections::BTreeMap;

use asya_connect_model::{
    AllowedCredential, CredentialKind, CredentialName, CredentialService, KeyPath, NotReady,
    Permission, SecretPlace, SentCredential, UsedCredential, VaultAddress, VaultCertificate,
    VaultMount, VaultNamespace, VaultSecret,
};
use asya_connect_settings::{
    CertificateLife, CredentialPlace, KvPlace, ServerNotUnderstood, Settings, VaultServer,
};

/// An entry of the user's own vault, as far as its name says what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnEntry<'a> {
    /// The entry's id, which it keeps for its life.
    pub id: [u8; 16],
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
        /// The server.
        server: &'a VaultAddress,
        /// The namespace there.
        namespace: Option<&'a VaultNamespace>,
        /// The mount, the server's own when the place names none.
        mount: &'a str,
        /// Where it is there, and which fields are what.
        place: &'a KvPlace,
    },
    /// A certificate that HashiCorp Vault or OpenBao signs.
    Certificate {
        /// Who signs it and for which role, as the user allowed it. The settings name the same namespace
        /// and mount, and the user is signed in to their server; whether the address of the client that is
        /// signed in, as that client writes it, is `signer.server`, is for who has the client to check
        /// before it is asked to sign.
        certificate: &'a VaultCertificate,
        /// How long it is asked to live.
        life: CertificateLife,
    },
}

impl Meaning<'_> {
    /// The place of the secret a name leads to, which the user's permission to send it is kept with.
    /// `None` when there is no stored secret. A certificate says itself who signs it.
    fn identity(&self) -> Option<SecretPlace> {
        match self {
            Self::Own(entry) => Some(SecretPlace::Own {
                entry: entry.id,
                kind: entry.kind,
            }),
            Self::HashiCorpVault {
                server,
                namespace,
                mount,
                place,
            } => Some(SecretPlace::HashiCorpVault(Box::new(VaultSecret {
                server: (*server).clone(),
                namespace: namespace.cloned(),
                // A mount that is set or our own: always one.
                mount: VaultMount::new(*mount).ok()?,
                path: place.path.clone(),
                field: place.field.clone(),
                user_field: place.user_field.clone(),
                kind: place.kind,
            }))),
            Self::Ask | Self::Certificate { .. } => None,
        }
    }
}

/// Where a credential for a server is, which cannot be seen without the answer whether it may be sent there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found<'a> {
    meaning: Meaning<'a>,
    /// What the user has to have allowed; `None` when they are asked for it and type it for this server.
    needs: Option<AllowedCredential>,
}

/// What [`Found`] is, once local state was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfAllowed<'a> {
    /// It may be sent, and is here.
    Yes(Meaning<'a>),
    /// The user did not allow this. Nothing is fetched, and the connection is asked about from the
    /// beginning.
    No(AllowedCredential),
}

impl<'a> Found<'a> {
    /// Where to look, when the user allowed that what is there is sent to this server. `allowed` is local
    /// state's `is_credential_allowed`; it is not asked about what needs no permission.
    ///
    /// # Errors
    /// What `allowed` could not find out.
    pub fn if_allowed<E>(
        self,
        allowed: impl FnOnce(&AllowedCredential) -> Result<bool, E>,
    ) -> Result<IfAllowed<'a>, E> {
        Ok(match self.needs {
            Some(needs) if !allowed(&needs)? => IfAllowed::No(needs),
            _ => IfAllowed::Yes(self.meaning),
        })
    }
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
    /// The settings say something that cannot be read, of the name or of the mount it is in, or may say
    /// something of this name.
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
    /// The server of HashiCorp Vault they are signed in to, as it was when they did. It counts only
    /// while the settings name the same one: what is sought there would otherwise be read from another.
    pub signed_in: Option<&'a VaultServer>,
}

impl<'a> Places<'a> {
    /// Where `sent` is, for the moment it is sent, together with what the user has to have allowed for it:
    /// one look, so that the secret comes from the place that is checked.
    ///
    /// # Errors
    /// What has to come first; then it is asked again. For a certificate also [`NotReady::SignedOut`] when
    /// the settings name another namespace or mount by now than the one that was asked about.
    pub fn find<'s>(&self, sent: &'s SentCredential) -> Result<Found<'s>, NotReady>
    where
        'a: 's,
    {
        let meaning = match &sent.credential {
            UsedCredential::Named(name) => self.named(name, WantedFor::SignIn(sent.service))?,
            UsedCredential::Certificate(certificate) => {
                let from = self.signer()?;
                self.signed_in()?;
                let signer = &certificate.signer;
                let namespace = signer.namespace.as_ref();
                let same = same_path(signer.mount.as_str(), from.mount)
                    && same_path(
                        namespace.map_or("", VaultNamespace::as_str),
                        from.namespace.map_or("", VaultNamespace::as_str),
                    );
                if !same {
                    return Err(NotReady::SignedOut);
                }
                Meaning::Certificate {
                    certificate,
                    life: from.life,
                }
            }
        };
        let needs = needs(sent, &meaning)?;
        Ok(Found { meaning, needs })
    }

    /// Whether the user has to have allowed `sent`, and with which secret: the `lookup` of
    /// [`asya_connect_model::ConnectApprovals::missing`] and of
    /// [`asya_connect_model::TypedChange::allowed`]. It is known without being signed in to HashiCorp
    /// Vault. While the vault is locked nobody knows which entry has the name, and so nothing is allowed:
    /// the user is asked at the first connection, when it is open.
    pub fn permission(&self, sent: &SentCredential) -> Permission {
        let needs = match &sent.credential {
            UsedCredential::Certificate(_) => Ok(AllowedCredential::new(sent.clone(), None)),
            UsedCredential::Named(name) => self
                .leads_to(name, WantedFor::SignIn(sent.service))
                .and_then(|meaning| needs(sent, &meaning)),
        };
        match needs {
            Ok(Some(needed)) => Permission::Needed(needed),
            Ok(None) => Permission::NotNeeded,
            Err(missing) => Permission::NotKnown(missing),
        }
    }

    /// Where `name` leads, for `wanted`.
    fn named(&self, name: &CredentialName, wanted: WantedFor) -> Result<Meaning<'a>, NotReady> {
        let meaning = self.leads_to(name, wanted)?;
        if let Meaning::HashiCorpVault { .. } = meaning {
            self.signed_in()?;
        }
        Ok(meaning)
    }

    /// [`Places::named`], also while the user is not signed in to HashiCorp Vault.
    fn leads_to(&self, name: &CredentialName, wanted: WantedFor) -> Result<Meaning<'a>, NotReady> {
        let (meaning, kind) = match self.settings.credentials.get(name) {
            Some(CredentialPlace::Ask) => return Ok(Meaning::Ask),
            Some(CredentialPlace::NotUnderstood) => return Err(NotReady::NotUnderstood),
            Some(CredentialPlace::HashiCorpVault(place)) => (self.secret(place), place.kind),
            None if self.settings.credentials_unknown => return Err(NotReady::NotUnderstood),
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
    /// What has to come first. While the vault is locked nobody knows whether it has one, nor while the
    /// settings may name one and cannot be read.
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
            let found = self.secret(place)?;
            self.signed_in()?;
            return Ok(Some(found));
        }
        if self.settings.credentials_unknown {
            return Err(NotReady::NotUnderstood);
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
                CredentialPlace::HashiCorpVault(place) => match self.mount_of(place) {
                    Ok(mount) => ListedPlace::HashiCorpVault { mount, place },
                    Err(ServerNotUnderstood) => ListedPlace::NotUnderstood,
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
                        place: if settings.credentials_unknown {
                            ListedPlace::NotUnderstood
                        } else {
                            ListedPlace::Own(*entry)
                        },
                        hides_own: settings.credentials_unknown,
                    });
            }
        }
        let unknown = match self.own {
            _ if settings.credentials_unknown => ListedPlace::NotUnderstood,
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
        let server = self.server()?;
        Ok(Meaning::HashiCorpVault {
            server,
            namespace: self.settings.hashicorp_vault.namespace.get()?,
            mount: self.mount_of(place)?,
            place,
        })
    }

    fn mount_of(&self, place: &'a KvPlace) -> Result<&'a str, ServerNotUnderstood> {
        let settings = self.settings;
        match &place.mount {
            Some(mount) => Ok(mount.as_str()),
            None => settings.hashicorp_vault.kv_mount(),
        }
    }

    /// Who signs certificates, by the settings. The signer a connect asks about
    /// ([`asya_connect_model::VaultSigner`]) is made of it, after the client of HashiCorp Vault parsed its
    /// parts. Known without being signed in.
    ///
    /// # Errors
    /// [`NotReady::NoServer`] or [`NotReady::ServerNotUnderstood`].
    pub fn signer(&self) -> Result<CertificatePlace<'a>, NotReady> {
        let server = self.server()?;
        let vault = &self.settings.hashicorp_vault;
        Ok(CertificatePlace {
            server,
            namespace: vault.namespace.get()?,
            mount: vault.ssh_mount()?,
            life: vault.certificate_minutes,
        })
    }

    /// The server the settings name, when all that is said of it can be read.
    fn server(&self) -> Result<&'a VaultAddress, NotReady> {
        let vault = &self.settings.hashicorp_vault;
        vault.server()?;
        vault.address.as_ref().ok_or(NotReady::NoServer)
    }

    /// Whether the user is signed in to that server, and not to one the settings named before.
    fn signed_in(&self) -> Result<(), NotReady> {
        let server = self.settings.hashicorp_vault.server()?;
        if server.is_some() && server.as_ref() == self.signed_in {
            Ok(())
        } else {
            Err(NotReady::SignedOut)
        }
    }
}

/// What the user has to have allowed to send what `meaning` leads to as `sent`; `None` for a question.
fn needs(
    sent: &SentCredential,
    meaning: &Meaning<'_>,
) -> Result<Option<AllowedCredential>, NotReady> {
    if *meaning == Meaning::Ask {
        return Ok(None);
    }
    AllowedCredential::new(sent.clone(), meaning.identity())
        .map(Some)
        .ok_or(NotReady::NotUnderstood)
}

/// Whether two texts are one namespace or mount: the client writes them with or without a `/` at their
/// ends, and the settings as the user did.
fn same_path(one: &str, other: &str) -> bool {
    one.trim_matches('/') == other.trim_matches('/')
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use asya_connect_model::{FieldName, Host, KvPath, Port, VaultRole, VaultSigner};
    use asya_connect_settings::{Choice, FullPath, ServerCertificate};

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

    /// The server of [`settings`].
    static SERVER: LazyLock<VaultServer> = LazyLock::new(|| VaultServer {
        address: VaultAddress::new("https://vault.example.org").unwrap(),
        namespace: None,
        authority: None,
    });

    /// Settings with a server, and where these names lead.
    fn settings<const N: usize>(places: [(&str, CredentialPlace); N]) -> Settings {
        let mut settings = Settings::default();
        settings.hashicorp_vault.address = Some(SERVER.address.clone());
        settings.credentials = places
            .into_iter()
            .map(|(text, place)| (name(text), place))
            .collect();
        settings
    }

    fn own(name: &CredentialName, kind: CredentialKind) -> OwnEntry<'_> {
        OwnEntry {
            id: [7; 16],
            name,
            kind,
            key_file: None,
        }
    }

    fn places<'a>(settings: &'a Settings, own: OwnNames<'a>) -> Places<'a> {
        Places {
            settings,
            own,
            signed_in: Some(&SERVER),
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
            let meaning = Meaning::HashiCorpVault {
                server: &SERVER.address,
                namespace: None,
                mount: "kv",
                place,
            };
            assert_eq!(found, Ok(meaning));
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

    /// The whole file, or all of its `[credentials]`, cannot be read.
    #[test]
    fn while_the_settings_cannot_be_read_no_name_leads_to_the_own_vault() {
        let (admin, guest, used) = (name("admin"), name("guest"), name("used"));
        let key = KeyPath::new("~/.ssh/id_ed25519").unwrap();
        let entries = [OwnEntry {
            key_file: Some(key.as_str()),
            ..own(&admin, CredentialKind::KeyPassphrase)
        }];
        let mut settings = settings([("guest", CredentialPlace::Ask)]);
        settings.credentials_unknown = true;
        for own in [
            OwnNames::Open(&entries),
            OwnNames::Locked,
            OwnNames::NoVault,
        ] {
            let places = places(&settings, own);
            assert_eq!(places.named(&admin, SSH), Err(NotReady::NotUnderstood));
            assert_eq!(places.passphrase_of(&key), Err(NotReady::NotUnderstood));
            assert_eq!(
                places.permission(&sent("admin", CredentialService::Ssh)),
                Permission::NotKnown(NotReady::NotUnderstood)
            );
            // What was read before goes on.
            assert_eq!(places.named(&guest, SSH), Ok(Meaning::Ask));
            let list = places.list([&used]);
            for row in list.iter().filter(|row| *row.name != guest) {
                assert_eq!(row.place, ListedPlace::NotUnderstood);
                assert_eq!(row.hides_own, *row.name == admin);
            }
        }
    }

    fn sent(text: &str, service: CredentialService) -> SentCredential {
        SentCredential {
            credential: UsedCredential::Named(name(text)),
            service,
            host: Host::parse("db.example.org").unwrap(),
            port: Port::SSH,
        }
    }

    /// Everything that makes a name lead to another secret makes another permission of it.
    #[test]
    fn a_permission_is_for_the_secret_the_name_leads_to() {
        let bank = name("bank");
        let bank_sent = sent("bank", CredentialService::Ssh);
        let of = |settings: &Settings, own: OwnNames<'_>| match places(settings, own)
            .permission(&bank_sent)
        {
            Permission::Needed(allowed) => allowed,
            other => panic!("{other:?}"),
        };
        let in_vault = |change: fn(&mut Settings, &mut KvPlace)| {
            let mut settings = settings([]);
            let mut place = kv(CredentialKind::Password);
            change(&mut settings, &mut place);
            let place = CredentialPlace::HashiCorpVault(Box::new(place));
            settings.credentials.insert(name("bank"), place);
            of(&settings, OwnNames::Locked)
        };
        let none = settings([]);
        let entry = own(&bank, CredentialKind::Password);
        let replaced = OwnEntry {
            id: [8; 16],
            ..entry
        };
        let all = [
            of(&none, OwnNames::Open(&[entry])),
            of(&none, OwnNames::Open(&[replaced])),
            of(&none, OwnNames::Open(&[own(&bank, CredentialKind::SshKey)])),
            in_vault(|_, _| {}),
            in_vault(|settings, _| {
                settings.hashicorp_vault.kv_mount = Choice::Set(VaultMount::new("secret").unwrap());
            }),
            in_vault(|settings, _| {
                settings.hashicorp_vault.namespace =
                    Choice::Set(VaultNamespace::new("team").unwrap());
            }),
            in_vault(|settings, _| {
                settings.hashicorp_vault.address =
                    Some(VaultAddress::new("https://vault.example.net").unwrap());
            }),
            in_vault(|_, place| place.path = KvPath::new("ops/other").unwrap()),
            in_vault(|_, place| place.field = FieldName::new("root").unwrap()),
            in_vault(|_, place| place.user_field = Some(FieldName::new("user").unwrap())),
            in_vault(|_, place| place.user_field = Some(FieldName::new("login").unwrap())),
            in_vault(|_, place| place.kind = CredentialKind::SshKey),
        ];
        for (at, one) in all.iter().enumerate() {
            assert_eq!(one.sent(), &bank_sent);
            assert!(all.iter().skip(at + 1).all(|other| other != one));
        }
        // The same place written out is the same.
        let same = in_vault(|_, place| place.mount = Some(VaultMount::new("kv").unwrap()));
        assert_eq!(same, all[3]);
    }

    #[test]
    fn nothing_is_allowed_while_nobody_knows_what_it_is() {
        let settings = settings([
            ("guest", CredentialPlace::Ask),
            (
                "team",
                CredentialPlace::HashiCorpVault(Box::new(kv(CredentialKind::Password))),
            ),
        ]);
        let ssh = CredentialService::Ssh;
        let locked = places(&settings, OwnNames::Locked);
        let bank = sent("bank", ssh);
        let unknown = Permission::NotKnown;
        assert_eq!(locked.permission(&bank), unknown(NotReady::Locked));
        let none = places(&settings, OwnNames::NoVault);
        assert_eq!(none.permission(&bank), unknown(NotReady::NotSetUp));
        // A question needs no permission; what is in HashiCorp Vault is known before the sign-in.
        let guest = sent("guest", ssh);
        assert_eq!(none.permission(&guest), Permission::NotNeeded);
        let out = Places {
            signed_in: None,
            ..none
        };
        let team = sent("team", ssh);
        assert!(matches!(out.permission(&team), Permission::Needed(_)));
        assert_eq!(out.find(&team), Err(NotReady::SignedOut));
    }

    /// Signed in to one server, and the settings name another: in its address, its namespace, or who
    /// vouches for it.
    #[test]
    fn a_sign_in_counts_for_its_own_server_alone() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let changes: [&dyn Fn(&mut Settings); 3] = [
            &|settings| {
                settings.hashicorp_vault.address =
                    Some(VaultAddress::new("https://vault.example.net").unwrap());
            },
            &|settings| {
                settings.hashicorp_vault.namespace =
                    Choice::Set(VaultNamespace::new("team").unwrap());
            },
            &|settings| {
                let file = FullPath::new(format!("{root}ca.pem")).unwrap();
                settings.hashicorp_vault.server_certificate = ServerCertificate::File(file);
            },
        ];
        let team = name("team");
        let certificate = certificate(None, "ssh-client-signer");
        let of = |settings: &Settings| {
            let places = places(settings, OwnNames::NoVault);
            [
                places.named(&team, SSH).err(),
                places.find(&certificate).err(),
            ]
        };
        let place = || CredentialPlace::HashiCorpVault(Box::new(kv(CredentialKind::Password)));
        assert_eq!(of(&settings([("team", place())])), [None, None]);
        for change in changes {
            let mut settings = settings([("team", place())]);
            change(&mut settings);
            assert_eq!(of(&settings), [Some(NotReady::SignedOut); 2]);
        }
        let mut unread = settings([("team", place())]);
        unread.hashicorp_vault.kv_mount = Choice::NotUnderstood;
        assert_eq!(of(&unread), [Some(NotReady::ServerNotUnderstood); 2]);
        let list = places(&unread, OwnNames::NoVault).list([]);
        assert_eq!(list[0].place, ListedPlace::NotUnderstood);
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
            signed_in: None,
            ..places(&settings, OwnNames::NoVault)
        };
        let key = name("key");
        assert_eq!(
            signed_out.named(&key, RDP),
            Err(NotReady::WrongKind(SshKey))
        );
        assert_eq!(signed_out.named(&key, SSH), Err(NotReady::SignedOut));
    }

    /// A certificate for the role `ops`.
    fn certificate(namespace: Option<&str>, mount: &str) -> SentCredential {
        SentCredential {
            credential: UsedCredential::Certificate(VaultCertificate {
                signer: VaultSigner {
                    server: SERVER.address.clone(),
                    namespace: namespace.map(|text| VaultNamespace::new(text).unwrap()),
                    mount: VaultMount::new(mount).unwrap(),
                },
                role: VaultRole::new("ops").unwrap(),
            }),
            ..sent("any", CredentialService::Ssh)
        }
    }

    /// What local state says: all of these, or none.
    fn says(answer: bool) -> impl Fn(&AllowedCredential) -> Result<bool, &'static str> {
        move |_| Ok(answer)
    }

    /// The place comes out only with the permission for it.
    #[test]
    fn what_was_checked_is_what_is_fetched() {
        let bank = name("bank");
        let bank_sent = sent("bank", CredentialService::Ssh);
        let first = own(&bank, CredentialKind::Password);
        let second = OwnEntry {
            id: [8; 16],
            ..first
        };
        let none = settings([]);
        let (before, after) = ([first], [second]);
        let with_first = places(&none, OwnNames::Open(&before));
        let Permission::Needed(allowed) = with_first.permission(&bank_sent) else {
            panic!("the entry is there");
        };
        let is_allowed = |asked: &AllowedCredential| Ok::<_, &str>(*asked == allowed);
        let found = with_first.find(&bank_sent).unwrap();
        assert_eq!(
            found.if_allowed(is_allowed),
            Ok(IfAllowed::Yes(Meaning::Own(first)))
        );
        // Another entry has the name between the question and the sending.
        let found = places(&none, OwnNames::Open(&after));
        let found = found.find(&bank_sent).unwrap();
        let Ok(IfAllowed::No(asked)) = found.if_allowed(is_allowed) else {
            panic!("it was allowed for another secret");
        };
        assert_ne!(asked, allowed);
        // What local state cannot say is not an answer.
        let found = with_first.find(&bank_sent).unwrap();
        assert_eq!(found.if_allowed(|_| Err("busy")), Err("busy"));
    }

    #[test]
    fn a_question_is_sent_without_a_permission() {
        let settings = settings([("guest", CredentialPlace::Ask)]);
        let guest = sent("guest", CredentialService::Ssh);
        let found = places(&settings, OwnNames::Locked).find(&guest).unwrap();
        assert_eq!(
            found.if_allowed(says(false)),
            Ok(IfAllowed::Yes(Meaning::Ask))
        );
    }

    #[test]
    fn a_certificate_is_of_the_signer_that_was_asked_about() {
        let mut settings = settings([]);
        let sent = certificate(None, "ssh-client-signer");
        let with = places(&settings, OwnNames::Locked);
        let signer = with.signer().unwrap();
        assert_eq!(signer.server, &SERVER.address);
        assert_eq!(
            (signer.namespace, signer.mount, signer.life.minutes()),
            (None, "ssh-client-signer", 10)
        );
        let UsedCredential::Certificate(allowed) = &sent.credential else {
            panic!("a certificate");
        };
        let found = with.find(&sent).unwrap();
        assert_eq!(
            found.clone().if_allowed(says(false)),
            Ok(IfAllowed::No(
                AllowedCredential::new(sent.clone(), None).unwrap()
            ))
        );
        assert_eq!(
            found.if_allowed(says(true)),
            Ok(IfAllowed::Yes(Meaning::Certificate {
                certificate: allowed,
                life: signer.life,
            }))
        );
        for other in [
            certificate(Some("team/"), "ssh-client-signer"),
            certificate(None, "ssh"),
        ] {
            assert_eq!(with.find(&other), Err(NotReady::SignedOut));
        }

        // It is known who signs without being signed in; nobody signs then.
        let out = Places {
            signed_in: None,
            ..with
        };
        assert_eq!(out.signer(), Ok(signer));
        assert!(matches!(out.permission(&sent), Permission::Needed(_)));
        assert_eq!(out.find(&sent), Err(NotReady::SignedOut));
        let none = Settings::default();
        let without = places(&none, OwnNames::NoVault);
        assert_eq!(without.find(&sent), Err(NotReady::NoServer));

        // The client ends a namespace with a slash.
        settings.hashicorp_vault.namespace = Choice::Set(VaultNamespace::new("team").unwrap());
        let server = settings.hashicorp_vault.server().unwrap().unwrap();
        let with = Places {
            settings: &settings,
            own: OwnNames::NoVault,
            signed_in: Some(&server),
        };
        let sent = certificate(Some("team/"), "ssh-client-signer");
        assert!(with.find(&sent).is_ok());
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
