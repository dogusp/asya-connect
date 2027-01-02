//! From how a connection signs in to what it signs in with (docs/SSH.md section 5.3).
//!
//! A stored secret is fetched only from the place that [`Places::find`] gave together with the user's
//! permission for it, and by what that answer holds: an entry's id, not its name.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use asya_connect_hashivault::{
    CertificateCheckError, Extensions, KvSecret, SignRequest, UserCertificate,
};
use asya_connect_hostkeys::PublicKey;
use asya_connect_model::{
    CredentialKind, CredentialName, FieldName, KeyPath, NotReady, SentCredential, UsedCredential,
    UserName, VaultCertificate,
};
use asya_connect_platform::agent::AgentAddress;
use asya_connect_settings::{CertificateLife, KvPlace};
use asya_connect_vault::{Secret, SecretBytes};
use tokio::task::spawn_blocking;

use crate::agent::UsersAgent;
use crate::error::{CredentialError, Note, ToKeep};
use crate::file::{self, CertificateProblem, FileProblem};
use crate::key::{self, KeyProblem, ReadKey};
use crate::label::{KeyFrom, KeyLabel};
use crate::offer::{AgentKeys, FileCertificate, FileKey, Files};
use crate::places::{IfAllowed, OwnNames, Places};
use crate::sign_in::{Forwards, Resolved, SignIn, SignInBy, SignInWith, WhichAgent};
use crate::signing::{HeldKey, SigningKey, Source};
use crate::stores::{
    AskUser, Choices, HashiCorpVault, KeepAs, OwnEntries, OwnVault, StoreError, VaultEntry, Where,
};

/// How often a passphrase is asked for (OpenSSH's `NumberOfPasswordPrompts`).
const MAX_TRIES: u32 = 3;

/// What [`Credentials`] works with.
pub struct CredentialParts {
    /// The settings, and what the user allowed.
    pub choices: Arc<dyn Choices>,
    /// The user's own vault.
    pub own: Arc<dyn OwnVault>,
    /// HashiCorp Vault or OpenBao.
    pub hashicorp: Arc<dyn HashiCorpVault>,
    /// The user's home folder, for `~/`.
    pub home: Option<PathBuf>,
    /// The value of `SSH_AUTH_SOCK`, read once when the program starts.
    pub agent_variable: Option<OsString>,
}

/// Gets what connections sign in with. It keeps nothing of it.
pub struct Credentials {
    parts: CredentialParts,
}

/// A secret that was fetched, with the user name that is stored with it.
struct Fetched {
    user: Option<UserName>,
    secret: FetchedSecret,
}

enum FetchedSecret {
    Password(SecretBytes),
    Key {
        private: SecretBytes,
        passphrase: Option<SecretBytes>,
        public: Option<String>,
        certificate: Option<String>,
    },
    Passphrase(SecretBytes),
}

impl FetchedSecret {
    fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::Key { .. } => CredentialKind::SshKey,
            Self::Passphrase(_) => CredentialKind::KeyPassphrase,
        }
    }
}

/// What the log and the vault get of a sign-in besides what it signs in with.
#[derive(Default)]
struct Beside {
    notes: Vec<Note>,
    keep: Vec<ToKeep>,
}

/// What has to come first, and what was done about it already: the same thing twice means that it did not
/// help.
#[derive(Default)]
struct Missing(Vec<NotReady>);

impl Credentials {
    /// With these parts.
    pub fn new(parts: CredentialParts) -> Self {
        Self { parts }
    }

    /// The user's agent, for forwarding it ([`crate::ForwardedAgent`]).
    pub fn users_agent(&self) -> UsersAgent {
        self.agent_at(AgentAddress::OfTheUser)
    }

    /// Gets what a connection signs in with, and asks the user for what is missing: to unlock their
    /// vault, to sign in to HashiCorp Vault, or for the passphrase of a key.
    ///
    /// The powers of the connection are approved before: a key file is a file of the user's that a shared
    /// source may have named. Whether a stored credential may be sent is asked again here.
    ///
    /// # Errors
    /// [`CredentialError`].
    pub async fn resolve(
        &self,
        what: &SignInWith<'_>,
        ask: &dyn AskUser,
    ) -> Result<SignIn, CredentialError> {
        let mut beside = Beside::default();
        let mut user = what.user.cloned();
        let with = match what.sign_in {
            SignInBy::Ask => Resolved::Ask,
            SignInBy::Agent => Resolved::Agent(AgentKeys {
                agent: Some(self.users_agent()),
                files: None,
                last: what.last,
            }),
            SignInBy::KeyFile(path) => Resolved::Keys(self.key_file(path, ask, &mut beside).await?),
            SignInBy::Credential(name) => {
                let sent = sent(what, UsedCredential::Named(name.clone()));
                match self.look(&sent, Some(name), ask).await? {
                    Where::Ask => Resolved::Ask,
                    place => {
                        let fetched = self.fetch(&place).await?;
                        user = user.or(fetched.user);
                        match fetched.secret {
                            FetchedSecret::Password(password) if password.is_empty() => {
                                return Err(CredentialError::NoPassword);
                            }
                            FetchedSecret::Password(password) => Resolved::Password(password),
                            FetchedSecret::Key {
                                private,
                                passphrase,
                                public,
                                certificate,
                            } => {
                                let read = blocking(move || -> Result<ReadKey, KeyProblem> {
                                    let key = key::read(private.expose_secret())?;
                                    Ok(key.or_beside(|| {
                                        PublicKey::from_openssh(public.as_deref()?).ok()
                                    }))
                                });
                                let from = KeyFrom::Credential(name.clone());
                                let label = KeyLabel { from, public: None };
                                let key = read
                                    .await?
                                    .map_err(|problem| CredentialError::key(&label, problem))?;
                                let held =
                                    HeldKey::new(key, Vec::new()).with_passphrase(passphrase);
                                let certificate = certificate.map(|line| {
                                    file::certificate(line.as_bytes(), SystemTime::now())
                                });
                                Resolved::Keys(
                                    self.keys(label, held, certificate, ask, &mut beside)
                                        .await?,
                                )
                            }
                            FetchedSecret::Passphrase(_) => {
                                let kind = CredentialKind::KeyPassphrase;
                                return Err(NotReady::WrongKind(kind).into());
                            }
                        }
                    }
                }
            }
            SignInBy::VaultCertificate(certificate) => {
                let sent = sent(what, UsedCredential::Certificate(certificate.clone()));
                let Where::Certificate(life) = self.look(&sent, None, ask).await? else {
                    return Err(NotReady::NotUnderstood.into());
                };
                let user = user.as_ref().ok_or(CredentialError::NoUser)?;
                let key = self
                    .certificate(certificate, life, user, what.forwards)
                    .await?;
                Resolved::Keys(vec![key])
            }
            SignInBy::AsOpenSsh {
                files,
                certificates,
                agent,
                only_these,
            } => {
                let mut named = self
                    .files(files.clone(), certificates.clone(), ask, &mut beside)
                    .await?;
                named.only_these = *only_these;
                let agent = match agent {
                    WhichAgent::Users => Some(self.users_agent()),
                    WhichAgent::At(address) => Some(self.agent_at(address.clone())),
                    WhichAgent::None => None,
                };
                Resolved::Agent(AgentKeys {
                    agent,
                    files: Some(named),
                    last: what.last,
                })
            }
        };
        Ok(SignIn {
            user,
            with,
            notes: beside.notes,
            keep: beside.keep,
        })
    }

    /// Opens a key that the server takes and that is still locked ([`SigningKey::is_locked`]): with the
    /// passphrase that is stored with it or for its file, or the one the user types. Gives what to write into
    /// the log and what to keep.
    ///
    /// When this key can't be opened the next one can still be tried, as OpenSSH does, save after
    /// [`CredentialError::Interrupted`].
    ///
    /// # Errors
    /// [`CredentialError`].
    pub async fn unlock(
        &self,
        key: &SigningKey,
        ask: &dyn AskUser,
    ) -> Result<(Vec<Note>, Vec<ToKeep>), CredentialError> {
        let mut beside = Beside::default();
        if let Some(held) = key.held() {
            self.open_held(held, key.label(), ask, &mut beside).await?;
        }
        Ok((beside.notes, beside.keep))
    }

    fn agent_at(&self, address: AgentAddress) -> UsersAgent {
        UsersAgent::new(address, self.parts.agent_variable.clone())
    }

    /// Answers a question about where things are, as they are now.
    fn with_places<T>(&self, question: impl FnOnce(&Places<'_>) -> T) -> T {
        let settings = self.parts.choices.settings();
        let entries = self.parts.own.entries();
        let signed_in = self.parts.hashicorp.signed_in();
        let borrowed: Vec<_>;
        let own = match &entries {
            OwnEntries::NoVault => OwnNames::NoVault,
            OwnEntries::Locked => OwnNames::Locked,
            OwnEntries::Open(entries) => {
                borrowed = entries.iter().map(VaultEntry::borrowed).collect();
                OwnNames::Open(&borrowed)
            }
        };
        question(&Places {
            settings: &settings,
            own,
            signed_in: signed_in.as_ref(),
        })
    }

    /// Where a credential is, if it may be sent.
    async fn look(
        &self,
        sent: &SentCredential,
        name: Option<&CredentialName>,
        ask: &dyn AskUser,
    ) -> Result<Where, CredentialError> {
        let mut missing = Missing::default();
        loop {
            let found = self.with_places(|places| -> Result<_, CredentialError> {
                let found = match places.find(sent) {
                    Ok(found) => found,
                    Err(first) => return Ok(Err(first)),
                };
                match found.if_allowed(|needed| self.parts.choices.is_allowed(needed))? {
                    IfAllowed::Yes(meaning) => Ok(Ok(Where::from(meaning))),
                    IfAllowed::No(needed) => Err(CredentialError::NotAllowed(Box::new(needed))),
                }
            })?;
            match found {
                Ok(place) => return Ok(place),
                Err(first) => missing.ask(first, name, ask).await?,
            }
        }
    }

    /// Fetches what is at a place that [`Credentials::look`] or [`Credentials::stored_passphrase`] found.
    async fn fetch(&self, place: &Where) -> Result<Fetched, CredentialError> {
        let (fetched, kind) = match place {
            Where::Own(id, kind) => (of_own(self.parts.own.secret(*id).await?)?, *kind),
            Where::Kv(place) => {
                let (address, place) = &**place;
                let secret = self.parts.hashicorp.read(address).await?;
                (of_kv(&secret, place)?, place.kind)
            }
            Where::Ask | Where::Certificate(_) => return Err(NotReady::NotUnderstood.into()),
        };
        // It was allowed as one of this kind.
        if fetched.secret.kind() == kind {
            Ok(fetched)
        } else {
            Err(StoreError::Gone.into())
        }
    }

    /// The keys to offer of a private one. It stays locked until the server takes it. Only one that says
    /// nowhere which key it is has to be opened first, as there is nothing to offer else.
    async fn keys(
        &self,
        mut label: KeyLabel,
        held: HeldKey,
        certificate: Option<Result<UserCertificate, CertificateProblem>>,
        ask: &dyn AskUser,
        beside: &mut Beside,
    ) -> Result<Vec<SigningKey>, CredentialError> {
        let held = Arc::new(held);
        label.public = held.public();
        if label.public.is_none() {
            self.open_held(&held, &label, ask, beside).await?;
        }
        keys_of(label, &held, certificate, beside)
    }

    async fn key_file(
        &self,
        path: &KeyPath,
        ask: &dyn AskUser,
        beside: &mut Beside,
    ) -> Result<Vec<SigningKey>, CredentialError> {
        // Without one, only a path below it is refused.
        let home = self.parts.home.as_deref().unwrap_or(Path::new(""));
        let at = path.to_open(home).map_err(CredentialError::Path)?;
        let label = KeyLabel {
            from: KeyFrom::file(path),
            public: None,
        };
        let (at, loaded) = blocking(move || {
            let loaded = file::load(&at, SystemTime::now());
            (at, loaded)
        })
        .await?;
        let loaded = loaded.map_err(|problem| CredentialError::key(&label, problem))?;
        if loaded.is_open_to_others {
            beside.notes.push(Note::OpenToOthers(at));
        }
        let held = HeldKey::new(loaded.key, vec![path.clone()]);
        self.keys(label, held, loaded.certificate, ask, beside)
            .await
    }

    /// The files of `~/.ssh/config`. Their keys stay locked until the server takes one, as the agent may
    /// have it open. Only a key that says nowhere which one it is has to be opened first, and when that fails
    /// the others go on, as with OpenSSH.
    async fn files(
        &self,
        paths: Vec<PathBuf>,
        certificates: Vec<PathBuf>,
        ask: &dyn AskUser,
        beside: &mut Beside,
    ) -> Result<Files, CredentialError> {
        let now = SystemTime::now();
        let (loaded, certificates) = blocking(move || {
            let keys: Vec<_> = paths
                .into_iter()
                .map(|path| {
                    let key = file::load(&path, now);
                    let public = match key {
                        Err(_) => file::load_public(&path),
                        Ok(_) => None,
                    };
                    (path, key, public)
                })
                .collect();
            let certificates: Vec<_> = certificates
                .into_iter()
                .map(|path| {
                    let certificate = file::load_certificate(&path, now);
                    (path, certificate)
                })
                .collect();
            (keys, certificates)
        })
        .await?;

        let mut files = Files::default();
        for (path, certificate) in certificates {
            match certificate {
                Ok(Ok(certificate)) => {
                    files
                        .certificates
                        .push(FileCertificate { path, certificate });
                }
                Ok(Err(problem)) => beside
                    .notes
                    .push(Note::CertificateFile(path, Some(problem))),
                Err(problem) => beside.notes.push(Note::KeyFile(path, problem)),
            }
        }
        for (path, loaded, public) in loaded {
            let mut label = KeyLabel {
                from: KeyFrom::File(path.display().to_string()),
                public: None,
            };
            let loaded = match (loaded, public) {
                (Ok(loaded), _) => loaded,
                // The agent has the private one.
                (
                    Err(FileProblem::Key(KeyProblem::NotThere | KeyProblem::IsPublic)),
                    Some(public),
                ) => {
                    label.public = Some(public.clone());
                    add(
                        &mut files,
                        FileKey {
                            label,
                            public,
                            held: None,
                        },
                    );
                    continue;
                }
                (Err(problem), _) => {
                    beside.notes.push(Note::KeyFile(path, problem));
                    continue;
                }
            };
            if loaded.is_open_to_others {
                beside.notes.push(Note::OpenToOthers(path.clone()));
            }
            let held = Arc::new(HeldKey::new(loaded.key, self.names_of(&path)));
            label.public = held.public();
            if label.public.is_none() {
                match self.open_held(&held, &label, ask, beside).await {
                    Ok(()) => label.public = held.public(),
                    Err(CredentialError::Interrupted) => return Err(CredentialError::Interrupted),
                    Err(error) => {
                        beside.notes.push(Note::NotOpened(label, Box::new(error)));
                        continue;
                    }
                }
            }
            let Some(public) = label.public.clone() else {
                beside
                    .notes
                    .push(Note::KeyFile(path, KeyProblem::Damaged.into()));
                continue;
            };
            match loaded.certificate {
                Some(Ok(certificate)) if *certificate.key() == public => {
                    files.certificates.push(FileCertificate {
                        path: path.clone(),
                        certificate,
                    });
                }
                Some(Ok(_)) => beside.notes.push(Note::Certificate(
                    label.clone(),
                    CertificateProblem::AnotherKey,
                )),
                Some(Err(problem)) => {
                    beside.notes.push(Note::Certificate(label.clone(), problem));
                }
                None => {}
            }
            add(
                &mut files,
                FileKey {
                    label,
                    public,
                    held: Some(held),
                },
            );
        }
        Ok(files)
    }

    /// The names a credential can know a key file by: in full, and from the home folder.
    fn names_of(&self, path: &Path) -> Vec<KeyPath> {
        let below_home = self
            .parts
            .home
            .as_deref()
            .and_then(|home| path.strip_prefix(home).ok())
            .and_then(|rest| {
                let parts: Option<Vec<&str>> = rest.iter().map(std::ffi::OsStr::to_str).collect();
                Some(format!("~/{}", parts?.join("/")))
            });
        let full = path.to_str().map(str::to_owned);
        below_home
            .into_iter()
            .chain(full)
            .filter_map(|name| KeyPath::new(name).ok())
            .collect()
    }

    /// Opens a key with the passphrase that is stored with it or for its file, or the one the user types.
    async fn open_held(
        &self,
        held: &HeldKey,
        label: &KeyLabel,
        ask: &dyn AskUser,
        beside: &mut Beside,
    ) -> Result<(), CredentialError> {
        if !held.is_locked() {
            return Ok(());
        }
        if let Some(passphrase) = held.stored() {
            let tried = try_stored(held, label, &passphrase, beside).await;
            held.forget_stored();
            tried?;
            if !held.is_locked() {
                return Ok(());
            }
        }
        match self.stored_passphrase(&held.files, ask).await {
            Ok(Some(passphrase)) => {
                try_stored(held, label, &Arc::new(passphrase), beside).await?;
            }
            Ok(None) => {}
            // The user can type it.
            Err(error) => beside
                .notes
                .push(Note::StoredPassphraseUnread(Box::new(error))),
        }
        if !held.is_locked() {
            return Ok(());
        }
        for tried in 0..MAX_TRIES {
            let typed = ask
                .passphrase(label, tried > 0)
                .await
                .ok_or(CredentialError::Cancelled)?;
            let passphrase = Arc::new(typed.secret);
            if !open_with(held, label, &passphrase).await? {
                continue;
            }
            if let (Some(KeepAs { name }), Some(file)) = (typed.keep, held.files.first()) {
                beside.keep.push(ToKeep {
                    name,
                    key_file: file.as_str().to_owned(),
                    passphrase: SecretBytes::copy_from(passphrase.expose_secret()),
                });
            }
            return Ok(());
        }
        Err(CredentialError::TooManyTries(Box::new(label.clone())))
    }

    /// The passphrase that is stored for a key file, by the first of its names that has one.
    async fn stored_passphrase(
        &self,
        names: &[KeyPath],
        ask: &dyn AskUser,
    ) -> Result<Option<SecretBytes>, CredentialError> {
        let mut missing = Missing::default();
        let place = loop {
            let found = self.with_places(|places| -> Result<_, NotReady> {
                for name in names {
                    if let Some(meaning) = places.passphrase_of(name)? {
                        return Ok(Some(Where::from(meaning)));
                    }
                }
                Ok(None)
            });
            match found {
                Ok(Some(place)) => break place,
                Ok(None) => return Ok(None),
                Err(first) => missing.ask(first, None, ask).await?,
            }
        };
        match self.fetch(&place).await?.secret {
            FetchedSecret::Passphrase(passphrase) => Ok(Some(passphrase)),
            FetchedSecret::Password(_) | FetchedSecret::Key { .. } => Err(StoreError::Gone.into()),
        }
    }

    /// A new key, and a certificate for it: for this connection, and never written anywhere.
    async fn certificate(
        &self,
        certificate: &VaultCertificate,
        life: CertificateLife,
        user: &UserName,
        forwards: Forwards,
    ) -> Result<SigningKey, CredentialError> {
        let key = key::fresh().ok_or(CredentialError::Random)?;
        let public = key.public.clone();
        let mut request = SignRequest::new(public.clone(), vec![user.as_str().to_owned()]);
        request.ttl = Some(life.duration());
        let mut accepted = vec!["permit-pty", "permit-port-forwarding"];
        if forwards.agent {
            accepted.push("permit-agent-forwarding");
        }
        if forwards.x11 {
            accepted.push("permit-X11-forwarding");
        }
        let accepted: BTreeSet<String> = accepted.into_iter().map(String::from).collect();
        request.extensions = Extensions::RoleDefault { accepted };
        let signed = self.parts.hashicorp.sign(certificate, &request).await?;
        // Its client checked it in another process, which reads a server's answers.
        signed.check(&request, None, SystemTime::now())?;
        let label = KeyLabel {
            from: KeyFrom::Certificate(certificate.role.clone()),
            public: None,
        };
        let held = Arc::new(HeldKey::new(ReadKey::Open(key), Vec::new()));
        SigningKey::new(label, public, Some(signed), Source::Held(held))
            .ok_or(CertificateCheckError::Unreadable.into())
    }
}

impl Missing {
    /// Has the user do what has to come first.
    async fn ask(
        &mut self,
        first: NotReady,
        name: Option<&CredentialName>,
        ask: &dyn AskUser,
    ) -> Result<(), CredentialError> {
        if self.0.contains(&first) {
            return Err(first.into());
        }
        self.0.push(first);
        let done = match (first, name) {
            (NotReady::Locked, name) => ask.unlock_vault(name).await,
            (NotReady::NotSetUp, Some(name)) => ask.set_up(name).await,
            (NotReady::SignedOut, _) => ask.vault_sign_in().await,
            _ => return Err(first.into()),
        };
        if done {
            Ok(())
        } else {
            Err(CredentialError::Cancelled)
        }
    }
}

fn sent(what: &SignInWith<'_>, credential: UsedCredential) -> SentCredential {
    SentCredential {
        credential,
        service: what.service,
        host: what.host.clone(),
        port: what.port,
    }
}

/// Runs what blocks, or calculates for long, on a thread of its own.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, CredentialError> {
    spawn_blocking(work)
        .await
        .map_err(|_| CredentialError::Interrupted)
}

async fn try_stored(
    held: &HeldKey,
    label: &KeyLabel,
    passphrase: &Arc<SecretBytes>,
    beside: &mut Beside,
) -> Result<(), CredentialError> {
    if !open_with(held, label, passphrase).await? {
        beside
            .notes
            .push(Note::StoredPassphraseWrong(label.clone()));
    }
    Ok(())
}

/// Whether the passphrase opened the key.
async fn open_with(
    held: &HeldKey,
    label: &KeyLabel,
    passphrase: &Arc<SecretBytes>,
) -> Result<bool, CredentialError> {
    match held
        .unlock(passphrase)
        .await
        .ok_or(CredentialError::Interrupted)?
    {
        Ok(()) => Ok(true),
        Err(KeyProblem::WrongPassphrase) => Ok(false),
        Err(problem) => Err(CredentialError::key(label, problem)),
    }
}

/// A key that is known, with its certificate first if it has one that fits.
fn keys_of(
    mut label: KeyLabel,
    held: &Arc<HeldKey>,
    certificate: Option<Result<UserCertificate, CertificateProblem>>,
    beside: &mut Beside,
) -> Result<Vec<SigningKey>, CredentialError> {
    let damaged = || CredentialError::key(&label, KeyProblem::Damaged);
    let public = held.public().ok_or_else(damaged)?;
    label.public = Some(public.clone());
    let source = Source::Held(Arc::clone(held));
    let mut keys = Vec::new();
    match certificate {
        Some(Ok(certificate)) if *certificate.key() == public => {
            keys.extend(SigningKey::new(
                label.clone(),
                public.clone(),
                Some(certificate),
                source.clone(),
            ));
        }
        Some(Ok(_)) => beside.notes.push(Note::Certificate(
            label.clone(),
            CertificateProblem::AnotherKey,
        )),
        Some(Err(problem)) => beside.notes.push(Note::Certificate(label.clone(), problem)),
        None => {}
    }
    keys.extend(SigningKey::new(label, public, None, source));
    Ok(keys)
}

/// Adds a key unless another file has it too.
fn add(files: &mut Files, key: FileKey) {
    match files
        .keys
        .iter_mut()
        .find(|known| known.public == key.public)
    {
        Some(known) if known.held.is_none() => *known = key,
        Some(_) => {}
        None => files.keys.push(key),
    }
}

fn user_name(text: Option<&str>) -> Result<Option<UserName>, CredentialError> {
    text.filter(|text| !text.is_empty())
        .map(UserName::new)
        .transpose()
        .map_err(CredentialError::BadUser)
}

fn of_own(secret: Secret) -> Result<Fetched, CredentialError> {
    let (user, secret) = match secret {
        Secret::Password { user, password } => (user, FetchedSecret::Password(password)),
        Secret::SshKey {
            user,
            private_key,
            passphrase,
            public_key,
            certificate,
        } => (
            user,
            FetchedSecret::Key {
                private: private_key,
                passphrase,
                public: public_key,
                certificate,
            },
        ),
        Secret::KeyPassphrase {
            user, passphrase, ..
        } => (user, FetchedSecret::Passphrase(passphrase)),
        _ => return Err(NotReady::WrongKind(CredentialKind::Token).into()),
    };
    Ok(Fetched {
        user: user_name(user.as_deref())?,
        secret,
    })
}

fn of_kv(secret: &KvSecret, place: &KvPlace) -> Result<Fetched, CredentialError> {
    let field = |name: &FieldName| {
        secret
            .fields
            .get(name.as_str())
            .map(|value| value.expose_secret())
            .ok_or_else(|| CredentialError::NoField(name.clone()))
    };
    let value = SecretBytes::copy_from(field(&place.field)?.as_bytes());
    let user = match &place.user_field {
        Some(name) => user_name(Some(field(name)?))?,
        None => place.user.clone(),
    };
    let secret = match place.kind {
        CredentialKind::Password => FetchedSecret::Password(value),
        CredentialKind::SshKey => FetchedSecret::Key {
            private: value,
            passphrase: match &place.passphrase_field {
                Some(name) => Some(SecretBytes::copy_from(field(name)?.as_bytes())),
                None => None,
            },
            public: None,
            certificate: None,
        },
        CredentialKind::KeyPassphrase => FetchedSecret::Passphrase(value),
        CredentialKind::Token => return Err(NotReady::WrongKind(CredentialKind::Token).into()),
    };
    Ok(Fetched { user, secret })
}

#[cfg(test)]
mod tests;
