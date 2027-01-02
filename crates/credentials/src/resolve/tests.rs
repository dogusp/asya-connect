use std::collections::BTreeMap;
use std::fs;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use asya_connect_hashivault::{SecretText, SecretValue};
use asya_connect_model::{
    AllowedCredential, CredentialService, Host, KvPath, Port, SecretPlace, VaultAddress,
    VaultMount, VaultRole, VaultSigner,
};
use asya_connect_settings::{CredentialPlace, Settings, VaultServer};

use super::*;
use crate::key::tests::{
    PASSPHRASE, certified, ed25519, encrypted, encrypted_pkcs8, encrypted_public,
};
use crate::key::vectors::vector;
use crate::stores::{BoxFuture, KvAddress, Typed};

const ID: [u8; 16] = [7; 16];

/// Every store and the user, in memory. It counts what is fetched and asked.
struct World {
    settings: Settings,
    entries: Mutex<OwnEntries>,
    /// What the entry holds.
    secret: fn() -> Secret,
    allows: fn(&AllowedCredential) -> bool,
    signed_in: Mutex<Option<VaultServer>>,
    fields: Vec<(&'static str, &'static str)>,
    /// What the user types, in turn. `None` is Cancel, and so is the end.
    types: Mutex<Vec<&'static [u8]>>,
    fetched: AtomicU32,
    unlocks: AtomicU32,
    /// Whether the user unlocks the vault and signs in when they are asked.
    willing: bool,
    opens_to: Mutex<Option<OwnEntries>>,
}

impl World {
    fn new() -> Self {
        Self {
            settings: Settings::default(),
            entries: Mutex::new(OwnEntries::NoVault),
            secret: || unreachable!("nothing is in the vault"),
            allows: |_| true,
            signed_in: Mutex::new(None),
            fields: Vec::new(),
            types: Mutex::new(Vec::new()),
            fetched: AtomicU32::new(0),
            unlocks: AtomicU32::new(0),
            willing: false,
            opens_to: Mutex::new(None),
        }
    }

    fn with_entry(kind: CredentialKind, key_file: Option<&str>, secret: fn() -> Secret) -> Self {
        Self {
            entries: Mutex::new(OwnEntries::Open(vec![VaultEntry {
                id: ID,
                name: name("deploy"),
                kind,
                key_file: key_file.map(str::to_owned),
            }])),
            secret,
            ..Self::new()
        }
    }

    fn typing(mut self, types: &[&'static [u8]]) -> Self {
        self.types = Mutex::new(types.to_vec());
        self
    }

    fn fetched(&self) -> u32 {
        self.fetched.load(Ordering::Relaxed)
    }
}

impl Choices for World {
    fn settings(&self) -> Arc<Settings> {
        Arc::new(self.settings.clone())
    }

    fn is_allowed(&self, credential: &AllowedCredential) -> Result<bool, StoreError> {
        Ok((self.allows)(credential))
    }
}

impl OwnVault for World {
    fn entries(&self) -> OwnEntries {
        self.entries.lock().unwrap().clone()
    }

    fn secret(&self, id: [u8; 16]) -> BoxFuture<'_, Result<Secret, StoreError>> {
        assert_eq!(id, ID);
        self.fetched.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok((self.secret)()) })
    }
}

impl HashiCorpVault for World {
    fn signed_in(&self) -> Option<VaultServer> {
        self.signed_in.lock().unwrap().clone()
    }

    fn read<'a>(&'a self, from: &'a KvAddress) -> BoxFuture<'a, Result<KvSecret, StoreError>> {
        assert_eq!(from.path.as_str(), "ops/web");
        self.fetched.fetch_add(1, Ordering::Relaxed);
        let fields: BTreeMap<_, _> = self
            .fields
            .iter()
            .map(|(name, value)| {
                let value = SecretValue::Text(SecretText::copy_from(value));
                ((*name).to_owned(), value)
            })
            .collect();
        Box::pin(async move {
            Ok(KvSecret {
                fields,
                version: asya_connect_hashivault::VersionMetadata::default(),
            })
        })
    }

    /// Signs nothing that fits: gives the published certificate.
    fn sign<'a>(
        &'a self,
        _certificate: &'a VaultCertificate,
        request: &'a SignRequest,
    ) -> BoxFuture<'a, Result<UserCertificate, StoreError>> {
        assert_eq!(request.valid_principals, ["deploy"]);
        let Extensions::RoleDefault { accepted } = &request.extensions else {
            panic!("the role's own are taken");
        };
        assert!(accepted.contains("permit-agent-forwarding"));
        assert!(!accepted.contains("permit-X11-forwarding"));
        self.fetched.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            use base64ct::{Base64, Encoding};

            let blob = Base64::decode_vec(certified().1.split(' ').nth(1).unwrap()).unwrap();
            Ok(UserCertificate::from_wire(&blob).unwrap())
        })
    }
}

impl AskUser for World {
    fn passphrase<'a>(&'a self, _key: &'a KeyLabel, again: bool) -> BoxFuture<'a, Option<Typed>> {
        let mut types = self.types.lock().unwrap();
        let typed = (!types.is_empty()).then(|| types.remove(0));
        Box::pin(async move {
            Some(Typed {
                secret: SecretBytes::copy_from(typed?),
                keep: Some(KeepAs {
                    name: name(if again { "again" } else { "first" }),
                }),
            })
        })
    }

    fn unlock_vault<'a>(&'a self, _for_what: Option<&'a CredentialName>) -> BoxFuture<'a, bool> {
        self.unlocks.fetch_add(1, Ordering::Relaxed);
        if let (true, Some(open)) = (self.willing, self.opens_to.lock().unwrap().take()) {
            *self.entries.lock().unwrap() = open;
        }
        Box::pin(async move { self.willing })
    }

    fn set_up<'a>(&'a self, _name: &'a CredentialName) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.willing })
    }

    fn vault_sign_in(&self) -> BoxFuture<'_, bool> {
        if self.willing {
            *self.signed_in.lock().unwrap() = Some(server());
        }
        Box::pin(async move { self.willing })
    }
}

fn name(text: &str) -> CredentialName {
    CredentialName::new(text).unwrap()
}

fn server() -> VaultServer {
    VaultServer {
        address: VaultAddress::new("https://vault.example.org").unwrap(),
        namespace: None,
        authority: None,
    }
}

fn kv(kind: CredentialKind) -> KvPlace {
    KvPlace::new(
        KvPath::new("ops/web").unwrap(),
        kind,
        FieldName::new("value").unwrap(),
    )
}

fn in_kv(place: KvPlace, fields: &[(&'static str, &'static str)]) -> World {
    let mut settings = Settings::default();
    settings.hashicorp_vault.address = Some(server().address);
    settings.credentials.insert(
        name("deploy"),
        CredentialPlace::HashiCorpVault(Box::new(place)),
    );
    World {
        settings,
        fields: fields.to_vec(),
        willing: true,
        ..World::new()
    }
}

async fn resolve_in(
    world: &Arc<World>,
    home: Option<&Path>,
    sign_in: &SignInBy,
    user: Option<&UserName>,
) -> Result<SignIn, CredentialError> {
    let host = Host::parse("web-01.example.com").unwrap();
    let what = SignInWith {
        sign_in,
        user,
        service: CredentialService::Ssh,
        host: &host,
        port: Port::new(22).unwrap(),
        last: None,
        forwards: Forwards {
            agent: true,
            x11: false,
        },
    };
    credentials(world, home).resolve(&what, &**world).await
}

fn credentials(world: &Arc<World>, home: Option<&Path>) -> Credentials {
    Credentials::new(CredentialParts {
        choices: world.clone(),
        own: world.clone(),
        hashicorp: world.clone(),
        home: home.map(Path::to_owned),
        agent_variable: None,
    })
}

async fn resolve(world: &Arc<World>, sign_in: &SignInBy) -> Result<SignIn, CredentialError> {
    resolve_in(world, None, sign_in, None).await
}

fn by_name() -> SignInBy {
    SignInBy::Credential(name("deploy"))
}

fn password() -> Secret {
    Secret::Password {
        user: Some("deploy".to_owned()),
        password: SecretBytes::copy_from(b"correct horse"),
    }
}

fn keys(sign_in: SignIn) -> Vec<SigningKey> {
    match sign_in.with {
        Resolved::Keys(keys) => keys,
        _ => panic!("it signs in with keys"),
    }
}

#[tokio::test]
async fn a_password_is_fetched_from_the_own_vault() {
    let world = Arc::new(World::with_entry(CredentialKind::Password, None, password));
    let found = resolve(&world, &by_name()).await.unwrap();
    assert_eq!(found.user, Some(UserName::new("deploy").unwrap()));
    assert!(matches!(found.with, Resolved::Password(p) if p.expose_secret() == b"correct horse"));
    // The connection's own user wins.
    let root = UserName::new("root").unwrap();
    let found = resolve_in(&world, None, &by_name(), Some(&root)).await;
    assert_eq!(found.unwrap().user, Some(root));
}

/// The heart of it: no permission for this very place, no secret.
#[tokio::test]
async fn nothing_is_fetched_without_the_permission() {
    let refused = World {
        allows: |_| false,
        ..World::with_entry(CredentialKind::Password, None, password)
    };
    let world = Arc::new(refused);
    let Err(CredentialError::NotAllowed(needed)) = resolve(&world, &by_name()).await else {
        panic!("it was not allowed");
    };
    let place = SecretPlace::Own {
        entry: ID,
        kind: CredentialKind::Password,
    };
    assert_eq!(needed.secret(), Some(&place));
    assert_eq!(world.fetched(), 0);

    let refused = World {
        allows: |_| false,
        ..in_kv(kv(CredentialKind::Password), &[("value", "secret")])
    };
    let world = Arc::new(refused);
    assert!(matches!(
        resolve(&world, &by_name()).await,
        Err(CredentialError::NotAllowed(_))
    ));
    assert_eq!(world.fetched(), 0);
}

#[tokio::test]
async fn what_is_another_kind_by_now_is_not_used() {
    let world = World::with_entry(CredentialKind::SshKey, None, password);
    assert!(matches!(
        resolve(&Arc::new(world), &by_name()).await,
        Err(CredentialError::Store(StoreError::Gone))
    ));
    let empty = World::with_entry(CredentialKind::Password, None, || Secret::Password {
        user: None,
        password: SecretBytes::copy_from(b""),
    });
    assert!(matches!(
        resolve(&Arc::new(empty), &by_name()).await,
        Err(CredentialError::NoPassword)
    ));
}

#[tokio::test]
async fn the_vault_is_unlocked_first_and_asked_for_once() {
    let open = World::with_entry(CredentialKind::Password, None, password);
    let opens_to = open.entries.lock().unwrap().clone();
    let locked = || World {
        entries: Mutex::new(OwnEntries::Locked),
        secret: password,
        ..World::new()
    };
    let world = Arc::new(World {
        willing: true,
        opens_to: Mutex::new(Some(opens_to)),
        ..locked()
    });
    assert!(resolve(&world, &by_name()).await.is_ok());

    let world = Arc::new(locked());
    assert!(matches!(
        resolve(&world, &by_name()).await,
        Err(CredentialError::Cancelled)
    ));
    // "Unlocked", and still locked: an end, not a question for ever.
    let world = Arc::new(World {
        willing: true,
        ..locked()
    });
    assert!(matches!(
        resolve(&world, &by_name()).await,
        Err(CredentialError::NotReady(NotReady::Locked))
    ));
    assert_eq!(world.unlocks.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn hashicorp_vaults_fields_are_what_the_settings_say() {
    let mut place = kv(CredentialKind::Password);
    place.user_field = Some(FieldName::new("login").unwrap());
    let fields = [("value", "correct horse"), ("login", "deploy")];
    let world = Arc::new(in_kv(place.clone(), &fields));
    let found = resolve(&world, &by_name()).await.unwrap();
    assert_eq!(found.user, Some(UserName::new("deploy").unwrap()));
    assert!(matches!(found.with, Resolved::Password(p) if p.expose_secret() == b"correct horse"));

    let world = Arc::new(in_kv(place, &fields[..1]));
    let Err(error) = resolve(&world, &by_name()).await else {
        panic!("a field is missing");
    };
    assert_eq!(error.to_string(), "the secret has no field named login");
}

#[tokio::test]
async fn a_key_in_the_vault_comes_with_its_certificate_and_passphrase() {
    let world = World::with_entry(CredentialKind::SshKey, None, || Secret::SshKey {
        user: None,
        private_key: SecretBytes::copy_from(encrypted()),
        passphrase: Some(SecretBytes::copy_from(PASSPHRASE)),
        public_key: None,
        certificate: Some("not one".to_owned()),
    });
    let found = resolve(&Arc::new(world), &by_name()).await.unwrap();
    assert!(matches!(
        found.notes[..],
        [Note::Certificate(_, CertificateProblem::Unreadable)]
    ));
    let keys = keys(found);
    assert_eq!(keys.len(), 1);
    assert!(!keys[0].is_locked());
}

#[tokio::test]
async fn a_key_file_is_opened_with_three_tries() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("id"), encrypted()).unwrap();
    let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
    let try_it = async |types: &[&'static [u8]]| {
        let world = Arc::new(World::new().typing(types));
        resolve_in(&world, Some(home.path()), &by_file, None).await
    };
    let found = try_it(&[b"no", PASSPHRASE]).await.unwrap();
    assert_eq!(found.keep.len(), 1);
    assert_eq!(found.keep[0].name, name("again"));
    assert_eq!(found.keep[0].key_file, "~/id");
    assert_eq!(found.keep[0].passphrase.expose_secret(), PASSPHRASE);
    assert!(!keys(found)[0].is_locked());

    assert!(matches!(
        try_it(&[b"1", b"2", b"3", PASSPHRASE]).await,
        Err(CredentialError::TooManyTries(_))
    ));
    assert!(matches!(
        try_it(&[b"1"]).await,
        Err(CredentialError::Cancelled)
    ));
}

#[tokio::test]
async fn a_stored_passphrase_is_used_and_a_wrong_one_asked_about() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("id"), encrypted()).unwrap();
    let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
    let kind = CredentialKind::KeyPassphrase;
    let right = World::with_entry(kind, Some("~/id"), || Secret::KeyPassphrase {
        user: None,
        key_file: None,
        passphrase: SecretBytes::copy_from(PASSPHRASE),
    });
    let world = Arc::new(right);
    let found = resolve_in(&world, Some(home.path()), &by_file, None).await;
    assert!(found.unwrap().keep.is_empty());

    let wrong = World::with_entry(kind, Some("~/id"), || Secret::KeyPassphrase {
        user: None,
        key_file: None,
        passphrase: SecretBytes::copy_from(b"old"),
    });
    let world = Arc::new(wrong.typing(&[PASSPHRASE]));
    let found = resolve_in(&world, Some(home.path()), &by_file, None)
        .await
        .unwrap();
    assert!(matches!(found.notes[..], [Note::StoredPassphraseWrong(_)]));

    // The vault stays locked: the user can still type it.
    let locked = World {
        entries: Mutex::new(OwnEntries::Locked),
        ..World::new()
    };
    let world = Arc::new(locked.typing(&[PASSPHRASE]));
    let found = resolve_in(&world, Some(home.path()), &by_file, None)
        .await
        .unwrap();
    assert!(matches!(found.notes[..], [Note::StoredPassphraseUnread(_)]));
}

#[tokio::test]
async fn a_key_file_that_is_no_use_says_why() {
    let home = tempfile::tempdir().unwrap();
    let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
    let world = Arc::new(World::new());
    let problem = async || {
        let found = resolve_in(&world, Some(home.path()), &by_file, None).await;
        match found.err().unwrap() {
            CredentialError::Key {
                problem: FileProblem::Key(problem),
                ..
            } => problem,
            other => panic!("{other}"),
        }
    };
    assert_eq!(problem().await, KeyProblem::NotThere);
    fs::write(home.path().join("id"), encrypted_public()).unwrap();
    assert_eq!(problem().await, KeyProblem::IsPublic);
    fs::write(home.path().join("id"), b"hello").unwrap();
    assert_eq!(problem().await, KeyProblem::NotAKey);
    // Without a home folder it is not looked for where the program was started.
    assert!(matches!(
        resolve(&world, &by_file).await,
        Err(CredentialError::Path(_))
    ));
}

fn vault_certificate() -> SignInBy {
    SignInBy::VaultCertificate(VaultCertificate {
        signer: VaultSigner {
            server: server().address,
            namespace: None,
            mount: VaultMount::new("ssh-client-signer").unwrap(),
        },
        role: VaultRole::new("ops").unwrap(),
    })
}

#[tokio::test]
async fn a_certificate_for_another_key_is_not_used() {
    let mut world = in_kv(kv(CredentialKind::Password), &[]);
    world.settings.hashicorp_vault.ssh_mount =
        asya_connect_settings::Choice::Set(VaultMount::new("ssh-client-signer").unwrap());
    let world = Arc::new(world);
    let deploy = UserName::new("deploy").unwrap();
    let signed = resolve_in(&world, None, &vault_certificate(), Some(&deploy)).await;
    assert!(matches!(
        signed.err(),
        Some(CredentialError::Certificate(_))
    ));
    assert_eq!(world.fetched(), 1);
    // Nobody to sign for: nothing is asked of the server.
    assert!(matches!(
        resolve(&world, &vault_certificate()).await,
        Err(CredentialError::NoUser)
    ));
    assert_eq!(world.fetched(), 1);
}

fn as_openssh(files: Vec<PathBuf>) -> SignInBy {
    SignInBy::AsOpenSsh {
        files,
        certificates: Vec::new(),
        agent: WhichAgent::None,
        only_these: false,
    }
}

#[tokio::test]
async fn openssh_files_stay_locked_until_the_server_takes_them() {
    let home = tempfile::tempdir().unwrap();
    let at = |name: &str| home.path().join(name);
    fs::write(at("locked"), encrypted()).unwrap();
    fs::write(at("agents.pub"), ed25519().public.to_openssh().unwrap()).unwrap();
    fs::write(at("bad"), b"hello").unwrap();
    let files = vec![at("locked"), at("none"), at("agents.pub"), at("bad")];
    let world = Arc::new(World::new().typing(&[PASSPHRASE]));
    let found = resolve_in(&world, Some(home.path()), &as_openssh(files), None)
        .await
        .unwrap();
    assert_eq!(world.types.lock().unwrap().len(), 1, "nobody was asked");
    assert!(matches!(
        found.notes[..],
        [
            Note::KeyFile(_, FileProblem::Key(KeyProblem::NotThere)),
            Note::KeyFile(_, FileProblem::Key(KeyProblem::NotAKey))
        ]
    ));
    let Resolved::Agent(keys) = found.with else {
        panic!("the files wait for the session");
    };
    let offer = keys.with(Ok(None), SystemTime::now()).unwrap();
    let [key] = &offer.keys[..] else {
        panic!("one key is in a file");
    };
    assert!(key.is_locked());
    let all = credentials(&world, Some(home.path()));
    let (_, keep) = all.unlock(key, &*world).await.unwrap();
    assert!(!key.is_locked());
    assert_eq!(keep[0].key_file, "~/locked");
    // It is open: nobody is asked again.
    all.unlock(key, &*world).await.unwrap();
}

/// Such a file says nothing about its key until it is open.
#[tokio::test]
async fn a_key_nobody_knows_is_opened_first() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pkcs8");
    fs::write(&path, encrypted_pkcs8()).unwrap();
    let world = Arc::new(World::new().typing(&[PASSPHRASE]));
    let files = as_openssh(vec![path]);
    let found = resolve_in(&world, None, &files, None).await.unwrap();
    assert_eq!(found.keep.len(), 1);
    assert!(matches!(found.with, Resolved::Agent(_)));
}

#[tokio::test]
async fn no_error_has_a_secret_in_it() {
    let world = World::with_entry(CredentialKind::SshKey, None, || Secret::SshKey {
        user: None,
        private_key: SecretBytes::copy_from(b"correct horse"),
        passphrase: Some(SecretBytes::copy_from(b"battery staple")),
        public_key: None,
        certificate: None,
    });
    let error = resolve(&Arc::new(world), &by_name()).await.err().unwrap();
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("correct") && !text.contains("battery"));
        assert!(!text.contains(&format!("{:?}", b"correct horse")));
    }
    // A key that can be read has neither.
    assert!(key::read(vector("ssh-key/id_ed25519")).is_ok());
}
