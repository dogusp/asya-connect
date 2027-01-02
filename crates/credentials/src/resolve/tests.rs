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
use crate::key::OpenKey;
use crate::key::tests::{
    PASSPHRASE, certified, contradicting_pkcs8, ed25519, encrypted, encrypted_pkcs8,
    encrypted_public, unlocked,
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

/// Writes a file that nobody else can read, as `ssh-keygen` does: others are a note of their own.
fn write(path: PathBuf, text: impl AsRef<[u8]>) {
    fs::write(&path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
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
    let world = Arc::new(World::with_entry(CredentialKind::SshKey, None, || {
        Secret::SshKey {
            user: None,
            private_key: SecretBytes::copy_from(encrypted()),
            passphrase: Some(SecretBytes::copy_from(PASSPHRASE)),
            public_key: None,
            certificate: Some("not one".to_owned()),
        }
    }));
    let found = resolve(&world, &by_name()).await.unwrap();
    assert!(matches!(
        found.notes[..],
        [Note::Certificate(_, CertificateProblem::Unreadable)]
    ));
    let keys = keys(found);
    assert_eq!(keys.len(), 1);
    // It opens when the server takes it, with the passphrase it came with: nobody is asked.
    assert!(keys[0].is_locked());
    let (notes, keep) = credentials(&world, None)
        .unlock(&keys[0], &*world)
        .await
        .unwrap();
    assert!(notes.is_empty() && keep.is_empty());
    assert!(!keys[0].is_locked());
}

/// The passphrase in the entry is an old one: it is tried once, and the user is asked from then on.
#[tokio::test]
async fn a_wrong_passphrase_in_the_vault_is_tried_once() {
    let world = World::with_entry(CredentialKind::SshKey, None, || Secret::SshKey {
        user: None,
        private_key: SecretBytes::copy_from(encrypted()),
        passphrase: Some(SecretBytes::copy_from(b"old")),
        public_key: None,
        certificate: None,
    });
    let world = Arc::new(world);
    let found = resolve(&world, &by_name()).await.unwrap();
    let keys = keys(found);
    let all = credentials(&world, None);
    assert!(matches!(
        all.unlock(&keys[0], &*world).await,
        Err(CredentialError::Cancelled)
    ));
    assert!(keys[0].held().unwrap().stored().is_none());
    world.types.lock().unwrap().push(PASSPHRASE);
    let (notes, _) = all.unlock(&keys[0], &*world).await.unwrap();
    assert!(notes.is_empty());
    assert!(!keys[0].is_locked());
}

/// PKCS#8 says nothing about its key. In the vault the public half may be beside it.
#[tokio::test]
async fn a_key_in_the_vault_that_says_nothing_is_opened_first() {
    let found = async |secret: fn() -> Secret| {
        let world = World::with_entry(CredentialKind::SshKey, None, secret);
        keys(resolve(&Arc::new(world), &by_name()).await.unwrap()).remove(0)
    };
    let opened = found(|| pkcs8_entry(None)).await;
    assert!(!opened.is_locked());
    assert_eq!(*opened.public(), pkcs8_public());

    let waits = found(|| pkcs8_entry(Some(pkcs8_public().to_openssh().unwrap()))).await;
    assert!(waits.is_locked());
    assert_eq!(*waits.public(), pkcs8_public());
}

#[tokio::test]
async fn a_key_file_is_opened_with_three_tries() {
    let home = tempfile::tempdir().unwrap();
    write(home.path().join("id"), encrypted());
    let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
    let try_it = async |types: &[&'static [u8]]| {
        let world = Arc::new(World::new().typing(types));
        let found = resolve_in(&world, Some(home.path()), &by_file, None).await;
        let key = keys(found.unwrap()).remove(0);
        // It is offered first, and nobody types a passphrase for a key that the server doesn't take.
        assert!(key.is_locked());
        assert_eq!(world.types.lock().unwrap().len(), types.len());
        let all = credentials(&world, Some(home.path()));
        let unlocked = all.unlock(&key, &*world).await;
        assert_eq!(key.is_locked(), unlocked.is_err());
        unlocked.map(|(_, keep)| keep)
    };
    let keep = try_it(&[b"no", PASSPHRASE]).await.unwrap();
    assert_eq!(keep.len(), 1);
    assert_eq!(keep[0].name, name("again"));
    assert_eq!(keep[0].key_file, "~/id");
    assert_eq!(keep[0].passphrase.expose_secret(), PASSPHRASE);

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
    write(home.path().join("id"), encrypted());
    let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
    let unlock = async |world: World| {
        let world = Arc::new(world);
        let found = resolve_in(&world, Some(home.path()), &by_file, None).await;
        let found = found.unwrap();
        assert!(found.notes.is_empty() && found.keep.is_empty());
        assert_eq!(world.fetched(), 0, "the server took nothing yet");
        let key = keys(found).remove(0);
        let all = credentials(&world, Some(home.path()));
        let unlocked = all.unlock(&key, &*world).await.unwrap();
        assert!(!key.is_locked());
        unlocked
    };
    let kind = CredentialKind::KeyPassphrase;
    let right = World::with_entry(kind, Some("~/id"), || Secret::KeyPassphrase {
        user: None,
        key_file: None,
        passphrase: SecretBytes::copy_from(PASSPHRASE),
    });
    let (notes, keep) = unlock(right).await;
    assert!(notes.is_empty() && keep.is_empty());

    let wrong = World::with_entry(kind, Some("~/id"), || Secret::KeyPassphrase {
        user: None,
        key_file: None,
        passphrase: SecretBytes::copy_from(b"old"),
    });
    let (notes, _) = unlock(wrong.typing(&[PASSPHRASE])).await;
    assert!(matches!(notes[..], [Note::StoredPassphraseWrong(_)]));

    // The vault stays locked: the user can still type it.
    let locked = World {
        entries: Mutex::new(OwnEntries::Locked),
        ..World::new()
    };
    let (notes, _) = unlock(locked.typing(&[PASSPHRASE])).await;
    assert!(matches!(notes[..], [Note::StoredPassphraseUnread(_)]));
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
    write(home.path().join("id"), encrypted_public());
    assert_eq!(problem().await, KeyProblem::IsPublic);
    write(home.path().join("id"), b"hello");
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
    write(at("locked"), encrypted());
    write(at("agents.pub"), ed25519().public.to_openssh().unwrap());
    write(at("bad"), b"hello");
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

/// The public half of the published key in PKCS#8, which the encrypted ones are too.
fn pkcs8_public() -> PublicKey {
    unlocked(vector("pkcs8/ed25519-priv-pkcs8v1.pem")).public
}

fn pkcs8_entry(public_key: Option<String>) -> Secret {
    Secret::SshKey {
        user: None,
        private_key: SecretBytes::copy_from(encrypted_pkcs8()),
        passphrase: Some(SecretBytes::copy_from(PASSPHRASE)),
        public_key,
        certificate: None,
    }
}

/// A certificate for `key` by a new authority, in its one line.
fn certificate_for(key: &OpenKey) -> String {
    let public = key.private.public_key().key_data().clone();
    let mut made = ssh_key::certificate::Builder::new(vec![1; 32], public, 0, u64::MAX).unwrap();
    made.key_id("deploy").unwrap();
    made.valid_principal("deploy").unwrap();
    made.sign(&ed25519().private).unwrap().to_openssh().unwrap()
}

/// Which key it is shows only once it is open, so its certificate is held against it then.
#[tokio::test]
async fn a_certificate_beside_a_key_that_says_nothing_is_compared_once_it_is_open() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("id");
    write(path.clone(), encrypted_pkcs8());
    let right = unlocked(vector("pkcs8/ed25519-priv-pkcs8v1.pem"));
    for (line, fits) in [
        (certificate_for(&right), true),
        (certificate_for(&ed25519()), false),
    ] {
        write(home.path().join("id-cert.pub"), line);
        let by_file = SignInBy::KeyFile(KeyPath::new("~/id").unwrap());
        for sign_in in [by_file, as_openssh(vec![path.clone()])] {
            let world = Arc::new(World::new().typing(&[PASSPHRASE]));
            let found = resolve_in(&world, Some(home.path()), &sign_in, None)
                .await
                .unwrap();
            let another = matches!(
                found.notes[..],
                [Note::Certificate(_, CertificateProblem::AnotherKey)]
            );
            assert_eq!(another, !fits);
            assert_eq!(found.notes.is_empty(), fits);
            let keys = match found.with {
                Resolved::Keys(keys) => keys,
                Resolved::Agent(keys) => keys.with(Ok(None), SystemTime::now()).unwrap().keys,
                _ => panic!("it signs in with keys"),
            };
            assert_eq!(keys[0].certificate().is_some(), fits);
            assert!(keys.iter().all(|key| *key.public() == right.public));
        }
    }
}

/// As OpenSSH: a key of the configuration that can't be opened is left out, and the next one is tried.
#[tokio::test]
async fn a_file_that_stays_locked_does_not_end_the_others() {
    let home = tempfile::tempdir().unwrap();
    let at = |name: &str| home.path().join(name);
    write(at("first"), encrypted_pkcs8());
    write(at("second"), vector("ssh-key/id_ed25519"));
    let files = as_openssh(vec![at("first"), at("second")]);
    let try_it = async |types: &[&'static [u8]]| {
        let world = Arc::new(World::new().typing(types));
        let found = resolve_in(&world, Some(home.path()), &files, None).await;
        let mut found = found.unwrap();
        let Resolved::Agent(keys) = found.with else {
            panic!("the files wait for the session");
        };
        let offer = keys.with(Ok(None), SystemTime::now()).unwrap();
        assert_eq!(offer.keys.len(), 1);
        assert_eq!(*offer.keys[0].public(), certified().0.public);
        assert_eq!(found.notes.len(), 1);
        match found.notes.remove(0) {
            Note::NotOpened(label, error) => {
                assert!(matches!(label.from, KeyFrom::File(_)));
                *error
            }
            other => panic!("{other:?}"),
        }
    };
    assert!(matches!(try_it(&[]).await, CredentialError::Cancelled));
    assert!(matches!(
        try_it(&[b"1", b"2", b"3", PASSPHRASE]).await,
        CredentialError::TooManyTries(_)
    ));
    // Right in its form, and its key is of a length that its cipher doesn't have.
    write(at("first"), contradicting_pkcs8());
    assert!(matches!(
        try_it(&[PASSPHRASE]).await,
        CredentialError::Key {
            problem: FileProblem::Key(KeyProblem::Damaged),
            ..
        }
    ));
}

/// Such a file says nothing about its key until it is open.
#[tokio::test]
async fn a_key_nobody_knows_is_opened_first() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("pkcs8");
    write(path.clone(), encrypted_pkcs8());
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
