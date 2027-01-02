//! mRemoteNG connection files (`confCons.xml` and its exports): folders and RDP, VNC and SSH
//! connections, as mRemoteNG 1.76 and later writes them (format 2.6 to 2.9; checked against
//! its source, `Config/Serializers/ConnectionSerializers/Xml`). Telnet, rlogin, raw sockets,
//! SSH-1, web pages, PowerShell and the other protocols are skipped.
//!
//! The root element `mrng:Connections` says how the file is encrypted. Every password, and
//! with `FullFileEncryption` the whole list of connections, is AES-256-GCM with a 128-bit nonce
//! and tag; each value is Base64 of salt (16 bytes), nonce (16) and ciphertext with tag, the
//! salt also authenticated, under a key derived by PBKDF2-HMAC-SHA1 (`KdfIterations` rounds,
//! 1,000 to 50,000) from the user's password or, without one, mRemoteNG's built-in `mR3m`. The
//! root's `Protected` value tells which: it opens to `ThisIsNotProtected` or `ThisIsProtected`.
//! Passwords become found secrets; a password that cannot be opened (no password or a wrong
//! one given, a key protected by Windows, Twofish, Serpent, CCM or EAX, a file older than
//! format 2.6) is reported and the connection imported without it. A file encrypted as a whole
//! cannot be read at all without its password ([`ImportError::NeedsPassword`]).
//!
//! Settings marked `Inherit…="True"` take the value of the folder above, as in mRemoteNG, whose
//! nodes directly under the root inherit nothing and use their own values
//! (`ConnectionInfoInheritance.InheritanceActive`). Where a folder does not have the attribute at
//! all, a node uses its own value too: a file without it says nothing about the folder, and a
//! tunnel or a gateway would be lost without a word. A
//! password shared that way is one found secret, named after the folder that holds it. An
//! `SSHTunnelConnectionName` names the SSH connection to go through. However many connections
//! inherit a value, it is opened, cleaned and compared once.
//!
//! A way to the server that a connection cannot hold skips it, as without it mRemoteNG would not
//! connect directly either: a gateway without a usable host, a VNC proxy, and a `-proxycmd`
//! among the `SSHOptions` (they are arguments of PuTTY). A saved PuTTY session keeps its settings in
//! the registry, where a proxy may be among them: the report tells the user to look there.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::rc::Rc;

use aes_gcm::aead::array::Array;
use aes_gcm::aead::consts::U16;
use aes_gcm::aes::Aes256;
use aes_gcm::{AeadInOut, AesGcm, KeyInit};
use asya_connect_model::{
    Domain, Field, LoadBalanceInfo, Protocol, RdpGateway, RdpScreen, ScreenSize, Settings,
};
use base64ct::{Base64, Encoding};
use secrecy::{ExposeSecret, SecretString};
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::Import;
use crate::build::{self, Builder, Draft, JumpRef};
use crate::error::ImportError;
use crate::limits::MAX_KDF_ITERATIONS;
use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileNote, Label, NotCarriedReason, Note,
    SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{CleanNotes, check_size, decode, dotnet_bool};
use crate::xml::{self, Element};

/// mRemoteNG's built-in password, used when the user set none.
pub(crate) const DEFAULT_PASSWORD: &[u8] = b"mR3m";

/// What `Protected` opens to.
pub(crate) const NOT_PROTECTED: &str = "ThisIsNotProtected";
const PROTECTED: &str = "ThisIsProtected";

/// The range of `KdfIterations` mRemoteNG allows (its key generator refuses fewer than 1,000;
/// its settings offer up to 50,000).
const KDF_RANGE: std::ops::RangeInclusive<u32> = 1000..=50_000;

/// AES-256-GCM with mRemoteNG's 128-bit nonce.
type Cipher = AesGcm<Aes256, U16>;

/// Each setting with the attribute that says it is inherited.
macro_rules! inherited {
    ($($setting:literal),* $(,)?) => {
        &[$(($setting, concat!("Inherit", $setting))),*]
    };
}

/// The settings read through inheritance.
const INHERITED: &[(&str, &str)] = inherited![
    "Description",
    "Username",
    "Password",
    "Domain",
    "Port",
    "Protocol",
    "Resolution",
    "RedirectSound",
    "RedirectClipboard",
    "RedirectPrinters",
    "RedirectSmartCards",
    "RedirectDiskDrives",
    "RedirectPorts",
    "RedirectAudioCapture",
    "UseConsoleSession",
    "LoadBalanceInfo",
    "VNCViewOnly",
    "VNCSmartSizeMode",
    "VNCProxyType",
    "RDGatewayUsageMethod",
    "RDGatewayHostname",
    "RDGatewayUseConnectionCredentials",
    "RDGatewayUsername",
    "RDGatewayPassword",
    "RDGatewayDomain",
    "RDPAuthenticationLevel",
    "SSHTunnelConnectionName",
    "SSHOptions",
    "PuttySession",
    "PreExtApp",
    "PostExtApp",
    "OpeningCommand",
    "ExternalCredentialProvider",
    "UserViaAPI",
];

/// The attribute a setting is kept in, where it differs from the setting's name.
fn attribute_of(setting: &str) -> &str {
    match setting {
        "Description" => "Descr",
        "UseConsoleSession" => "ConnectToConsole",
        other => other,
    }
}

/// A setting's value after inheritance, and the name of the node it comes from: one for all the
/// nodes that inherit it, with what was made of it. A value may be 64 KiB, and 100,000 nodes may
/// inherit it, so whatever looks at all of it does so once.
struct Value<'t> {
    text: &'t str,
    /// Without the spaces at its ends.
    trimmed: &'t str,
    origin: &'t str,
    /// The gateway it names, once it was read.
    gateway: OnceCell<Result<RdpGateway, SkipReason>>,
    /// What these PuTTY options hold, once they were looked through.
    options: OnceCell<PuttyOptions>,
    /// The password it holds, once it was opened.
    opened: OnceCell<Result<Rc<RawSecret>, CredentialProblem>>,
    /// The notes it holds, once they were cleaned.
    notes: OnceCell<CleanNotes>,
}

impl<'t> Value<'t> {
    fn new(text: &'t str, origin: &'t str) -> Self {
        Self {
            text,
            trimmed: text.trim(),
            origin,
            gateway: OnceCell::new(),
            options: OnceCell::new(),
            opened: OnceCell::new(),
            notes: OnceCell::new(),
        }
    }
}

/// What the arguments of PuTTY say about the way to the server.
#[derive(Clone, Copy)]
enum PuttyOptions {
    /// A command to connect through (`-proxycmd`).
    Proxy,
    /// A saved session (`-load`), where a proxy may be.
    Session,
    Other,
}

impl PuttyOptions {
    fn of(options: &str) -> Self {
        // PuTTY drops the quotes around and inside its arguments.
        let options = options.replace('"', "");
        let has = |name: &str| {
            options
                .split_whitespace()
                .any(|option| option.trim_start_matches('-').eq_ignore_ascii_case(name))
        };
        if has("proxycmd") {
            Self::Proxy
        } else if has("load") {
            Self::Session
        } else {
            Self::Other
        }
    }
}

/// The settings of one node after inheritance.
#[derive(Default)]
struct Resolved<'t>(HashMap<&'static str, Rc<Value<'t>>>);

impl<'t> Resolved<'t> {
    fn of(node: &'t Element<'_>, parent: Option<&Resolved<'t>>) -> Self {
        let origin = node.attribute("Name").unwrap_or("");
        let mut resolved = HashMap::new();
        for &(setting, inherit) in INHERITED {
            let inherits = node.attribute(inherit).and_then(dotnet_bool) == Some(true);
            let above = parent
                .filter(|_| inherits)
                .and_then(|parent| parent.0.get(setting))
                .map(Rc::clone);
            let value = above.or_else(|| {
                node.attribute(attribute_of(setting))
                    .map(|text| Rc::new(Value::new(text, origin)))
            });
            if let Some(value) = value {
                resolved.insert(setting, value);
            }
        }
        Self(resolved)
    }

    /// A setting that is set and not empty.
    fn value(&self, setting: &str) -> Option<&Value<'t>> {
        self.0
            .get(setting)
            .map(|value| &**value)
            .filter(|value| !value.trimmed.is_empty())
    }

    fn get(&self, setting: &str) -> Option<&str> {
        self.value(setting).map(|value| value.trimmed)
    }

    /// The description as notes.
    fn notes(&self) -> Option<&CleanNotes> {
        let value = self.value("Description")?;
        Some(value.notes.get_or_init(|| CleanNotes::new(value.text)))
    }

    fn is(&self, setting: &str) -> bool {
        self.get(setting).and_then(dotnet_bool) == Some(true)
    }

    fn is_value(&self, setting: &str, value: &str) -> bool {
        self.get(setting)
            .is_some_and(|v| v.eq_ignore_ascii_case(value))
    }
}

/// How passwords are opened.
enum Keys {
    /// With this password and round count, within what is left of the work budget.
    Open {
        password: Zeroizing<Vec<u8>>,
        rounds: u32,
        budget: u64,
        /// It is mRemoteNG's built-in password.
        built_in: bool,
        /// It opened something.
        used: bool,
    },
    /// Not at all, for this reason.
    Closed(CredentialProblem),
}

impl Keys {
    fn open(&mut self, value: &str) -> Result<RawSecret, CredentialProblem> {
        match self {
            Self::Closed(problem) => Err(*problem),
            Self::Open {
                password,
                rounds,
                budget,
                used,
                ..
            } => {
                if *budget < u64::from(*rounds) {
                    return Err(CredentialProblem::WorkLimit);
                }
                *budget -= u64::from(*rounds);
                let plain = decrypt(value, password, *rounds).ok_or(CredentialProblem::WrongKey)?;
                *used = true;
                RawSecret::from_bytes(&plain).ok_or(CredentialProblem::Unusable)
            }
        }
    }
}

/// Opens one encrypted value, or `None` when it is not one or the key does not open it.
fn decrypt(value: &str, password: &[u8], rounds: u32) -> Option<Zeroizing<Vec<u8>>> {
    let data = Base64::decode_vec(value.trim()).ok()?;
    let (salt, rest) = data.split_at_checked(16)?;
    let (nonce, sealed) = rest.split_at_checked(16)?;
    let (ciphertext, tag) = sealed.split_at_checked(sealed.len().checked_sub(16)?)?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, rounds, key.as_mut_slice());
    let cipher = Cipher::new_from_slice(key.as_slice()).ok()?;
    let nonce: &Array<u8, U16> = nonce.try_into().ok()?;
    let tag: &Array<u8, U16> = tag.try_into().ok()?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_inout_detached(nonce, salt, plain.as_mut_slice().into(), tag)
        .ok()?;
    Some(plain)
}

/// Encrypts as mRemoteNG's `AeadCryptographyProvider` does, with a salt and a nonce made from
/// `seed`: for the tests and the fuzz targets only, as a real one draws them at random.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn encrypt(plain: &str, password: &[u8], rounds: u32, seed: u8) -> Option<String> {
    let salt = [seed; 16];
    let nonce = [seed.wrapping_add(1); 16];
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha1>(password, &salt, rounds, key.as_mut_slice());
    let cipher = Cipher::new_from_slice(key.as_slice()).ok()?;
    let mut buffer = plain.as_bytes().to_vec();
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), &salt, buffer.as_mut_slice().into())
        .ok()?;
    let mut out = salt.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buffer);
    out.extend_from_slice(&tag);
    Some(Base64::encode_string(&out))
}

/// A password as mRemoteNG's key generator takes it: one byte per character
/// (`Pkcs5PasswordToBytes`), so a character above U+00FF cannot be in one.
fn password_bytes(password: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(password.len()));
    for c in password.chars() {
        bytes.push(u8::try_from(u32::from(c)).ok()?);
    }
    Some(bytes)
}

/// The root's settings that decide how the file is read.
struct Root {
    version: f64,
    full_file: bool,
    rounds: u32,
    cipher_ok: bool,
    windows: bool,
}

impl Root {
    fn read(root: &Element<'_>) -> Result<Self, ImportError> {
        let version = match root.attribute("ConfVersion") {
            Some(v) => v
                .trim()
                .parse::<f64>()
                .map_err(|_| ImportError::UnsupportedVersion)?,
            None => 0.0,
        };
        if !(0.0..3.0).contains(&version) {
            return Err(ImportError::UnsupportedVersion);
        }
        let rounds = match root.attribute("KdfIterations") {
            Some(n) => n
                .trim()
                .parse::<u32>()
                .map_err(|_| ImportError::KdfIterations)?,
            None => 1000,
        };
        if !KDF_RANGE.contains(&rounds) {
            return Err(ImportError::KdfIterations);
        }
        let engine = root.attribute("EncryptionEngine").unwrap_or("AES");
        let mode = root.attribute("BlockCipherMode").unwrap_or("GCM");
        Ok(Self {
            version,
            full_file: root
                .attribute("FullFileEncryption")
                .and_then(dotnet_bool)
                .unwrap_or(false),
            rounds,
            cipher_ok: engine.trim().eq_ignore_ascii_case("AES")
                && mode.trim().eq_ignore_ascii_case("GCM"),
            windows: root
                .attribute("KeyProtection")
                .is_some_and(|k| k.trim().eq_ignore_ascii_case("Dpapi")),
        })
    }
}

/// Reads an mRemoteNG connection file. `password` is the one the file is protected with, when
/// it is; without it mRemoteNG's built-in password is tried.
///
/// # Errors
/// [`ImportError`] for a file that is too large, not text, not mRemoteNG XML, of an unknown
/// version or key derivation, or encrypted as a whole without the right password or with a
/// cipher Asya Connect does not read. Connections that cannot be imported are reported in
/// [`Import::skipped`]; passwords that cannot be opened, on their connections.
pub fn import(bytes: &[u8], password: Option<&SecretString>) -> Result<Import, ImportError> {
    check_size(bytes)?;
    let text = decode(bytes)?;
    let root = xml::parse_with_long_root(&text)?;
    if root.name != "Connections" {
        return Err(ImportError::NotTheFormat {
            expected: "an mRemoteNG connection file",
        });
    }
    let settings = Root::read(&root)?;
    let mut builder = Builder::new();
    let mut keys = keys(&root, &settings, password)?;
    if let Keys::Closed(problem) = keys {
        builder.file_note(FileNote::CredentialsNotOpened { problem });
    }
    if settings.full_file {
        let inner = match &mut keys {
            Keys::Open {
                password,
                rounds,
                used,
                ..
            } => {
                let inner =
                    decrypt(root.text(), password, *rounds).ok_or(ImportError::WrongPassword)?;
                *used = true;
                inner
            }
            Keys::Closed(CredentialProblem::NoKey) => return Err(ImportError::NeedsPassword),
            Keys::Closed(CredentialProblem::WrongKey) => return Err(ImportError::WrongPassword),
            Keys::Closed(CredentialProblem::WindowsAccount) => {
                return Err(ImportError::WindowsProtected);
            }
            Keys::Closed(_) => return Err(ImportError::UnsupportedEncryption),
        };
        let inner_text = std::str::from_utf8(&inner).map_err(|_| ImportError::NotText)?;
        // Built at its final size, so no reallocation leaves an unwiped copy of the passwords.
        let mut wrapped = Zeroizing::new(String::with_capacity(inner_text.len() + 27));
        wrapped.push_str("<Connections>");
        wrapped.push_str(inner_text);
        wrapped.push_str("</Connections>");
        drop(inner);
        let nodes = xml::parse(&wrapped)?;
        walk(&mut builder, &mut keys, &nodes, None, None);
    } else {
        walk(&mut builder, &mut keys, &root, None, None);
    }
    if let Keys::Open {
        built_in: true,
        used: true,
        ..
    } = keys
    {
        builder.file_note(FileNote::BuiltInPassword);
    }
    Ok(builder.finish())
}

/// How the file's passwords are opened: checks `Protected` with the password given, then with
/// mRemoteNG's own.
fn keys(
    root: &Element<'_>,
    settings: &Root,
    password: Option<&SecretString>,
) -> Result<Keys, ImportError> {
    if settings.version < 2.6 {
        if settings.full_file {
            return Err(ImportError::UnsupportedEncryption);
        }
        return Ok(Keys::Closed(CredentialProblem::OldEncryption));
    }
    if settings.windows {
        return Ok(Keys::Closed(CredentialProblem::WindowsAccount));
    }
    if !settings.cipher_ok {
        if settings.full_file {
            return Err(ImportError::UnsupportedEncryption);
        }
        return Ok(Keys::Closed(CredentialProblem::UnsupportedCipher));
    }
    let mut candidates: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    if let Some(given) = password {
        match password_bytes(given.expose_secret()) {
            Some(bytes) => candidates.push(bytes),
            // mRemoteNG cannot encrypt with such a password: it is not the file's.
            None => return Ok(Keys::Closed(CredentialProblem::WrongKey)),
        }
    }
    candidates.push(Zeroizing::new(DEFAULT_PASSWORD.to_vec()));
    let mut budget = MAX_KDF_ITERATIONS;
    let protected = root.attribute("Protected").unwrap_or("").trim();
    if protected.is_empty() {
        // Nothing to check against: the password given, or mRemoteNG's own.
        let password = candidates.swap_remove(0);
        return Ok(Keys::Open {
            built_in: password.as_slice() == DEFAULT_PASSWORD,
            password,
            rounds: settings.rounds,
            budget,
            used: false,
        });
    }
    for candidate in candidates {
        budget = budget.saturating_sub(u64::from(settings.rounds));
        if let Some(marker) = decrypt(protected, &candidate, settings.rounds)
            && matches!(std::str::from_utf8(&marker), Ok(NOT_PROTECTED | PROTECTED))
        {
            return Ok(Keys::Open {
                built_in: candidate.as_slice() == DEFAULT_PASSWORD,
                password: candidate,
                rounds: settings.rounds,
                budget,
                used: false,
            });
        }
    }
    Ok(Keys::Closed(match password {
        Some(_) => CredentialProblem::WrongKey,
        None => CredentialProblem::NoKey,
    }))
}

/// Reads the nodes inside `parent_element`. Folders nest at most
/// [`crate::limits::MAX_XML_DEPTH`] deep, and so does this.
fn walk<'t>(
    builder: &mut Builder,
    keys: &mut Keys,
    parent_element: &'t Element<'_>,
    folder: Option<usize>,
    inherited: Option<&Resolved<'t>>,
) {
    for node in parent_element.children.iter().filter(|c| c.name == "Node") {
        let name = node.attribute("Name").unwrap_or("");
        let resolved = Resolved::of(node, inherited);
        let kind = node.attribute("Type").unwrap_or("");
        if kind.eq_ignore_ascii_case("Container") {
            let none = CleanNotes::default();
            match builder.new_folder(folder, name, resolved.notes().unwrap_or(&none)) {
                Ok(at) => walk(builder, keys, node, Some(at), Some(&resolved)),
                Err(reason) => skip_all(builder, node, &reason),
            }
        } else if kind.eq_ignore_ascii_case("Connection")
            && let Err(reason) = connection(builder, keys, node, folder, &resolved)
        {
            builder.skip_connection(name, node.attribute("Hostname").unwrap_or(""), reason);
        }
    }
}

/// Skips a folder that cannot be made and everything in it.
fn skip_all(builder: &mut Builder, node: &Element<'_>, reason: &SkipReason) {
    let name = node.attribute("Name").unwrap_or("");
    if node
        .attribute("Type")
        .is_some_and(|kind| kind.eq_ignore_ascii_case("Connection"))
    {
        let host = node.attribute("Hostname").unwrap_or("");
        builder.skip_connection(name, host, reason.clone());
    } else {
        builder.skip(name, reason.clone());
    }
    for child in node.children.iter().filter(|c| c.name == "Node") {
        skip_all(builder, child, reason);
    }
}

/// The protocol of a node: by name, or by its number in mRemoteNG's list.
fn protocol(text: &str) -> Option<Protocol> {
    [
        ("RDP", "0", Protocol::Rdp),
        ("VNC", "1", Protocol::Vnc),
        ("SSH2", "3", Protocol::Ssh),
    ]
    .into_iter()
    .find(|(name, number, _)| text.eq_ignore_ascii_case(name) || text == *number)
    .map(|(_, _, protocol)| protocol)
}

fn connection(
    builder: &mut Builder,
    keys: &mut Keys,
    node: &Element<'_>,
    folder: Option<usize>,
    resolved: &Resolved<'_>,
) -> Result<(), SkipReason> {
    let protocol_text = resolved.get("Protocol").unwrap_or("RDP");
    let protocol = protocol(protocol_text).ok_or_else(|| SkipReason::UnsupportedProtocol {
        protocol: Label::new(protocol_text),
    })?;
    let name = node.attribute("Name").unwrap_or("");
    let mut draft = builder.draft(
        protocol,
        folder,
        name,
        node.attribute("Hostname").unwrap_or(""),
    )?;
    if let Some(port) = resolved.get("Port") {
        draft.set_port_text(port)?;
    }
    if let Some(user) = resolved.get("Username") {
        draft.set_user(user);
    }
    if let Some(notes) = resolved.notes() {
        draft.set_notes(notes);
    }
    let user = draft.user.clone();
    password(
        keys,
        resolved,
        "Password",
        &mut draft,
        SecretKind::Password { user },
        CredentialRole::SignIn,
    );
    match protocol {
        Protocol::Rdp => rdp(keys, resolved, &mut draft)?,
        Protocol::Vnc => vnc(resolved, &mut draft)?,
        Protocol::Ssh => ssh(resolved, &mut draft)?,
    }
    if let Some(jump) = resolved.get("SSHTunnelConnectionName") {
        draft.jump = Some(JumpRef::named(jump));
    }
    for (setting, value) in [
        ("PreExtApp", resolved.get("PreExtApp")),
        ("PostExtApp", resolved.get("PostExtApp")),
        ("OpeningCommand", resolved.get("OpeningCommand")),
        (
            "StartProgram",
            node.attribute("StartProgram")
                .filter(|v| !v.trim().is_empty()),
        ),
    ] {
        if value.is_some() {
            draft.not_carried(setting, NotCarriedReason::Command);
        }
    }
    for setting in ["ExternalCredentialProvider", "UserViaAPI"] {
        if resolved
            .get(setting)
            .is_some_and(|v| !v.eq_ignore_ascii_case("None"))
        {
            draft.not_carried(setting, NotCarriedReason::NotSupported);
        }
    }
    builder.add(draft);
    Ok(())
}

/// Opens the password kept in `setting`.
fn password(
    keys: &mut Keys,
    resolved: &Resolved<'_>,
    setting: &str,
    draft: &mut Draft,
    kind: SecretKind,
    role: CredentialRole,
) {
    let Some(value) = resolved.value(setting) else {
        return;
    };
    let opened = value
        .opened
        .get_or_init(|| keys.open(value.text).map(Rc::new));
    match opened {
        Ok(secret) => {
            // A password inherited from a folder is named after the folder.
            let origin = Some(value.origin)
                .filter(|origin| draft.raw_name() != *origin && !origin.trim().is_empty());
            draft.secret(kind, Rc::clone(secret), role, origin);
        }
        Err(problem) => draft.credential_not_imported(role, *problem),
    }
}

fn rdp(keys: &mut Keys, resolved: &Resolved<'_>, draft: &mut Draft) -> Result<(), SkipReason> {
    let domain = resolved
        .get("Domain")
        .and_then(|d| draft.typed(Field::RdpDomain, d, Domain::new));
    let screen = match resolved.get("Resolution") {
        Some(r) if r.eq_ignore_ascii_case("Fullscreen") => RdpScreen::FullScreen,
        Some(r) => fixed_size(r).unwrap_or(RdpScreen::FitWindow),
        None => RdpScreen::FitWindow,
    };
    let sound = resolved.get("RedirectSound");
    if sound.is_some_and(|s| s.eq_ignore_ascii_case("LeaveAtRemoteComputer")) {
        draft.note(Note::Adjusted(Adjustment::SoundOnRemoteOff));
    }
    let drives = resolved.get("RedirectDiskDrives").is_some_and(|d| {
        dotnet_bool(d) == Some(true)
            || ["Local", "All", "Custom"]
                .iter()
                .any(|v| d.eq_ignore_ascii_case(v))
    });
    if drives {
        draft.note(Note::Adjusted(Adjustment::DrivesAsFolder));
    }
    let gateway = gateway(keys, resolved, draft)?;
    if resolved.is_value("RDPAuthenticationLevel", "NeverAuthenticate") {
        draft.not_carried("RDPAuthenticationLevel", NotCarriedReason::AlwaysChecked);
    }
    if resolved.is("RedirectPorts") {
        draft.not_carried("RedirectPorts", NotCarriedReason::NotSupported);
    }
    let load_balance_info = resolved
        .get("LoadBalanceInfo")
        .and_then(|info| draft.typed(Field::RdpLoadBalanceInfo, info, LoadBalanceInfo::new));
    if let Settings::Rdp(rdp) = &mut draft.settings {
        rdp.load_balance_info = load_balance_info;
        rdp.admin_session = resolved.is("UseConsoleSession");
        rdp.share.microphone = resolved.is("RedirectAudioCapture");
        rdp.domain = domain;
        rdp.screen = screen;
        rdp.gateway = gateway;
        rdp.share.sound = sound.is_none_or(|s| s.eq_ignore_ascii_case("BringToThisComputer"));
        rdp.share.clipboard = resolved
            .get("RedirectClipboard")
            .and_then(dotnet_bool)
            .unwrap_or(true);
        rdp.share.printers = resolved.is("RedirectPrinters");
        rdp.share.smart_cards = resolved.is("RedirectSmartCards");
        rdp.share.folder = drives;
    }
    Ok(())
}

/// `Res800x600` and the like, written by older versions.
fn fixed_size(text: &str) -> Option<RdpScreen> {
    let size = text.strip_prefix("Res")?;
    let (w, h) = size.split_once('x')?;
    let size = ScreenSize::new(w.parse().ok()?, h.parse().ok()?).ok()?;
    Some(RdpScreen::Fixed(size))
}

/// The gateway, when it goes through one: an error when it cannot be told or kept.
fn gateway(
    keys: &mut Keys,
    resolved: &Resolved<'_>,
    draft: &mut Draft,
) -> Result<Option<RdpGateway>, SkipReason> {
    let host = resolved.value("RDGatewayHostname");
    // mRemoteNG uses no gateway unless the file says so.
    let method = resolved.get("RDGatewayUsageMethod").unwrap_or("Never");
    // By name, or by its number as .NET reads one too.
    let is = |name: &str, number: &str| method.eq_ignore_ascii_case(name) || method == number;
    let detect = is("detect", "2");
    if is("never", "0") {
        if host.is_some() {
            draft.not_carried("RDGatewayHostname", NotCarriedReason::Off);
        }
        return Ok(None);
    }
    if !detect && !is("always", "1") {
        // Without a host there is no gateway to go through.
        if host.is_none() {
            return Ok(None);
        }
        return Err(SkipReason::GatewayUse {
            value: Label::new(method),
        });
    }
    let host = host.ok_or(SkipReason::GatewayMissing)?;
    let gateway = host
        .gateway
        .get_or_init(|| build::gateway(host.trimmed))
        .clone()?;
    if detect {
        draft.note(Note::Adjusted(Adjustment::GatewayAlways));
    }
    let credentials = resolved
        .get("RDGatewayUseConnectionCredentials")
        .unwrap_or("Yes");
    if credentials.eq_ignore_ascii_case("No") {
        let user = resolved
            .get("RDGatewayUsername")
            .and_then(|u| asya_connect_model::UserName::new(u).ok());
        password(
            keys,
            resolved,
            "RDGatewayPassword",
            draft,
            SecretKind::Password { user },
            CredentialRole::Gateway,
        );
        if resolved.get("RDGatewayDomain").is_some() {
            draft.not_carried("RDGatewayDomain", NotCarriedReason::NotSupported);
        }
    } else if !credentials.eq_ignore_ascii_case("Yes") {
        draft.not_carried(
            "RDGatewayUseConnectionCredentials",
            NotCarriedReason::NotSupported,
        );
    }
    Ok(Some(gateway))
}

fn vnc(resolved: &Resolved<'_>, draft: &mut Draft) -> Result<(), SkipReason> {
    if resolved
        .get("VNCProxyType")
        .is_some_and(|p| !p.eq_ignore_ascii_case("ProxyNone"))
    {
        return Err(SkipReason::RouteNotSupported {
            setting: Label::new("VNCProxyType"),
        });
    }
    if let Settings::Vnc(vnc) = &mut draft.settings {
        vnc.view_only = resolved.is("VNCViewOnly");
        vnc.scale_to_window = resolved
            .get("VNCSmartSizeMode")
            .is_none_or(|m| !m.eq_ignore_ascii_case("SmartSNo"));
    }
    Ok(())
}

fn ssh(resolved: &Resolved<'_>, draft: &mut Draft) -> Result<(), SkipReason> {
    if resolved
        .get("PuttySession")
        .is_some_and(|s| !s.eq_ignore_ascii_case("Default Settings"))
    {
        draft.not_carried("PuttySession", NotCarriedReason::KeptElsewhere);
    }
    if let Some(value) = resolved.value("SSHOptions") {
        let options = value
            .options
            .get_or_init(|| PuttyOptions::of(value.trimmed));
        let reason = match options {
            PuttyOptions::Proxy => {
                return Err(SkipReason::RouteNotSupported {
                    setting: Label::new("SSHOptions"),
                });
            }
            PuttyOptions::Session => NotCarriedReason::KeptElsewhere,
            PuttyOptions::Other => NotCarriedReason::NotSupported,
        };
        draft.not_carried("SSHOptions", reason);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Host, OrFolder, Port, SshSignIn};
    use proptest::prelude::*;

    use super::*;

    fn encrypt(plain: &str, password: &[u8], rounds: u32, seed: u8) -> String {
        super::encrypt(plain, password, rounds, seed).unwrap()
    }

    fn file(protected_with: &[u8], extra: &str, nodes: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <mrng:Connections xmlns:mrng=\"http://mremoteng.org\" Name=\"Connections\" Export=\"false\" \
             EncryptionEngine=\"AES\" BlockCipherMode=\"GCM\" KdfIterations=\"1000\" \
             FullFileEncryption=\"false\" Protected=\"{}\" ConfVersion=\"2.9\"{extra}>{nodes}</mrng:Connections>",
            encrypt(NOT_PROTECTED, protected_with, 1000, 1)
        )
    }

    fn node(attributes: &str) -> String {
        format!("<Node Type=\"Connection\" {attributes} />")
    }

    #[test]
    fn folders_connections_and_passwords_are_read() {
        let pw = encrypt("hunter2", DEFAULT_PASSWORD, 1000, 7);
        let shared = encrypt("team-secret", DEFAULT_PASSWORD, 1000, 9);
        let nodes = format!(
            "<Node Name=\"Prod\" Type=\"Container\" Descr=\"Production\" Username=\"alice\" Password=\"{shared}\" Domain=\"EXAMPLE\">\
               {}\
               {}\
             </Node>\
             {}",
            node(
                "Name=\"Desk\" Hostname=\"desk.example.com\" Protocol=\"RDP\" Port=\"3389\" \
                 InheritUsername=\"True\" InheritPassword=\"True\" InheritDomain=\"True\" \
                 Resolution=\"Fullscreen\" RedirectSound=\"LeaveAtRemoteComputer\" RedirectClipboard=\"False\" \
                 RedirectDiskDrives=\"Local\" RedirectPrinters=\"True\" RDGatewayUsageMethod=\"Detect\" \
                 RDGatewayHostname=\"gw.example.com\" RDGatewayUseConnectionCredentials=\"Yes\" \
                 PreExtApp=\"Notepad\""
            ),
            node(
                "Name=\"Web\" Hostname=\"web.example.com\" Protocol=\"SSH2\" Port=\"2222\" \
                  InheritUsername=\"True\" InheritPassword=\"True\""
            ),
            node(&format!(
                "Name=\"Screen\" Hostname=\"192.0.2.5\" Protocol=\"VNC\" Port=\"5900\" Password=\"{pw}\" \
                 VNCViewOnly=\"True\" VNCSmartSizeMode=\"SmartSNo\""
            )),
        );
        let import = import(file(DEFAULT_PASSWORD, "", &nodes).as_bytes(), None).unwrap();
        assert_eq!(import.folders.len(), 1);
        assert_eq!(
            import.folders[0].folder.notes.as_ref().unwrap().as_str(),
            "Production"
        );
        let [desk, web, screen] = &import.connections[..] else {
            panic!("{:?}", import.connections)
        };
        assert_eq!(desk.folder, Some(0));
        assert_eq!(desk.connection.user.named().unwrap().as_str(), "alice");
        let Settings::Rdp(rdp) = &desk.connection.settings else {
            panic!()
        };
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(rdp.screen, RdpScreen::FullScreen);
        assert!(!rdp.share.sound && !rdp.share.clipboard && rdp.share.folder && rdp.share.printers);
        assert_eq!(
            rdp.gateway.as_ref().unwrap().host,
            Host::parse("gw.example.com").unwrap()
        );
        assert!(desk.notes.contains(&Note::NotCarried {
            setting: Label::new("PreExtApp"),
            reason: NotCarriedReason::Command
        }));
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        let Settings::Vnc(vnc) = &screen.connection.settings else {
            panic!()
        };
        assert!(vnc.view_only && !vnc.scale_to_window);
        // The folder's password is one secret for both connections, named after the folder.
        assert_eq!(import.secrets.len(), 2);
        assert_eq!(import.secrets[0].value.expose_secret(), "team-secret");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "Prod");
        assert_eq!(desk.credentials[0].secret, 0);
        assert_eq!(web.credentials[0].secret, 0);
        assert_eq!(import.secrets[1].value.expose_secret(), "hunter2");
        assert_eq!(import.secrets[1].suggested_name.as_str(), "Screen");
        let mut import = import;
        let name = asya_connect_model::CredentialName::new("team").unwrap();
        assert_eq!(import.assign_credential(0, &name), Ok(2));
        let Settings::Ssh(ssh) = &import.connections[1].connection.settings else {
            panic!()
        };
        assert_eq!(ssh.sign_in, OrFolder::Own(SshSignIn::Credential(name)));
    }

    #[test]
    fn a_farm_an_administrative_session_and_the_microphone_are_read() {
        let nodes = format!(
            "<Node Name=\"Farm\" Type=\"Container\" ConnectToConsole=\"true\" \
             LoadBalanceInfo=\"tsv://MS Terminal Services Plugin.1.Farm\">{}</Node>{}",
            node(
                "Name=\"a\" Hostname=\"192.0.2.1\" Protocol=\"RDP\" ConnectToConsole=\"false\" \
                 RedirectAudioCapture=\"true\" InheritUseConsoleSession=\"true\" \
                 InheritLoadBalanceInfo=\"true\""
            ),
            node(
                "Name=\"b\" Hostname=\"192.0.2.2\" Protocol=\"RDP\" ConnectToConsole=\"false\" \
                 RedirectAudioCapture=\"false\" LoadBalanceInfo=\"\""
            ),
        );
        let text = file(DEFAULT_PASSWORD, "", &nodes);
        let import = import(text.as_bytes(), None).unwrap();
        let rdp = |at: usize| match &import.connections[at].connection.settings {
            Settings::Rdp(rdp) => rdp,
            other => panic!("{other:?}"),
        };
        assert!(rdp(0).admin_session && rdp(0).share.microphone);
        assert_eq!(
            rdp(0).load_balance_info.as_ref().unwrap().as_str(),
            "tsv://MS Terminal Services Plugin.1.Farm"
        );
        assert!(!rdp(1).admin_session && !rdp(1).share.microphone);
        assert!(rdp(1).load_balance_info.is_none());
    }

    #[test]
    fn a_user_password_opens_the_passwords() {
        let pw = encrypt("hunter2", b"user pass", 1000, 3);
        let text = file(
            b"user pass",
            "",
            &node(&format!(
                "Name=\"A\" Hostname=\"192.0.2.1\" Protocol=\"SSH2\" Password=\"{pw}\""
            )),
        );
        let given = SecretString::from("user pass");
        let opened = import(text.as_bytes(), Some(&given)).unwrap();
        assert_eq!(opened.secrets[0].value.expose_secret(), "hunter2");
        // Without it, or with another, the connection comes without its password.
        let closed = import(text.as_bytes(), None).unwrap();
        assert!(closed.secrets.is_empty());
        assert!(
            closed.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::NoKey
                })
        );
        assert!(closed.file_notes.contains(&FileNote::CredentialsNotOpened {
            problem: CredentialProblem::NoKey
        }));
        let wrong = import(text.as_bytes(), Some(&SecretString::from("nope"))).unwrap();
        assert!(wrong.file_notes.contains(&FileNote::CredentialsNotOpened {
            problem: CredentialProblem::WrongKey
        }));
        let impossible = import(text.as_bytes(), Some(&SecretString::from("ş"))).unwrap();
        assert!(impossible.secrets.is_empty());
    }

    #[test]
    fn a_whole_encrypted_file_needs_its_password() {
        let inner = node("Name=\"A\" Hostname=\"192.0.2.1\" Protocol=\"RDP\"");
        let body = encrypt(&inner, b"pw", 1000, 5);
        let text = file(b"pw", "", "")
            .replace(
                "FullFileEncryption=\"false\"",
                "FullFileEncryption=\"true\"",
            )
            .replace("</mrng:Connections>", &format!("{body}</mrng:Connections>"));
        assert_eq!(
            import(text.as_bytes(), None).unwrap_err(),
            ImportError::NeedsPassword
        );
        assert_eq!(
            import(text.as_bytes(), Some(&SecretString::from("no"))).unwrap_err(),
            ImportError::WrongPassword
        );
        let opened = import(text.as_bytes(), Some(&SecretString::from("pw"))).unwrap();
        assert_eq!(opened.connections[0].connection.name.as_str(), "A");
    }

    fn whole_file(password: &[u8], nodes: &str) -> String {
        let body = encrypt(nodes, password, 1000, 5);
        file(password, "", &body).replace(
            "FullFileEncryption=\"false\"",
            "FullFileEncryption=\"true\"",
        )
    }

    #[test]
    fn a_whole_encrypted_file_of_any_size_is_read() {
        let pw = encrypt("hunter2", b"pw", 1000, 7);
        let nodes: String = (0..1000)
            .map(|i| {
                node(&format!(
                    "Name=\"n{i}\" Hostname=\"192.0.2.1\" Port=\"{}\" Protocol=\"RDP\" \
                     Descr=\"{}\" Password=\"{pw}\"",
                    i + 1,
                    "x".repeat(100)
                ))
            })
            .collect();
        let text = whole_file(b"pw", &nodes);
        assert!(
            text.len() > 4 * crate::limits::MAX_VALUE_BYTES,
            "far more text in the root than any other value may have"
        );
        let given = SecretString::from("pw");
        let import = import(text.as_bytes(), Some(&given)).unwrap();
        assert_eq!(import.connections.len(), 1000);
        assert_eq!(import.secrets.len(), 1);
        assert_eq!(import.secrets[0].value.expose_secret(), "hunter2");
        assert!(import.file_notes.is_empty());
    }

    #[test]
    fn the_bounds_hold_inside_a_whole_encrypted_file_too() {
        let given = SecretString::from("pw");
        let read = |nodes: &str| import(whole_file(b"pw", nodes).as_bytes(), Some(&given));
        for hostile in [
            "<!DOCTYPE x [<!ENTITY a \"b\">]>".to_owned(),
            "<Node>".repeat(crate::limits::MAX_XML_DEPTH + 1),
            format!(
                "<Node Name=\"{}\"/>",
                "x".repeat(crate::limits::MAX_VALUE_BYTES + 1)
            ),
            "</Connections><Connections>".to_owned(),
        ] {
            assert!(matches!(
                read(&hostile).unwrap_err(),
                ImportError::Xml { .. }
            ));
        }
        assert!(read("").unwrap().connections.is_empty());
    }

    #[test]
    fn passwords_everybody_can_open_are_warned_about() {
        let one = |password: &[u8]| {
            let pw = encrypt("hunter2", password, 1000, 3);
            node(&format!(
                "Name=\"A\" Hostname=\"192.0.2.1\" Protocol=\"RDP\" Password=\"{pw}\""
            ))
        };
        let warned = |text: &str, password: Option<&str>| {
            let given = password.map(SecretString::from);
            import(text.as_bytes(), given.as_ref())
                .unwrap()
                .file_notes
                .contains(&FileNote::BuiltInPassword)
        };
        assert!(warned(
            &file(DEFAULT_PASSWORD, "", &one(DEFAULT_PASSWORD)),
            None
        ));
        assert!(warned(
            &file(DEFAULT_PASSWORD, "", &one(DEFAULT_PASSWORD)),
            Some("not needed")
        ));
        assert!(warned(&whole_file(DEFAULT_PASSWORD, &node("")), None));
        assert!(!warned(&file(b"pw", "", &one(b"pw")), Some("pw")));
        let without = node("Name=\"A\" Hostname=\"192.0.2.1\"");
        assert!(!warned(&file(DEFAULT_PASSWORD, "", &without), None));
    }

    #[test]
    fn an_inherited_password_is_opened_once() {
        // Two rounds of work are left: enough for one password, not for three.
        let pw = encrypt("hunter2", DEFAULT_PASSWORD, 1000, 3);
        let leaf = node("Name=\"A\" Hostname=\"192.0.2.1\" InheritPassword=\"True\"");
        let text = format!(
            "<Connections><Node Type=\"Container\" Name=\"F\" Password=\"{pw}\">{}</Node></Connections>",
            leaf.repeat(3)
        );
        let root = xml::parse(&text).unwrap();
        let mut keys = Keys::Open {
            password: Zeroizing::new(DEFAULT_PASSWORD.to_vec()),
            rounds: 1000,
            budget: 1999,
            built_in: true,
            used: false,
        };
        let mut builder = Builder::new();
        walk(&mut builder, &mut keys, &root, None, None);
        let import = builder.finish();
        assert_eq!(import.connections.len(), 3);
        assert!(import.connections.iter().all(|c| c.credentials.len() == 1));
        assert_eq!(import.secrets.len(), 1);
    }

    #[test]
    fn a_route_that_cannot_be_kept_is_never_a_direct_connection() {
        let read = |attributes: &str| {
            let text = file(
                DEFAULT_PASSWORD,
                "",
                &node(&format!("Name=\"A\" Hostname=\"192.0.2.1\" {attributes}")),
            );
            import(text.as_bytes(), None).unwrap()
        };
        let reason = |attributes: &str| {
            let import = read(attributes);
            assert!(import.connections.is_empty(), "{attributes}");
            import.skipped[0].reason.clone()
        };
        let gw = "Protocol=\"RDP\" RDGatewayHostname=\"gw.example.com\"";
        for method in ["Always", "Detect", "1"] {
            let used = format!("RDGatewayUsageMethod=\"{method}\"");
            assert_eq!(
                reason(&format!("Protocol=\"RDP\" {used}")),
                SkipReason::GatewayMissing
            );
            assert!(matches!(
                reason(&format!(
                    "Protocol=\"RDP\" {used} RDGatewayHostname=\"-gw.example.com\""
                )),
                SkipReason::Gateway { .. }
            ));
            assert_eq!(read(&format!("{gw} {used}")).connections.len(), 1);
        }
        assert!(matches!(
            reason(&format!("{gw} RDGatewayUsageMethod=\"Sometimes\"")),
            SkipReason::GatewayUse { .. }
        ));
        for direct in [
            gw.to_owned(),
            format!("{gw} RDGatewayUsageMethod=\"Never\""),
            "Protocol=\"VNC\" VNCProxyType=\"ProxyNone\"".to_owned(),
        ] {
            assert_eq!(read(&direct).connections.len(), 1, "{direct}");
        }
        for route in [
            "Protocol=\"VNC\" VNCProxyType=\"ProxySocks5\"",
            "Protocol=\"SSH2\" SSHOptions=\"-C -proxycmd &quot;nc %host %port&quot;\"",
            "Protocol=\"SSH2\" SSHOptions=\"--PROXYCMD x\"",
        ] {
            assert!(
                matches!(reason(route), SkipReason::RouteNotSupported { .. }),
                "{route}"
            );
        }
        for (elsewhere, setting) in [
            ("SSHOptions=\"-load work\"", "SSHOptions"),
            ("PuttySession=\"work\"", "PuttySession"),
        ] {
            let import = read(&format!("Protocol=\"SSH2\" {elsewhere}"));
            assert!(import.connections[0].notes.contains(&Note::NotCarried {
                setting: Label::new(setting),
                reason: NotCarriedReason::KeptElsewhere
            }));
            assert!(import.connections[0].route_may_be_missing, "{setting}");
        }
    }

    #[test]
    fn a_route_marked_inherited_where_nothing_is_inherited_is_the_nodes_own() {
        let bastion = node("Name=\"bastion\" Hostname=\"192.0.2.9\" Protocol=\"SSH2\"");
        let routes = node(
            "Name=\"ssh\" Hostname=\"192.0.2.1\" Protocol=\"SSH2\" \
             SSHTunnelConnectionName=\"bastion\" InheritSSHTunnelConnectionName=\"True\"",
        ) + &node(
            "Name=\"rdp\" Hostname=\"192.0.2.2\" Protocol=\"RDP\" \
             RDGatewayUsageMethod=\"Always\" InheritRDGatewayUsageMethod=\"True\" \
             RDGatewayHostname=\"gw.example.com\" InheritRDGatewayHostname=\"True\"",
        ) + &node(
            "Name=\"vnc\" Hostname=\"192.0.2.3\" Protocol=\"VNC\" \
             VNCProxyType=\"ProxySocks5\" InheritVNCProxyType=\"True\"",
        ) + &node(
            "Name=\"putty\" Hostname=\"192.0.2.4\" Protocol=\"SSH2\" \
             SSHOptions=\"-proxycmd nc\" InheritSSHOptions=\"True\"",
        );
        for (place, nodes) in [
            ("under the root", format!("{bastion}{routes}")),
            (
                "in a folder without the attributes",
                format!("{bastion}<Node Name=\"F\" Type=\"Container\">{routes}</Node>"),
            ),
        ] {
            let import = import(file(DEFAULT_PASSWORD, "", &nodes).as_bytes(), None).unwrap();
            let [jump, ssh, rdp] = &import.connections[..] else {
                panic!("{place}: {:?}", import.connections)
            };
            assert_eq!(
                ssh.connection.jump,
                OrFolder::some(jump.connection.id),
                "{place}"
            );
            let Settings::Rdp(rdp) = &rdp.connection.settings else {
                panic!()
            };
            assert!(rdp.gateway.is_some(), "{place}");
            let skipped: Vec<&str> = import.skipped.iter().map(|s| s.item.as_str()).collect();
            assert_eq!(skipped, ["vnc", "putty"], "{place}");
        }
        // A folder that says "none" is another matter.
        let none = format!(
            "{bastion}<Node Name=\"F\" Type=\"Container\" SSHTunnelConnectionName=\"\">{}</Node>",
            node(
                "Name=\"ssh\" Hostname=\"192.0.2.1\" Protocol=\"SSH2\" \
                 SSHTunnelConnectionName=\"bastion\" InheritSSHTunnelConnectionName=\"True\""
            )
        );
        let import = import(file(DEFAULT_PASSWORD, "", &none).as_bytes(), None).unwrap();
        assert!(import.connections[1].connection.jump.named().is_none());
    }

    #[test]
    fn a_gateway_that_is_named_and_not_used_is_said() {
        for method in [
            "",
            "RDGatewayUsageMethod=\"Never\"",
            "RDGatewayUsageMethod=\"0\"",
        ] {
            let nodes = node(&format!(
                "Name=\"A\" Hostname=\"192.0.2.1\" Protocol=\"RDP\" \
                 RDGatewayHostname=\"gw.example.com\" {method}"
            ));
            let import = import(file(DEFAULT_PASSWORD, "", &nodes).as_bytes(), None).unwrap();
            assert_eq!(
                import.connections[0].notes,
                [Note::NotCarried {
                    setting: Label::new("RDGatewayHostname"),
                    reason: NotCarriedReason::Off,
                }],
                "{method}"
            );
        }
    }

    #[test]
    fn a_jump_host_in_a_folder_too_deep_is_not_another_of_its_name() {
        let depth = crate::limits::MAX_FOLDER_DEPTH + 1;
        let open = "<Node Name=\"f\" Type=\"Container\">".repeat(depth);
        let close = "</Node>".repeat(depth);
        let text = format!(
            "<Connections ConfVersion=\"2.9\">{open}{}{close}{}{}</Connections>",
            node("Name=\"bastion\" Hostname=\"192.0.2.1\" Protocol=\"SSH2\""),
            node("Name=\"bastion\" Hostname=\"192.0.2.2\" Protocol=\"SSH2\""),
            node(
                "Name=\"web\" Hostname=\"192.0.2.3\" Protocol=\"SSH2\" \
                 SSHTunnelConnectionName=\"bastion\""
            ),
        );
        let import = import(text.as_bytes(), None).unwrap();
        assert_eq!(import.connections.len(), 1);
        assert!(
            import.skipped.iter().any(|s| s.item.as_str() == "web"
                && matches!(s.reason, SkipReason::JumpAmbiguous { .. }))
        );
    }

    #[test]
    fn unreadable_encryption_is_reported_or_refused() {
        let pw = encrypt("x", DEFAULT_PASSWORD, 1000, 3);
        let one = node(&format!(
            "Name=\"A\" Hostname=\"192.0.2.1\" Protocol=\"RDP\" Password=\"{pw}\""
        ));
        let twofish = file(DEFAULT_PASSWORD, "", &one)
            .replace("EncryptionEngine=\"AES\"", "EncryptionEngine=\"Twofish\"");
        let import_twofish = import(twofish.as_bytes(), None).unwrap();
        assert!(
            import_twofish.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::UnsupportedCipher
                })
        );
        let dpapi = file(DEFAULT_PASSWORD, " KeyProtection=\"Dpapi\"", &one);
        assert!(import(dpapi.as_bytes(), None).unwrap().file_notes.contains(
            &FileNote::CredentialsNotOpened {
                problem: CredentialProblem::WindowsAccount
            }
        ));
        let old =
            file(DEFAULT_PASSWORD, "", &one).replace("ConfVersion=\"2.9\"", "ConfVersion=\"2.5\"");
        assert!(import(old.as_bytes(), None).unwrap().file_notes.contains(
            &FileNote::CredentialsNotOpened {
                problem: CredentialProblem::OldEncryption
            }
        ));
        for bad in ["999", "1000000", "x"] {
            let rounds = file(DEFAULT_PASSWORD, "", &one).replace(
                "KdfIterations=\"1000\"",
                &format!("KdfIterations=\"{bad}\""),
            );
            assert_eq!(
                import(rounds.as_bytes(), None).unwrap_err(),
                ImportError::KdfIterations
            );
        }
        let newer =
            file(DEFAULT_PASSWORD, "", &one).replace("ConfVersion=\"2.9\"", "ConfVersion=\"3.0\"");
        assert_eq!(
            import(newer.as_bytes(), None).unwrap_err(),
            ImportError::UnsupportedVersion
        );
    }

    #[test]
    fn the_work_of_opening_passwords_is_bounded() {
        let value = encrypt("x", DEFAULT_PASSWORD, 1000, 3);
        let mut limited = Keys::Open {
            password: Zeroizing::new(DEFAULT_PASSWORD.to_vec()),
            rounds: 1000,
            budget: 2500,
            built_in: true,
            used: false,
        };
        assert_eq!(limited.open(&value).unwrap().as_str(), "x");
        assert_eq!(limited.open(&value).unwrap().as_str(), "x");
        assert_eq!(
            limited.open(&value).unwrap_err(),
            CredentialProblem::WorkLimit
        );
        // The check of `Protected` is paid from the same budget.
        let root = xml::parse(&file(DEFAULT_PASSWORD, "", "")).unwrap();
        let settings = Root::read(&root).unwrap();
        let Keys::Open { budget, .. } = keys(&root, &settings, None).unwrap() else {
            panic!("the built-in password opens it");
        };
        assert_eq!(budget, MAX_KDF_ITERATIONS - 1000);
    }

    #[test]
    fn other_protocols_and_bad_nodes_are_skipped() {
        let nodes = [
            node("Name=\"T\" Hostname=\"192.0.2.1\" Protocol=\"Telnet\""),
            node("Name=\"S1\" Hostname=\"192.0.2.1\" Protocol=\"SSH1\""),
            node("Name=\"N\" Hostname=\"\" Protocol=\"RDP\""),
            node("Name=\"J\" Hostname=\"192.0.2.2\" Protocol=\"SSH2\" SSHTunnelConnectionName=\"missing\""),
            node("Name=\"OK\" Hostname=\"192.0.2.3\" Protocol=\"3\" SSHTunnelConnectionName=\"B\""),
            node("Name=\"B\" Hostname=\"192.0.2.4\" Protocol=\"SSH2\""),
        ]
        .concat();
        let import = import(file(DEFAULT_PASSWORD, "", &nodes).as_bytes(), None).unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["OK", "B"]);
        assert_eq!(
            import.connections[0].connection.jump,
            OrFolder::some(import.connections[1].connection.id)
        );
        let reasons: Vec<&SkipReason> = import.skipped.iter().map(|s| &s.reason).collect();
        assert!(matches!(reasons[0], SkipReason::UnsupportedProtocol { .. }));
        assert!(matches!(reasons[1], SkipReason::UnsupportedProtocol { .. }));
        assert_eq!(reasons[2], &SkipReason::NoHost);
        assert!(matches!(reasons[3], SkipReason::JumpNotFound { .. }));
    }

    #[test]
    fn other_files_are_refused() {
        assert_eq!(
            import(b"<Other/>", None).unwrap_err(),
            ImportError::NotTheFormat {
                expected: "an mRemoteNG connection file"
            }
        );
        assert!(matches!(
            import(b"<!DOCTYPE x []><Connections/>", None).unwrap_err(),
            ImportError::Xml { .. }
        ));
    }

    #[test]
    fn deep_folders_are_skipped_with_what_they_hold() {
        let depth = crate::limits::MAX_FOLDER_DEPTH + 2;
        let open: String = (0..depth)
            .map(|i| format!("<Node Name=\"f{i}\" Type=\"Container\">"))
            .collect();
        let close = "</Node>".repeat(depth);
        let inner = node("Name=\"deep\" Hostname=\"192.0.2.1\" Protocol=\"RDP\"");
        let text = format!("<Connections ConfVersion=\"2.9\">{open}{inner}{close}</Connections>");
        let import = import(text.as_bytes(), None).unwrap();
        assert_eq!(import.folders.len(), crate::limits::MAX_FOLDER_DEPTH);
        assert!(import.connections.is_empty());
        assert!(
            import
                .skipped
                .iter()
                .any(|s| s.item.as_str() == "deep" && s.reason == SkipReason::TooDeep)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn any_value_is_opened_or_refused(value in "[A-Za-z0-9+/=]{0,96}") {
            let _ = decrypt(&value, DEFAULT_PASSWORD, 1000);
        }

        #[test]
        fn node_attributes_are_read(protocol in "(RDP|VNC|SSH2|SSH1|0|1|3|x)", host in "[a-z0-9.:-]{0,12}",
                                    port in "[0-9a-z]{0,6}", res in "(Fullscreen|SmartSize|Res800x600|Res1x1|x)") {
            let text = format!(
                "<Connections ConfVersion=\"2.9\"><Node Name=\"n\" Type=\"Connection\" Protocol=\"{protocol}\" \
                 Hostname=\"{host}\" Port=\"{port}\" Resolution=\"{res}\"/></Connections>"
            );
            let import = import(text.as_bytes(), None).unwrap();
            prop_assert_eq!(import.connections.len() + import.skipped.len(), 1);
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
