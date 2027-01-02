//! Remmina connection profiles (`~/.local/share/remmina/*.remmina`), one connection per file,
//! for SSH, SFTP (an SSH connection in Asya Connect), RDP and VNC; the other protocols (SPICE,
//! X2Go, web pages, commands) are skipped. Read as Remmina 1.4 reads them (`remmina_file.c`, the
//! protocol plugins): a GLib key file whose `[remmina]` group holds `name`, `protocol`,
//! `server` (`host`, `host:port`, `[v6]:port`; a VNC port below 100 is a display number),
//! `group` (folders, split by `/`) and the protocol's settings.
//!
//! Remmina encrypts saved passwords with 3DES-CBC under a random key kept in `remmina.pref`
//! (its `secret`: 24 bytes of key, 8 of IV), or keeps them in the desktop's keyring (the value
//! `.`). Given the key ([`RemminaKey`]), each password becomes a found secret; without it, or
//! from the keyring, the connection is imported without it and the note says why. 3DES-CBC has
//! no integrity check, so a wrong key is noticed by what comes out: Remmina fills a password's last
//! block with zeros, at least one, and a wrong key does not give those nor text. Such a password
//! is reported, never carried.
//!
//! An SSH tunnel (`ssh_tunnel_enabled`) becomes the connection's jump host: an SSH connection
//! of its own, shared by the profiles that use the same tunnel with the same sign-in, added before
//! the first. A profile from before Remmina 1.4 keeps its tunnel under other names, and is first
//! brought to today's as Remmina does it ([`upgrade`]).
//!
//! A way to the server that a connection cannot hold skips the profile, never makes it a direct
//! connection: a gateway Asya Connect does not take, an RDP proxy, a VNC repeater, and a proxy
//! command that is too long or holds control characters, its tunnel's too.

use std::collections::HashMap;
use std::rc::Rc;

use asya_connect_model::{
    Domain, Field, KeyPath, LoadBalanceInfo, OrFolder, Protocol, RdpGateway, RdpScreen, ScreenSize,
    Settings, SshSignIn,
};
use base64ct::{Base64, Encoding};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use zeroize::{Zeroize, Zeroizing};

use crate::build::{self, Builder, Draft, JumpRef};
use crate::error::ImportError;
use crate::ini::{Group, read_group};
use crate::limits::MAX_FILE_BYTES;
use crate::report::{
    Adjustment, CredentialProblem, CredentialRole, FileProblem, Label, NotCarriedReason, Note,
    SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{CleanNotes, check_files, decode, flag, int, split_host_port, uses_way};
use crate::{Import, InputFile};

/// Remmina's key for saved passwords, from `remmina.pref`. Wiped when dropped.
pub struct RemminaKey {
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RemminaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RemminaKey([REDACTED])")
    }
}

impl RemminaKey {
    /// The key from the contents of `remmina.pref` (`~/.config/remmina/remmina.pref`): its
    /// `[remmina_pref]` group's `secret`.
    ///
    /// # Errors
    /// [`ImportError::RemminaKey`] when the file has no usable `secret`, or the size and text
    /// errors of any file.
    pub fn from_pref(bytes: &[u8]) -> Result<Self, ImportError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ImportError::TooLarge);
        }
        let text = decode(bytes)?;
        let group = read_group(&text, "remmina_pref")
            .map_err(|_| ImportError::RemminaKey)?
            .ok_or(ImportError::RemminaKey)?;
        Self::from_secret(group.get("secret").ok_or(ImportError::RemminaKey)?)
    }

    /// The key from the Base64 `secret` itself; Remmina reads its first 32 bytes.
    ///
    /// # Errors
    /// [`ImportError::RemminaKey`] when it is not Base64 of at least 32 bytes.
    pub fn from_secret(secret: &str) -> Result<Self, ImportError> {
        let mut decoded =
            Zeroizing::new(Base64::decode_vec(secret.trim()).map_err(|_| ImportError::RemminaKey)?);
        let mut key = Zeroizing::new([0u8; 32]);
        let first = decoded.get(..32).ok_or(ImportError::RemminaKey)?;
        key.copy_from_slice(first);
        decoded.zeroize();
        Ok(Self { secret: key })
    }

    /// Opens one saved password: Base64 of 3DES-CBC, zero-padded.
    fn open(&self, value: &str) -> Result<RawSecret, CredentialProblem> {
        let mut buffer = Zeroizing::new(
            Base64::decode_vec(value.trim()).map_err(|_| CredentialProblem::Unusable)?,
        );
        if buffer.is_empty() || !buffer.len().is_multiple_of(8) {
            return Err(CredentialProblem::Unusable);
        }
        let (key, iv) = self.secret.split_at(24);
        let mut cipher = cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv)
            .map_err(|_| CredentialProblem::Unusable)?;
        let (blocks, rest) = buffer.as_chunks_mut::<8>();
        if !rest.is_empty() {
            return Err(CredentialProblem::Unusable);
        }
        for block in blocks {
            cipher.decrypt_block(block.into());
        }
        // Remmina ends every password with zeros up to the block's end, at least one, and saves
        // no empty one. Anything else is noise.
        let end = buffer
            .iter()
            .position(|&b| b == 0)
            .ok_or(CredentialProblem::WrongKey)?;
        let (plain, padding) = buffer.split_at(end);
        if plain.is_empty() || padding.len() > 8 || padding.iter().any(|&b| b != 0) {
            return Err(CredentialProblem::WrongKey);
        }
        // Without an integrity check noise can pass for that: Remmina's passwords are typed
        // text, so anything that is not text, or holds control characters, is the wrong key.
        let text = std::str::from_utf8(plain).map_err(|_| CredentialProblem::WrongKey)?;
        if text.chars().any(char::is_control) {
            return Err(CredentialProblem::WrongKey);
        }
        Ok(RawSecret::new(text))
    }
}

/// Reads Remmina profiles, one connection each; `key` opens their saved passwords.
///
/// # Errors
/// [`ImportError::Empty`] or [`ImportError::TooManyFiles`]; a file that cannot be read is
/// skipped with its reason.
pub fn import(files: &[InputFile<'_>], key: Option<&RemminaKey>) -> Result<Import, ImportError> {
    check_files(files)?;
    let mut reader = Reader {
        builder: Builder::new(),
        key,
        tunnels: HashMap::new(),
    };
    for file in files {
        if let Err((item, reason)) = reader.file(file) {
            reader.builder.skip(&item, reason);
        }
    }
    Ok(reader.builder.finish())
}

/// What identifies a tunnel: where it goes, how it signs in and with what. Two profiles whose
/// tunnels differ in any of it have two jump hosts, so that none signs in with the other's
/// password or runs the other's command.
#[derive(PartialEq, Eq, Hash)]
struct TunnelKey {
    host: String,
    port: u16,
    user: String,
    auth: i64,
    key_file: String,
    /// As saved: encrypted, which gives the same text for the same password.
    password: String,
    /// As saved.
    passphrase: String,
    proxy_command: String,
}

/// Brings a profile from before Remmina 1.4 to today's names, as Remmina does when it loads one
/// (`upgrade_sshkeys_202001` in `remmina_file.c`): `ssh_enabled` and the `ssh_` settings were
/// those of the tunnel, and of the connection too for SSH. Three things are done differently, so
/// that nothing is lost: an SFTP profile keeps its own settings as an SSH one does, an SSH
/// profile without a `server` has its own host in `ssh_server`, which then is no tunnel, and an old
/// `ssh_enabled` that is off does not switch off a tunnel that today's `ssh_tunnel_enabled`
/// switches on, as Remmina lets it.
fn upgrade(group: &mut Group, is_ssh: bool) {
    let own_host = is_ssh && group.get("server").is_none() && group.get("ssh_server").is_some();
    if own_host {
        group.copy("ssh_server", "server");
        group.remove("ssh_server");
    }
    if group.get("ssh_enabled").is_none() {
        if is_ssh && group.get("username").is_none() {
            group.copy("ssh_username", "username");
        }
        if is_ssh && group.get("password").is_none() {
            group.copy("ssh_password", "password");
        }
        return;
    }
    let tunnel = !own_host && group.get("ssh_enabled").is_some_and(uses_way);
    for setting in [
        "stricthostkeycheck",
        "kex_algorithms",
        "hostkeytypes",
        "ciphers",
        "proxycommand",
        "passphrase",
        "auth",
        "privatekey",
    ] {
        let old = format!("ssh_{setting}");
        if tunnel {
            group.copy(&old, &format!("ssh_tunnel_{setting}"));
        }
        if !is_ssh {
            group.remove(&old);
        }
    }
    for setting in ["loopback", "username", "password", "server"] {
        let old = format!("ssh_{setting}");
        if is_ssh && matches!(setting, "username" | "password") {
            group.copy(&old, setting);
        }
        group.copy(&old, &format!("ssh_tunnel_{setting}"));
        group.remove(&old);
    }
    if tunnel {
        group.copy("ssh_enabled", "ssh_tunnel_enabled");
    }
}

struct Reader<'k> {
    builder: Builder,
    key: Option<&'k RemminaKey>,
    tunnels: HashMap<TunnelKey, usize>,
}

impl Reader<'_> {
    fn file(&mut self, file: &InputFile<'_>) -> Result<(), (String, SkipReason)> {
        let file_problem = |problem| (file.name.to_owned(), SkipReason::File { problem });
        if file.bytes.is_empty() {
            return Err(file_problem(FileProblem::Empty));
        }
        if file.bytes.len() > MAX_FILE_BYTES {
            return Err(file_problem(FileProblem::TooLarge));
        }
        let text = decode(file.bytes).map_err(|_| file_problem(FileProblem::NotText))?;
        let mut group = read_group(&text, "remmina")
            .map_err(file_problem)?
            .ok_or_else(|| file_problem(FileProblem::NotTheFormat))?;
        self.builder.unreadable_lines(group.unreadable);
        let name = group.get("name").unwrap_or("").to_owned();
        self.profile(&mut group, &name).map_err(|reason| {
            let label = if name.is_empty() {
                file.name.to_owned()
            } else {
                name
            };
            (label, reason)
        })
    }

    fn profile(&mut self, group: &mut Group, name: &str) -> Result<(), SkipReason> {
        let protocol_text = group.get("protocol").unwrap_or("");
        let (protocol, sftp) = match protocol_text.to_ascii_uppercase().as_str() {
            "SSH" => (Protocol::Ssh, false),
            "SFTP" => (Protocol::Ssh, true),
            "RDP" => (Protocol::Rdp, false),
            "VNC" => (Protocol::Vnc, false),
            _ => {
                return Err(SkipReason::UnsupportedProtocol {
                    protocol: Label::new(protocol_text),
                });
            }
        };
        upgrade(group, protocol == Protocol::Ssh);
        let group = &*group;
        let folder = self
            .builder
            .folder_path(group.get("group").unwrap_or("").split('/'))?;
        let server = group.get("server").unwrap_or("");
        if server
            .get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("unix:"))
        {
            return Err(SkipReason::LocalSocket);
        }
        let (host, port) = split_host_port(server);
        let mut draft = self.builder.draft(protocol, folder, name, host)?;
        if sftp {
            draft.note(Note::Adjusted(Adjustment::SftpAsSsh));
        }
        if let Some(port) = port {
            let number = port.trim().parse::<u16>().map_err(|_| SkipReason::Port {
                value: Label::address(port),
            })?;
            if protocol == Protocol::Vnc && number < 100 {
                draft.note(Note::Adjusted(Adjustment::VncDisplayNumber));
                draft.set_port(number + 5900, port)?;
            } else {
                draft.set_port(number, port)?;
            }
        }
        draft.set_user(group.get("username").unwrap_or(""));
        if let Some(notes) = group.get("notes_text") {
            draft.set_notes(&CleanNotes::new(&unescape_uri(notes)));
        }
        match protocol {
            Protocol::Ssh => self.ssh(group, &mut draft, false)?,
            Protocol::Rdp => self.rdp(group, &mut draft)?,
            Protocol::Vnc => self.vnc(group, &mut draft)?,
        }
        for key in [
            "precommand",
            "postcommand",
            "exec",
            "run_line",
            "ssh_tunnel_command",
        ] {
            if group.get(key).is_some() {
                draft.not_carried(key, NotCarriedReason::Command);
            }
        }
        let tunnel = group
            .get("ssh_tunnel_enabled")
            .is_some_and(uses_way)
            .then(|| self.tunnel(group, &draft));
        if let Some(tunnel) = tunnel {
            draft.jump = Some(JumpRef::Draft(tunnel?));
            if group.get("ssh_tunnel_loopback").and_then(flag) == Some(true) {
                draft.set_host(asya_connect_model::Host::Ipv4(
                    std::net::Ipv4Addr::LOCALHOST,
                ));
                draft.note(Note::Adjusted(Adjustment::TunnelLoopback));
            }
        }
        self.builder.add(draft);
        Ok(())
    }

    /// Opens the saved password `key`: a found secret, or a note saying why not.
    fn password(
        &self,
        group: &Group,
        key: &str,
        draft: &mut Draft,
        kind: SecretKind,
        role: CredentialRole,
    ) {
        let Some(value) = group.get(key) else {
            return;
        };
        if value == "." {
            draft.credential_not_imported(role, CredentialProblem::Keyring);
            return;
        }
        let Some(remmina_key) = self.key else {
            draft.credential_not_imported(role, CredentialProblem::NoKey);
            return;
        };
        match remmina_key.open(value) {
            Ok(secret) => draft.secret(kind, Rc::new(secret), role, None),
            Err(problem) => draft.credential_not_imported(role, problem),
        }
    }

    /// The SSH settings, of an SSH profile or (with `tunnel`) of a tunnel.
    fn ssh(&self, group: &Group, draft: &mut Draft, tunnel: bool) -> Result<(), SkipReason> {
        let prefix = if tunnel { "ssh_tunnel_" } else { "ssh_" };
        let get = |key: &str| group.get(&format!("{prefix}{key}"));
        let auth = get("auth").and_then(int).unwrap_or(0);
        let password_key = if tunnel {
            "ssh_tunnel_password"
        } else {
            "password"
        };
        let user = draft.user.clone();
        match auth {
            1 => {
                let path =
                    get("privatekey").and_then(|p| draft.typed(Field::KeyFile, p, KeyPath::new));
                if let Some(path) = path {
                    let kind = SecretKind::KeyPassphrase {
                        key_file: path.clone(),
                    };
                    self.password(
                        group,
                        &format!("{prefix}passphrase"),
                        draft,
                        kind,
                        CredentialRole::KeyPassphrase,
                    );
                    if let Settings::Ssh(ssh) = &mut draft.settings {
                        ssh.sign_in = OrFolder::Own(SshSignIn::KeyFile(path));
                    }
                } else if get("passphrase").is_some() {
                    draft.credential_not_imported(
                        CredentialRole::KeyPassphrase,
                        CredentialProblem::NoKeyFile,
                    );
                }
            }
            2 | 3 => {
                if auth == 3 {
                    draft.note(Note::Adjusted(Adjustment::AgentKeys));
                }
                if let Settings::Ssh(ssh) = &mut draft.settings {
                    ssh.sign_in = OrFolder::Own(SshSignIn::Agent);
                }
            }
            4 => draft.not_carried("Kerberos (GSSAPI) sign-in", NotCarriedReason::NotSupported),
            _ => {
                self.password(
                    group,
                    password_key,
                    draft,
                    SecretKind::Password { user },
                    CredentialRole::SignIn,
                );
            }
        }
        if get("certfile").is_some() {
            draft.not_carried(&format!("{prefix}certfile"), NotCarriedReason::NotYet);
        }
        if let Some(command) = get("proxycommand") {
            draft.set_proxy_command(command)?;
        }
        if get("stricthostkeycheck").and_then(flag) == Some(false) {
            draft.not_carried(
                &format!("{prefix}stricthostkeycheck"),
                NotCarriedReason::AlwaysChecked,
            );
        }
        for key in ["ciphers", "kex_algorithms", "hostkeytypes", "allow_ssh_rsa"] {
            if get(key).is_some_and(|v| v != "0") {
                draft.not_carried(&format!("{prefix}{key}"), NotCarriedReason::NotSupported);
            }
        }
        Ok(())
    }

    fn rdp(&self, group: &Group, draft: &mut Draft) -> Result<(), SkipReason> {
        // FreeRDP is given the proxy when both are set.
        if group.get("proxy_hostname").is_some() {
            match group.get("proxy_type") {
                None | Some("no_proxy") => {
                    draft.not_carried("proxy_hostname", NotCarriedReason::Off);
                }
                Some(_) => {
                    return Err(SkipReason::RouteNotSupported {
                        setting: Label::new("proxy_hostname"),
                    });
                }
            }
        }
        let domain = group
            .get("domain")
            .and_then(|d| draft.typed(Field::RdpDomain, d, Domain::new));
        let user = draft.user.clone();
        self.password(
            group,
            "password",
            draft,
            SecretKind::Password { user },
            CredentialRole::SignIn,
        );
        let gateway: Option<RdpGateway> = group
            .get("gateway_server")
            .map(build::gateway)
            .transpose()?;
        if gateway.is_some() {
            if group.get("gateway_usage").and_then(flag) == Some(true) {
                draft.note(Note::Adjusted(Adjustment::GatewayAlways));
            }
            let gateway_user = group
                .get("gateway_username")
                .and_then(|u| asya_connect_model::UserName::new(u.trim()).ok());
            self.password(
                group,
                "gateway_password",
                draft,
                SecretKind::Password { user: gateway_user },
                CredentialRole::Gateway,
            );
            if group.get("gateway_domain").is_some() {
                draft.not_carried("gateway_domain", NotCarriedReason::NotSupported);
            }
        }
        let screen = match group.get("resolution_mode").and_then(int) {
            Some(0) => {
                let side = |key| {
                    group
                        .get(key)
                        .and_then(int)
                        .and_then(|n| u16::try_from(n).ok())
                };
                match (side("resolution_width"), side("resolution_height")) {
                    (Some(w), Some(h)) => ScreenSize::new(w, h)
                        .map(RdpScreen::Fixed)
                        .unwrap_or(RdpScreen::FitWindow),
                    _ => RdpScreen::FitWindow,
                }
            }
            Some(1) => {
                draft.note(Note::Adjusted(Adjustment::ScreenFitsWindow));
                RdpScreen::FitWindow
            }
            _ => RdpScreen::FitWindow,
        };
        let sound = group.get("sound").unwrap_or("off");
        if sound == "remote" {
            draft.note(Note::Adjusted(Adjustment::SoundOnRemoteOff));
        }
        let folder = group
            .get("drive")
            .or_else(|| group.get("sharefolder"))
            .is_some();
        if folder {
            draft.note(Note::Adjusted(Adjustment::DrivesAsFolder));
        }
        if group.get("smartcardname").is_some() || group.get("smartcard_pin").is_some() {
            draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::SmartCardPin);
        }
        let load_balance_info = group
            .get("loadbalanceinfo")
            .and_then(|info| draft.typed(Field::RdpLoadBalanceInfo, info, LoadBalanceInfo::new));
        if let Settings::Rdp(rdp) = &mut draft.settings {
            rdp.load_balance_info = load_balance_info;
            rdp.admin_session = group.get("console").and_then(flag) == Some(true);
            // Of the kinds it may be told to use, the one that insists on it.
            rdp.require_nla = group.get("security") == Some("nla");
            // The device to record from; "0" is none.
            rdp.share.microphone = group.get("microphone").is_some_and(|device| device != "0");
            rdp.domain = domain;
            rdp.gateway = gateway;
            rdp.screen = screen;
            rdp.all_monitors = group.get("multimon").and_then(flag) == Some(true);
            rdp.share.clipboard = group.get("disableclipboard").and_then(flag) != Some(true);
            rdp.share.sound = sound.starts_with("local");
            rdp.share.printers = group.get("shareprinter").and_then(flag) == Some(true);
            rdp.share.smart_cards = group.get("sharesmartcard").and_then(flag) == Some(true);
            rdp.share.folder = folder;
        }
        for key in ["shareparallel", "shareserial", "usb"] {
            if group.get(key).is_some_and(|v| v != "0") {
                draft.not_carried(key, NotCarriedReason::NotSupported);
            }
        }
        if group.get("cert_ignore").and_then(flag) == Some(true) {
            draft.not_carried("cert_ignore", NotCarriedReason::AlwaysChecked);
        }
        Ok(())
    }

    fn vnc(&self, group: &Group, draft: &mut Draft) -> Result<(), SkipReason> {
        if group.get("proxy").is_some() {
            // A repeater: `server` is then a name only the repeater knows.
            return Err(SkipReason::RouteNotSupported {
                setting: Label::new("proxy"),
            });
        }
        let user = draft.user.clone();
        self.password(
            group,
            "password",
            draft,
            SecretKind::Password { user },
            CredentialRole::SignIn,
        );
        if let Settings::Vnc(vnc) = &mut draft.settings {
            vnc.view_only = group.get("viewonly").and_then(flag) == Some(true);
            // Off unless the profile says so itself: Asya Connect's own default for VNC.
            vnc.clipboard = group.get("disableclipboard").and_then(flag) == Some(false);
            vnc.scale_to_window = group.get("scale").and_then(flag) == Some(true);
        }
        Ok(())
    }

    /// The tunnel host as a connection of its own, shared by every profile using it; its
    /// index.
    fn tunnel(&mut self, group: &Group, of: &Draft) -> Result<usize, SkipReason> {
        let server = group.get("ssh_tunnel_server").unwrap_or("");
        let (host, port) = if server.is_empty() {
            // "Same server at port 22".
            (of.host().to_string(), None)
        } else {
            let (h, p) = split_host_port(server);
            (h.to_owned(), p.map(str::to_owned))
        };
        let text = |key: &str| group.get(key).unwrap_or("").to_owned();
        let user = text("ssh_tunnel_username");
        let auth = group.get("ssh_tunnel_auth").and_then(int).unwrap_or(0);
        let not_found = || SkipReason::JumpNotFound {
            jump: Label::address(if server.is_empty() { &host } else { server }),
        };
        let port_number = match port.as_deref() {
            Some(p) => p.trim().parse::<u16>().map_err(|_| not_found())?,
            None => 22,
        };
        let key = TunnelKey {
            host: host.to_ascii_lowercase(),
            port: port_number,
            user: user.clone(),
            auth,
            key_file: text("ssh_tunnel_privatekey"),
            password: text("ssh_tunnel_password"),
            passphrase: text("ssh_tunnel_passphrase"),
            proxy_command: text("ssh_tunnel_proxycommand"),
        };
        if let Some(&at) = self.tunnels.get(&key) {
            return Ok(at);
        }
        let mut tunnel = self
            .builder
            .draft(Protocol::Ssh, of.folder(), &host, &host)
            .map_err(|_| not_found())?;
        tunnel
            .set_port(port_number, port.as_deref().unwrap_or("22"))
            .map_err(|_| not_found())?;
        tunnel.set_user(&user);
        self.ssh(group, &mut tunnel, true)?;
        tunnel.note(Note::AddedAsJumpHost { of: of.label() });
        let at = self
            .builder
            .add(tunnel)
            .ok_or_else(|| SkipReason::JumpNotImported {
                jump: Label::new(&host),
            })?;
        self.tunnels.insert(key, at);
        Ok(at)
    }
}

/// `notes_text` is URI-escaped (`g_uri_unescape_string`); text that does not unescape is kept
/// as written.
fn unescape_uri(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if b == b'%'
            && let Some(hex) = bytes.get(at + 1..at + 3)
            && let Ok(hex) = std::str::from_utf8(hex)
            && let Ok(value) = u8::from_str_radix(hex, 16)
        {
            out.push(value);
            at += 3;
        } else {
            out.push(b);
            at += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Host, Port};
    use cbc::cipher::BlockModeEncrypt;
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;

    /// A made-up `remmina.pref` secret (32 bytes 0..31, as Base64).
    const SECRET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// Encrypts as `remmina_crypt_encrypt` does: zero-padded to 8 bytes, always ending in zero.
    fn encrypt(secret: &str, plain: &str) -> String {
        let key = Base64::decode_vec(secret).unwrap();
        let mut buffer = plain.as_bytes().to_vec();
        buffer.push(0);
        while !buffer.len().is_multiple_of(8) {
            buffer.push(0);
        }
        let mut cipher =
            cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key[..24], &key[24..32]).unwrap();
        let (blocks, _) = buffer.as_chunks_mut::<8>();
        for block in blocks {
            cipher.encrypt_block(block.into());
        }
        Base64::encode_string(&buffer)
    }

    fn profile(text: &str) -> Import {
        let key = RemminaKey::from_secret(SECRET).unwrap();
        import(
            &[InputFile {
                name: "p.remmina",
                bytes: text.as_bytes(),
            }],
            Some(&key),
        )
        .unwrap()
    }

    #[test]
    fn the_key_is_read_from_remmina_pref() {
        let pref = format!("[remmina_pref]\nsecret={SECRET}\nsave_view_mode=1\n");
        let key = RemminaKey::from_pref(pref.as_bytes()).unwrap();
        assert_eq!(
            key.open(&encrypt(SECRET, "hunter2")).unwrap().as_str(),
            "hunter2"
        );
        assert_eq!(format!("{key:?}"), "RemminaKey([REDACTED])");
        assert_eq!(
            RemminaKey::from_pref(b"[remmina_pref]\n").unwrap_err(),
            ImportError::RemminaKey
        );
        assert_eq!(
            RemminaKey::from_secret("AAEC").unwrap_err(),
            ImportError::RemminaKey
        );
    }

    #[test]
    fn an_rdp_profile_is_read() {
        let text = format!(
            "[remmina]\nname=Desk\nprotocol=RDP\nserver=desk.example.com:3390\ngroup=Prod/Win\n\
             username=alice\ndomain=EXAMPLE\npassword={}\nresolution_mode=0\nresolution_width=1600\n\
             resolution_height=900\nsound=local\nshareprinter=1\nmultimon=1\ndrive=/home/alice/share\n\
             gateway_server=gw.example.com:8443\ngateway_usage=1\ngateway_username=alice\n\
             gateway_password=.\nprecommand=/usr/bin/true\nnotes_text=first%0Asecond\n",
            encrypt(SECRET, "pässword")
        );
        let import = profile(&text);
        let c = &import.connections[0];
        assert_eq!(c.connection.name.as_str(), "Desk");
        assert_eq!(c.connection.port, Some(Port::new(3390).unwrap()));
        assert_eq!(
            c.connection.notes.as_ref().unwrap().as_str(),
            "first\nsecond"
        );
        assert_eq!(import.folders.len(), 2);
        let Settings::Rdp(rdp) = &c.connection.settings else {
            panic!()
        };
        assert_eq!(rdp.domain.as_ref().unwrap().as_str(), "EXAMPLE");
        assert_eq!(
            rdp.screen,
            RdpScreen::Fixed(ScreenSize::new(1600, 900).unwrap())
        );
        assert!(rdp.share.sound && rdp.share.printers && rdp.share.folder && rdp.all_monitors);
        let gateway = rdp.gateway.as_ref().unwrap();
        assert_eq!(gateway.port, Some(Port::new(8443).unwrap()));
        assert_eq!(import.secrets.len(), 1);
        assert_eq!(import.secrets[0].value.expose_secret(), "pässword");
        assert!(c.notes.contains(&Note::CredentialNotImported {
            role: CredentialRole::Gateway,
            problem: CredentialProblem::Keyring
        }));
        assert!(c.notes.contains(&Note::NotCarried {
            setting: Label::new("precommand"),
            reason: NotCarriedReason::Command
        }));
        assert!(c.notes.contains(&Note::Adjusted(Adjustment::GatewayAlways)));
    }

    #[test]
    fn a_farm_an_administrative_session_nla_and_the_microphone_are_read() {
        let read = |lines: &str| {
            let import = profile(&format!(
                "[remmina]\nname=Desk\nprotocol=RDP\nserver=192.0.2.1\n{lines}"
            ));
            let imported = &import.connections[0];
            let Settings::Rdp(rdp) = &imported.connection.settings else {
                panic!()
            };
            (rdp.clone(), imported.notes.clone())
        };
        let (rdp, notes) = read(
            "loadbalanceinfo=tsv://MS Terminal Services Plugin.1.Farm\nconsole=1\nsecurity=nla\n\
             microphone=sys:pulse\n",
        );
        assert_eq!(
            rdp.load_balance_info.as_ref().unwrap().as_str(),
            "tsv://MS Terminal Services Plugin.1.Farm"
        );
        assert!(rdp.admin_session && rdp.require_nla && rdp.share.microphone);
        let power = Note::PowerOn(crate::ImportedPower::ShareMicrophone);
        assert!(notes.contains(&power));
        let named = |key: &str| {
            notes
                .iter()
                .any(|n| matches!(n, Note::NotCarried { setting, .. } if setting.as_str() == key))
        };
        assert!(!named("microphone") && !named("loadbalanceinfo"));
        for lines in ["", "console=0\nsecurity=tls\nmicrophone=0\n"] {
            let (rdp, _) = read(lines);
            assert!(!rdp.admin_session && !rdp.require_nla && !rdp.share.microphone);
            assert!(rdp.load_balance_info.is_none());
        }
    }

    #[test]
    fn ssh_profiles_sign_in_as_remmina_does() {
        let text = format!(
            "[remmina]\nname=Web\nprotocol=SFTP\nserver=web.example.com\nusername=alice\n\
             ssh_auth=1\nssh_privatekey=/home/alice/.ssh/id_ed25519\nssh_passphrase={}\n\
             ssh_proxycommand=nc -X 5 -x proxy.example.com %h %p\nssh_stricthostkeycheck=0\n",
            encrypt(SECRET, "key words")
        );
        let import = profile(&text);
        let c = &import.connections[0];
        let Settings::Ssh(ssh) = &c.connection.settings else {
            panic!()
        };
        assert!(
            matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == "/home/alice/.ssh/id_ed25519")
        );
        assert_eq!(
            ssh.proxy_command.as_ref().unwrap().as_str(),
            "nc -X 5 -x proxy.example.com %h %p"
        );
        assert!(c.notes.contains(&Note::ProxyCommandOff));
        assert!(c.notes.contains(&Note::Adjusted(Adjustment::SftpAsSsh)));
        assert_eq!(c.credentials[0].role, CredentialRole::KeyPassphrase);
        assert!(
            matches!(&import.secrets[0].kind, SecretKind::KeyPassphrase { key_file } if key_file.as_str().ends_with("id_ed25519"))
        );
        for (auth, expected) in [
            ("2", OrFolder::Own(SshSignIn::Agent)),
            ("3", OrFolder::Own(SshSignIn::Agent)),
            ("5", OrFolder::Folder),
        ] {
            let import = profile(&format!(
                "[remmina]\nname=x\nprotocol=SSH\nserver=192.0.2.1\nssh_auth={auth}\n"
            ));
            let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
                panic!()
            };
            assert_eq!(ssh.sign_in, expected);
        }
    }

    #[test]
    fn a_tunnel_becomes_a_shared_jump_host() {
        let tunnel = "ssh_tunnel_enabled=1\nssh_tunnel_server=bastion.example.com:2222\n\
                      ssh_tunnel_username=alice\nssh_tunnel_auth=2\n";
        let import = import(
            &[
                InputFile {
                    name: "a.remmina",
                    bytes: format!("[remmina]\nname=A\nprotocol=VNC\nserver=192.0.2.1:1\n{tunnel}ssh_tunnel_loopback=1\n").as_bytes(),
                },
                InputFile {
                    name: "b.remmina",
                    bytes: format!("[remmina]\nname=B\nprotocol=RDP\nserver=192.0.2.2\n{tunnel}").as_bytes(),
                },
            ],
            None,
        )
        .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["bastion.example.com", "A", "B"]);
        let bastion = &import.connections[0].connection;
        assert_eq!(bastion.port, Some(Port::new(2222).unwrap()));
        let a = &import.connections[1];
        assert_eq!(a.connection.jump, OrFolder::some(bastion.id));
        assert_eq!(
            import.connections[2].connection.jump,
            OrFolder::some(bastion.id)
        );
        assert_eq!(a.connection.host, Host::parse("127.0.0.1").unwrap());
        assert_eq!(a.connection.port, Some(Port::new(5901).unwrap()));
        assert!(
            a.notes
                .contains(&Note::Adjusted(Adjustment::TunnelLoopback))
        );
        assert!(
            a.notes
                .contains(&Note::Adjusted(Adjustment::VncDisplayNumber))
        );
        assert!(
            import.connections[0]
                .notes
                .contains(&Note::AddedAsJumpHost {
                    of: Label::new("A")
                })
        );
    }

    fn reason(text: &str) -> SkipReason {
        let import = profile(text);
        assert!(import.connections.is_empty(), "{text}");
        import.skipped[0].reason.clone()
    }

    #[test]
    fn a_wrong_key_is_noticed_by_the_padding() {
        let key = RemminaKey::from_secret(SECRET).unwrap();
        let seal = |bytes: &[u8]| {
            let secret = Base64::decode_vec(SECRET).unwrap();
            let mut buffer = bytes.to_vec();
            let mut cipher =
                cbc::Encryptor::<des::TdesEde3>::new_from_slices(&secret[..24], &secret[24..32])
                    .unwrap();
            for block in buffer.as_chunks_mut::<8>().0 {
                cipher.encrypt_block(block.into());
            }
            Base64::encode_string(&buffer)
        };
        for good in ["a", "1234567", "12345678", "123456789", "pässword"] {
            assert_eq!(key.open(&encrypt(SECRET, good)).unwrap().as_str(), good);
        }
        for noise in [
            &b"abcdefgh"[..],
            b"abc\0defg",
            b"abc\0\0\0\0x",
            b"abc\0\0\0\0\0\0\0\0\0\0\0\0\0",
            b"\0\0\0\0\0\0\0\0",
        ] {
            assert_eq!(
                key.open(&seal(noise)).unwrap_err(),
                CredentialProblem::WrongKey,
                "{noise:?}"
            );
        }
    }

    #[test]
    fn a_tunnel_is_shared_only_with_the_same_sign_in() {
        let base = "ssh_tunnel_enabled=1\nssh_tunnel_server=bastion.example.com\n\
                    ssh_tunnel_username=alice\n";
        let count = |a: &str, b: &str| {
            let files = [a, b].map(|extra| {
                format!("[remmina]\nname=x\nprotocol=VNC\nserver=192.0.2.1\n{base}{extra}")
            });
            let files: Vec<InputFile<'_>> = files
                .iter()
                .map(|text| InputFile {
                    name: "x.remmina",
                    bytes: text.as_bytes(),
                })
                .collect();
            let key = RemminaKey::from_secret(SECRET).unwrap();
            let import = import(&files, Some(&key)).unwrap();
            assert_eq!(import.check(), Ok(()));
            import.connections.len() - 2
        };
        let password = |plain: &str| format!("ssh_tunnel_password={}\n", encrypt(SECRET, plain));
        assert_eq!(count(&password("one"), &password("one")), 1);
        assert_eq!(count(&password("one"), &password("two")), 2);
        assert_eq!(count(&password("one"), ""), 2);
        let key_file = "ssh_tunnel_auth=1\nssh_tunnel_privatekey=/home/alice/key\n";
        let passphrase = format!("ssh_tunnel_passphrase={}\n", encrypt(SECRET, "x"));
        assert_eq!(count(key_file, &format!("{key_file}{passphrase}")), 2);
        let command = "ssh_tunnel_proxycommand=nc %h %p\n";
        assert_eq!(count(command, command), 1);
        assert_eq!(
            count(command, ""),
            2,
            "nobody runs another profile's command"
        );
    }

    #[test]
    fn a_profile_from_before_1_4_keeps_its_tunnel() {
        let old = format!(
            "[remmina]\nname=Desk\nprotocol=RDP\nserver=192.0.2.1\nusername=alice\nssh_enabled=1\n\
             ssh_server=bastion.example.com:2222\nssh_username=carol\nssh_auth=0\nssh_password={}\n\
             ssh_proxycommand=nc %h %p\n",
            encrypt(SECRET, "hunter2")
        );
        let import = profile(&old);
        let [bastion, desk] = &import.connections[..] else {
            panic!("{import:?}")
        };
        assert_eq!(desk.connection.jump, OrFolder::some(bastion.connection.id));
        assert_eq!(desk.connection.user.named().unwrap().as_str(), "alice");
        assert_eq!(
            bastion.connection.host,
            Host::parse("bastion.example.com").unwrap()
        );
        assert_eq!(bastion.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(bastion.connection.user.named().unwrap().as_str(), "carol");
        assert_eq!(import.secrets[0].value.expose_secret(), "hunter2");
        assert_eq!(bastion.credentials.len(), 1);
        assert!(desk.credentials.is_empty());
        let Settings::Ssh(ssh) = &bastion.connection.settings else {
            panic!()
        };
        assert!(ssh.proxy_command.is_some());
        // Switched off, there is none.
        let off = profile(&old.replace("ssh_enabled=1", "ssh_enabled=0"));
        assert_eq!(off.connections.len(), 1);
        assert_eq!(off.connections[0].connection.jump, OrFolder::Folder);
    }

    #[test]
    fn key_files_of_windows_are_carried_and_those_of_other_computers_are_not() {
        for (path, kept) in [
            (r"C:\keys\id", true),
            (r"\\server.example.com\share\id", false),
            ("//server.example.com/share/id", false),
        ] {
            let import = profile(&format!(
                "[remmina]\nname=x\nprotocol=SSH\nserver=192.0.2.1\nssh_auth=1\n\
                 ssh_tunnel_enabled=0\nssh_privatekey={path}\n"
            ));
            let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
                panic!("SSH")
            };
            assert_eq!(
                matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == path),
                kept,
                "{path}"
            );
        }
    }

    #[test]
    fn a_tunnel_is_off_only_when_the_profile_says_so() {
        let text = |switches: &str| {
            format!(
                "[remmina]\nname=Desk\nprotocol=RDP\nserver=192.0.2.1\n\
                 ssh_tunnel_server=bastion.example.com\n{switches}"
            )
        };
        for on in ["1", "true", "TRUE", "yes", "on", "2"] {
            for (key, old) in [("ssh_tunnel_enabled", ""), ("ssh_enabled", "")]
                .into_iter()
                .chain([("ssh_tunnel_enabled", "ssh_enabled=0\n")])
            {
                let import = profile(&text(&format!("{key}={on}\n{old}")));
                assert_eq!(import.connections.len(), 2, "{key}={on} {old}");
                assert!(
                    import.connections[1].connection.jump.named().is_some(),
                    "{key}={on} {old}"
                );
            }
        }
        for off in [
            "",
            "ssh_tunnel_enabled=0\n",
            "ssh_tunnel_enabled=false\n",
            "ssh_enabled=0\n",
        ] {
            let import = profile(&text(off));
            assert_eq!(import.connections.len(), 1, "{off}");
            assert!(import.connections[0].connection.jump.named().is_none());
        }
    }

    #[test]
    fn an_ssh_profile_from_before_1_4_has_its_own_settings_and_the_tunnel() {
        let import = profile(
            "[remmina]\nname=Web\nprotocol=SSH\nserver=192.0.2.1\nssh_enabled=1\n\
             ssh_server=bastion.example.com\nssh_username=carol\nssh_auth=2\n",
        );
        let [bastion, web] = &import.connections[..] else {
            panic!("{import:?}")
        };
        assert_eq!(web.connection.jump, OrFolder::some(bastion.connection.id));
        for connection in [bastion, web] {
            assert_eq!(
                connection.connection.user.named().unwrap().as_str(),
                "carol"
            );
            let Settings::Ssh(ssh) = &connection.connection.settings else {
                panic!()
            };
            assert_eq!(ssh.sign_in, OrFolder::Own(SshSignIn::Agent));
        }
        // Without a server, its own host is in `ssh_server`.
        for enabled in ["ssh_enabled=1\n", "ssh_enabled=0\n", ""] {
            let import = profile(&format!(
                "[remmina]\nname=Old\nprotocol=SSH\nssh_server=web.example.com\nssh_username=carol\n{enabled}"
            ));
            let [old] = &import.connections[..] else {
                panic!("{import:?}")
            };
            assert_eq!(old.connection.host, Host::parse("web.example.com").unwrap());
            assert_eq!(old.connection.user.named().unwrap().as_str(), "carol");
            assert_eq!(old.connection.jump, OrFolder::Folder);
        }
    }

    #[test]
    fn a_route_that_cannot_be_kept_is_never_a_direct_connection() {
        let rdp = "[remmina]\nname=x\nprotocol=RDP\nserver=192.0.2.1\n";
        for bad in ["-gw.example.com", "gw.example.com:0", "gw.example.com:x"] {
            assert!(matches!(
                reason(&format!("{rdp}gateway_server={bad}\n")),
                SkipReason::Gateway { .. }
            ));
        }
        let proxy = "proxy_hostname=proxy.example.com\n";
        assert!(matches!(
            reason(&format!("{rdp}{proxy}proxy_type=socks5\n")),
            SkipReason::RouteNotSupported { .. }
        ));
        for unused in ["", "proxy_type=no_proxy\n"] {
            let import = profile(&format!("{rdp}{proxy}{unused}"));
            assert!(import.connections[0].notes.contains(&Note::NotCarried {
                setting: Label::new("proxy_hostname"),
                reason: NotCarriedReason::Off
            }));
        }
        let vnc = "[remmina]\nname=x\nprotocol=VNC\nserver=192.0.2.1\n";
        assert!(matches!(
            reason(&format!("{vnc}proxy=repeater.example.com\n")),
            SkipReason::RouteNotSupported { .. }
        ));
        let long = "x".repeat(2000);
        let ssh = "[remmina]\nname=x\nprotocol=SSH\nserver=192.0.2.1\n";
        assert!(matches!(
            reason(&format!("{ssh}ssh_proxycommand={long}\n")),
            SkipReason::ProxyCommand { .. }
        ));
        let tunnel = "ssh_tunnel_enabled=1\nssh_tunnel_server=bastion.example.com\n";
        assert!(matches!(
            reason(&format!("{vnc}{tunnel}ssh_tunnel_proxycommand={long}\n")),
            SkipReason::ProxyCommand { .. }
        ));
        for bad in ["-b.example.com", "b.example.com:0", "b.example.com:x"] {
            assert!(matches!(
                reason(&format!(
                    "{vnc}ssh_tunnel_enabled=1\nssh_tunnel_server={bad}\n"
                )),
                SkipReason::JumpNotFound { .. }
            ));
        }
    }

    #[test]
    fn the_vnc_clipboard_is_shared_only_when_the_profile_says_so() {
        for (line, on) in [
            ("", false),
            ("disableclipboard=1\n", false),
            ("disableclipboard=0\n", true),
        ] {
            let import = profile(&format!(
                "[remmina]\nname=x\nprotocol=VNC\nserver=192.0.2.1\n{line}"
            ));
            let Settings::Vnc(vnc) = &import.connections[0].connection.settings else {
                panic!()
            };
            assert_eq!(vnc.clipboard, on);
            assert_eq!(
                import.connections[0]
                    .approvals()
                    .powers
                    .contains(&crate::ImportedPower::VncClipboard),
                on
            );
        }
    }

    #[test]
    fn passwords_without_the_key_or_in_the_keyring_are_reported() {
        let text = format!(
            "[remmina]\nname=V\nprotocol=VNC\nserver=192.0.2.1\npassword={}\n",
            encrypt(SECRET, "x")
        );
        let import = import(
            &[InputFile {
                name: "v.remmina",
                bytes: text.as_bytes(),
            }],
            None,
        )
        .unwrap();
        assert!(
            import.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::NoKey
                })
        );
        let other =
            RemminaKey::from_secret("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=").unwrap();
        let wrong = import_with(&text, &other);
        assert!(wrong.secrets.is_empty());
        assert!(
            wrong.connections[0]
                .notes
                .contains(&Note::CredentialNotImported {
                    role: CredentialRole::SignIn,
                    problem: CredentialProblem::WrongKey
                })
        );
    }

    fn import_with(text: &str, key: &RemminaKey) -> Import {
        import(
            &[InputFile {
                name: "v.remmina",
                bytes: text.as_bytes(),
            }],
            Some(key),
        )
        .unwrap()
    }

    #[test]
    fn other_protocols_and_bad_files_are_skipped() {
        let import = import(
            &[
                InputFile {
                    name: "s.remmina",
                    bytes: b"[remmina]\nname=S\nprotocol=SPICE\nserver=192.0.2.1\n",
                },
                InputFile {
                    name: "n.remmina",
                    bytes: b"[other]\nname=x\n",
                },
                InputFile {
                    name: "h.remmina",
                    bytes: b"[remmina]\nname=H\nprotocol=SSH\nserver=unix:///tmp/x\n",
                },
            ],
            None,
        )
        .unwrap();
        assert!(import.connections.is_empty());
        assert!(matches!(
            import.skipped[0].reason,
            SkipReason::UnsupportedProtocol { .. }
        ));
        assert_eq!(
            import.skipped[1].reason,
            SkipReason::File {
                problem: FileProblem::NotTheFormat
            }
        );
        assert_eq!(import.skipped[1].item.as_str(), "n.remmina");
        assert_eq!(import.skipped[2].reason, SkipReason::LocalSocket);
    }

    #[test]
    fn uri_escapes_are_undone() {
        assert_eq!(unescape_uri("a%20b%0A%zz%"), "a b\n%zz%");
        assert_eq!(unescape_uri("%FF"), "%FF", "not UTF-8: kept as written");
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_skipped(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let import = import(&[InputFile { name: "x.remmina", bytes: &bytes }], None).unwrap();
            prop_assert!(import.connections.len() + import.skipped.len() >= 1);
        }

        #[test]
        fn wrong_ciphertext_never_panics(value in "[A-Za-z0-9+/=]{0,40}") {
            let key = RemminaKey::from_secret(SECRET).unwrap();
            let _ = key.open(&value);
        }

        #[test]
        fn profiles_are_read(lines in proptest::collection::vec(
            "(name|protocol|server|group|username|ssh_auth|ssh_enabled|ssh_server|ssh_tunnel_enabled|ssh_tunnel_server|gateway_server|proxy|resolution_mode|sound)=(SSH|RDP|VNC|SFTP|[a-z0-9./:\\[\\] -]{0,10})", 0..10)) {
            let text = format!("[remmina]\n{}", lines.join("\n"));
            let import = import(&[InputFile { name: "x.remmina", bytes: text.as_bytes() }], None).unwrap();
            prop_assert_eq!(import.check(), Ok(()));
        }
    }
}
