//! What an imported connection may not use before the user allowed it (ARCHITECTURE 10.3): the
//! settings of it that act on the user's computer, and the credentials its file names. Both are
//! read from the connection itself, never from what the file or the import helper says about it,
//! so nothing can be left out of the list.

use asya_connect_model::{
    Connection, CredentialName, HostKeySettings, OrFolder, Settings, SshSignIn, VaultRole,
};

use crate::report::{CredentialRole, ImportedPower};

/// What the user is asked before an imported connection is used
/// ([`crate::ImportedConnection::approvals`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Approvals {
    /// The settings that act on the user's computer, each once, in the order of
    /// [`ImportedPower`].
    pub powers: Vec<ImportedPower>,
    /// The credentials the file names, and for what. A name the user gave a found credential
    /// ([`crate::Import::assign_credential`]) is not here: the user chose it for this
    /// connection.
    pub credentials: Vec<(CredentialRole, CredentialName)>,
    /// The HashiCorp Vault role that is to sign a certificate for it. No reader makes one; an
    /// import that came from the helper is asked about all the same.
    pub vault_role: Option<VaultRole>,
}

impl Approvals {
    /// Whether there is nothing to ask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.powers.is_empty() && self.credentials.is_empty() && self.vault_role.is_none()
    }
}

/// The powers of `connection` that its file gave it. What a folder gives it on top is in the
/// model's list (`asya_connect_model::Effective::powers`), which decides once it is saved.
pub(crate) fn powers(connection: &Connection) -> Vec<ImportedPower> {
    let mut powers = settings_powers(&connection.settings);
    if connection.jump.named().is_some() {
        powers.insert(0, ImportedPower::Jump);
    }
    powers
}

/// The powers among a protocol's settings: every one of `Effective::powers` but the jump host,
/// which is not a setting of the protocol.
pub(crate) fn settings_powers(settings: &Settings) -> Vec<ImportedPower> {
    let all = match settings {
        Settings::Ssh(ssh) => vec![
            (
                !is_usual_lookup(&ssh.host_keys),
                ImportedPower::HostKeyLookup,
            ),
            (ssh.host_keys.accept_ssh_rsa, ImportedPower::OlderHostKeys),
            (ssh.forward_agent, ImportedPower::AgentForwarding),
            (ssh.forward_x11, ImportedPower::X11Forwarding),
            (
                ssh.forward_x11 && ssh.x11_full_access,
                ImportedPower::FullX11,
            ),
            (
                matches!(ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(_))),
                ImportedPower::KeyFile,
            ),
            (ssh.proxy_command.is_some(), ImportedPower::ProxyCommand),
            (
                ssh.tunnels.iter().any(|tunnel| tunnel.enabled),
                ImportedPower::Tunnels,
            ),
        ],
        Settings::Rdp(rdp) => vec![
            (rdp.share.folder, ImportedPower::ShareFolder),
            (rdp.share.printers, ImportedPower::SharePrinters),
            (rdp.share.smart_cards, ImportedPower::ShareSmartCards),
            (rdp.share.microphone, ImportedPower::ShareMicrophone),
        ],
        Settings::Vnc(vnc) => vec![
            (vnc.clipboard, ImportedPower::VncClipboard),
            (vnc.ca_file.is_some(), ImportedPower::VncAuthorities),
        ],
    };
    all.into_iter()
        .filter_map(|(on, power)| on.then_some(power))
        .collect()
}

/// Whether a server's key is looked up as it is without any setting. Which keys are accepted is a power
/// of its own.
fn is_usual_lookup(settings: &HostKeySettings) -> bool {
    HostKeySettings {
        accept_ssh_rsa: false,
        ..settings.clone()
    }
    .is_default()
}

/// The credentials `settings` name.
pub(crate) fn credentials(settings: &Settings) -> Vec<(CredentialRole, CredentialName)> {
    let sign_in = match settings {
        Settings::Ssh(ssh) => match &ssh.sign_in {
            OrFolder::Own(SshSignIn::Credential(name)) => Some(name),
            _ => None,
        },
        Settings::Rdp(rdp) => rdp.credential.named(),
        Settings::Vnc(vnc) => vnc.credential.named(),
    };
    let gateway = match settings {
        Settings::Rdp(rdp) => rdp.gateway.as_ref().and_then(|g| g.credential.as_ref()),
        _ => None,
    };
    [
        (CredentialRole::SignIn, sign_in),
        (CredentialRole::Gateway, gateway),
    ]
    .into_iter()
    .filter_map(|(role, name)| name.map(|name| (role, name.clone())))
    .collect()
}

/// The HashiCorp Vault role `settings` name.
pub(crate) fn vault_role(settings: &Settings) -> Option<VaultRole> {
    match settings {
        Settings::Ssh(ssh) => match &ssh.sign_in {
            OrFolder::Own(SshSignIn::VaultCertificate { role }) => Some(role.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{
        CertificateFile, ConnectionId, ConnectionIndex, Host, HostKeyAlias, KeyPath, Name,
        Protocol, ProxyCommand, RdpGateway, SourceId,
    };
    use proptest::prelude::*;

    use super::*;
    use crate::ImportedConnection;

    fn imported(protocol: Protocol, change: impl FnOnce(&mut Connection)) -> ImportedConnection {
        let mut connection = Connection::new(
            Name::new("x").unwrap(),
            Host::parse("192.0.2.1").unwrap(),
            protocol,
        );
        change(&mut connection);
        ImportedConnection::new(connection, None, Vec::new(), Vec::new(), false)
    }

    #[test]
    fn a_plain_connection_asks_nothing() {
        for protocol in [Protocol::Ssh, Protocol::Rdp, Protocol::Vnc] {
            assert!(imported(protocol, |_| {}).approvals().is_empty());
        }
    }

    #[test]
    fn every_power_is_asked_about() {
        let ssh = imported(Protocol::Ssh, |connection| {
            connection.jump = OrFolder::some(ConnectionId::generate());
            if let Settings::Ssh(ssh) = &mut connection.settings {
                ssh.host_keys.alias = Some(HostKeyAlias::new("other").unwrap());
                ssh.forward_agent = true;
                ssh.forward_x11 = true;
                ssh.x11_full_access = true;
                ssh.host_keys.accept_ssh_rsa = true;
                ssh.sign_in = OrFolder::Own(SshSignIn::KeyFile(KeyPath::new("~/.ssh/id").unwrap()));
                ssh.proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
            }
        });
        assert_eq!(
            ssh.approvals().powers,
            [
                ImportedPower::Jump,
                ImportedPower::HostKeyLookup,
                ImportedPower::OlderHostKeys,
                ImportedPower::AgentForwarding,
                ImportedPower::X11Forwarding,
                ImportedPower::FullX11,
                ImportedPower::KeyFile,
                ImportedPower::ProxyCommand,
            ]
        );
        let vnc = imported(Protocol::Vnc, |connection| {
            if let Settings::Vnc(vnc) = &mut connection.settings {
                vnc.clipboard = true;
                vnc.ca_file = Some(CertificateFile::new("~/ca.pem").unwrap());
            }
        });
        assert_eq!(
            vnc.approvals().powers,
            [ImportedPower::VncClipboard, ImportedPower::VncAuthorities]
        );
    }

    #[test]
    fn every_credential_named_is_asked_about() {
        let name = |text: &str| CredentialName::new(text).unwrap();
        let rdp = imported(Protocol::Rdp, |connection| {
            if let Settings::Rdp(rdp) = &mut connection.settings {
                rdp.credential = OrFolder::some(name("office"));
                rdp.gateway = Some(RdpGateway {
                    host: Host::parse("gw.example.com").unwrap(),
                    port: None,
                    credential: Some(name("gateway")),
                });
            }
        });
        assert_eq!(
            rdp.approvals().credentials,
            [
                (CredentialRole::SignIn, name("office")),
                (CredentialRole::Gateway, name("gateway")),
            ]
        );
    }

    #[test]
    fn a_vault_role_is_asked_about() {
        let role = VaultRole::new("admin").unwrap();
        let ssh = imported(Protocol::Ssh, |connection| {
            if let Settings::Ssh(ssh) = &mut connection.settings {
                ssh.sign_in = OrFolder::Own(SshSignIn::VaultCertificate { role: role.clone() });
            }
        });
        assert_eq!(ssh.approvals().vault_role, Some(role));
        assert!(!ssh.approvals().is_empty());
    }

    proptest! {
        /// The model's own list of a connection's powers, compared one by one.
        #[test]
        fn nothing_the_model_calls_a_power_is_left_out(
            connection in asya_connect_model::strategies::connection()
        ) {
            let model = connection
                .effective(&[])
                .powers(SourceId::generate(), &ConnectionIndex::default());
            let expected: Vec<ImportedPower> = [
                (model.jump.is_some(), ImportedPower::Jump),
                (!is_usual_lookup(&model.host_keys), ImportedPower::HostKeyLookup),
                (model.host_keys.accept_ssh_rsa, ImportedPower::OlderHostKeys),
                (model.forward_agent, ImportedPower::AgentForwarding),
                (model.forward_x11, ImportedPower::X11Forwarding),
                (model.x11_full_access, ImportedPower::FullX11),
                (model.key_file.is_some(), ImportedPower::KeyFile),
                (model.proxy_command.is_some(), ImportedPower::ProxyCommand),
                (!model.tunnels.is_empty(), ImportedPower::Tunnels),
                (model.share_folder, ImportedPower::ShareFolder),
                (model.share_printers, ImportedPower::SharePrinters),
                (model.share_smart_cards, ImportedPower::ShareSmartCards),
                (model.share_microphone, ImportedPower::ShareMicrophone),
                (model.vnc_clipboard, ImportedPower::VncClipboard),
                (model.vnc_ca_file.is_some(), ImportedPower::VncAuthorities),
            ]
            .into_iter()
            .filter_map(|(on, power)| on.then_some(power))
            .collect();
            let nothing = model.is_empty();
            let asked = imported(Protocol::Ssh, |own| *own = connection).approvals();
            prop_assert_eq!(nothing, asked.powers.is_empty());
            prop_assert_eq!(asked.powers, expected);
        }
    }
}
