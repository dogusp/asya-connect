//! What an imported connection may not use before the user allowed it (ARCHITECTURE 10.3): the
//! settings of it that act on the user's computer, and the credentials its file names. Both are
//! read from the connection itself, never from what the file or the import helper says about it,
//! so nothing can be left out of the list.

use asya_connect_model::{Connection, CredentialName, Settings, SshSignIn, VaultRole};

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

/// The powers of `connection`.
pub(crate) fn powers(connection: &Connection) -> Vec<ImportedPower> {
    let mut powers = settings_powers(&connection.settings);
    if connection.jump.is_some() {
        powers.insert(0, ImportedPower::Jump);
    }
    powers
}

/// The powers among a protocol's settings: every one of `Connection::powers` but the jump host,
/// which is not a setting of the protocol.
pub(crate) fn settings_powers(settings: &Settings) -> Vec<ImportedPower> {
    let all = match settings {
        Settings::Ssh(ssh) => vec![
            (!ssh.host_keys.is_default(), ImportedPower::HostKeyLookup),
            (ssh.forward_agent, ImportedPower::AgentForwarding),
            (ssh.forward_x11, ImportedPower::X11Forwarding),
            (
                matches!(ssh.sign_in, SshSignIn::KeyFile(_)),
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
        ],
        Settings::Vnc(vnc) => vec![(vnc.clipboard, ImportedPower::VncClipboard)],
    };
    all.into_iter()
        .filter_map(|(on, power)| on.then_some(power))
        .collect()
}

/// The credentials `settings` name.
pub(crate) fn credentials(settings: &Settings) -> Vec<(CredentialRole, CredentialName)> {
    let sign_in = match settings {
        Settings::Ssh(ssh) => match &ssh.sign_in {
            SshSignIn::Credential(name) => Some(name),
            _ => None,
        },
        Settings::Rdp(rdp) => rdp.credential.as_ref(),
        Settings::Vnc(vnc) => vnc.credential.as_ref(),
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
            SshSignIn::VaultCertificate { role } => Some(role.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{
        ConnectionId, ConnectionIndex, Host, HostKeyAlias, KeyPath, Name, Protocol, ProxyCommand,
        RdpGateway, SourceId,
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
        ImportedConnection::new(connection, None, Vec::new(), Vec::new())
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
            connection.jump = Some(ConnectionId::generate());
            if let Settings::Ssh(ssh) = &mut connection.settings {
                ssh.host_keys.alias = Some(HostKeyAlias::new("other").unwrap());
                ssh.forward_agent = true;
                ssh.forward_x11 = true;
                ssh.sign_in = SshSignIn::KeyFile(KeyPath::new("~/.ssh/id").unwrap());
                ssh.proxy_command = Some(ProxyCommand::new("nc %h %p").unwrap());
            }
        });
        assert_eq!(
            ssh.approvals().powers,
            [
                ImportedPower::Jump,
                ImportedPower::HostKeyLookup,
                ImportedPower::AgentForwarding,
                ImportedPower::X11Forwarding,
                ImportedPower::KeyFile,
                ImportedPower::ProxyCommand,
            ]
        );
        let vnc = imported(Protocol::Vnc, |connection| {
            if let Settings::Vnc(vnc) = &mut connection.settings {
                vnc.clipboard = true;
            }
        });
        assert_eq!(vnc.approvals().powers, [ImportedPower::VncClipboard]);
    }

    #[test]
    fn every_credential_named_is_asked_about() {
        let name = |text: &str| CredentialName::new(text).unwrap();
        let rdp = imported(Protocol::Rdp, |connection| {
            if let Settings::Rdp(rdp) = &mut connection.settings {
                rdp.credential = Some(name("office"));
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
                ssh.sign_in = SshSignIn::VaultCertificate { role: role.clone() };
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
            let none: [(SourceId, &Connection); 0] = [];
            let model = connection.powers(SourceId::generate(), &ConnectionIndex::new(none));
            let expected: Vec<ImportedPower> = [
                (model.jump.is_some(), ImportedPower::Jump),
                (!model.host_keys.is_default(), ImportedPower::HostKeyLookup),
                (model.forward_agent, ImportedPower::AgentForwarding),
                (model.forward_x11, ImportedPower::X11Forwarding),
                (model.key_file.is_some(), ImportedPower::KeyFile),
                (model.proxy_command.is_some(), ImportedPower::ProxyCommand),
                (!model.tunnels.is_empty(), ImportedPower::Tunnels),
                (model.share_folder, ImportedPower::ShareFolder),
                (model.share_printers, ImportedPower::SharePrinters),
                (model.share_smart_cards, ImportedPower::ShareSmartCards),
                (model.vnc_clipboard, ImportedPower::VncClipboard),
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
