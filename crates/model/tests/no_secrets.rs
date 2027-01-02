//! Proves that the connection model has no place for a secret (CLAUDE.md, "Never leak a
//! credential"; credential-safety invariants 1 and 9).
//!
//! Every struct and enum of the model is destructured here **exhaustively**, with the type of
//! every field written out. Adding a field anywhere makes this file fail to compile, so nobody can
//! add a `password`, `passphrase`, `private_key` or `token` field without changing this test, and
//! the review of that change sees it. The types listed are all names, addresses, paths, flags or
//! ids: none of them can carry a secret's value.
//!
//! **If you are here because this file stopped compiling:** a new field must not hold a secret.
//! Secrets live in the vault or the Secret Service; a connection only names them
//! ([`CredentialName`]).

#![allow(
    clippy::unwrap_used,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use asya_connect_model::{
    CertificateFile, Connection, ConnectionId, ConnectionIndex, ConnectionRef, CredentialName,
    Description, Domain, Endpoint, Folder, FolderDefaults, FolderId, Forward, HopPower, Host,
    HostKeyAlias, HostKeyFile, HostKeySettings, JumpError, JumpPower, KeepAlive, KeyPath,
    KeyboardLayout, LoadBalanceInfo, Name, Notes, OrFolder, Port, Powers, Protocol, ProxyCommand,
    RdpGateway, RdpScreen, RdpSettings, RdpShare, Recipient, ScreenSize, ServerFolder, Settings,
    SourceConnections, SourceId, SshSettings, SshSignIn, TerminalType, Tunnel, TunnelId,
    TunnelPower, TunnelStart, UserName, VaultRole, VncSettings,
};

/// Field names that would mean a secret is stored.
const SECRET_WORDS: [&str; 8] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "private",
    "pin",
    "otp",
];

fn sample_connections() -> Vec<Connection> {
    let host = Host::parse("web-01.example.org").unwrap();
    let ssh = Connection {
        settings: Settings::Ssh(SshSettings {
            sign_in: OrFolder::Own(SshSignIn::Credential(
                CredentialName::new("team-deploy").unwrap(),
            )),
            terminal_type: Some(TerminalType::new("vt100").unwrap()),
            start_folder: Some(ServerFolder::new("/srv/www").unwrap()),
            keep_alive: KeepAlive::default(),
            forward_agent: true,
            forward_x11: true,
            x11_full_access: true,
            tunnels: vec![Tunnel {
                id: TunnelId::generate(),
                listen: Endpoint {
                    host: Host::parse("127.0.0.1").unwrap(),
                    port: Port::new(5432).unwrap(),
                },
                forward: Forward::Local {
                    to: Endpoint {
                        host: Host::parse("db.example.org").unwrap(),
                        port: Port::new(5432).unwrap(),
                    },
                },
                description: Some(Description::new("The database").unwrap()),
                start: TunnelStart::ByHand,
                enabled: true,
            }],
            proxy_command: Some(ProxyCommand::new("nc %h %p").unwrap()),
            host_keys: HostKeySettings {
                alias: Some(HostKeyAlias::new("web").unwrap()),
                user_known_hosts: Some(vec![HostKeyFile::new("~/.ssh/known_hosts").unwrap()]),
                global_known_hosts: Some(Vec::new()),
                revoked: vec![HostKeyFile::new("/etc/ssh/revoked").unwrap()],
                accept_ssh_rsa: true,
            },
        }),
        ..Connection::new(Name::new("web-01").unwrap(), host.clone(), Protocol::Ssh)
    };
    let rdp = Connection {
        settings: Settings::Rdp(RdpSettings {
            domain: Some(Domain::new("EXAMPLE").unwrap()),
            credential: OrFolder::some(CredentialName::new("win-operator").unwrap()),
            gateway: Some(RdpGateway {
                host: host.clone(),
                port: None,
                credential: Some(CredentialName::new("gateway").unwrap()),
            }),
            screen: RdpScreen::Fixed(ScreenSize::new(1920, 1080).unwrap()),
            all_monitors: true,
            share: RdpShare::default(),
            load_balance_info: Some(LoadBalanceInfo::new("tsv://farm").unwrap()),
            admin_session: true,
            require_nla: true,
            keyboard_layout: KeyboardLayout::new(0x041f),
        }),
        ..Connection::new(Name::new("win-jump").unwrap(), host.clone(), Protocol::Rdp)
    };
    let vnc = Connection {
        settings: Settings::Vnc(VncSettings {
            credential: OrFolder::some(CredentialName::new("kiosk").unwrap()),
            ca_file: Some(CertificateFile::new("~/ca.pem").unwrap()),
            ..VncSettings::default()
        }),
        ..Connection::new(Name::new("kiosk-lobby").unwrap(), host, Protocol::Vnc)
    };
    vec![ssh, rdp, vnc]
}

/// Every field of every type, destructured exhaustively, each with its type.
fn walk(connection: &Connection) {
    let Connection {
        id,
        name,
        host,
        port,
        user,
        jump,
        notes,
        settings,
    } = connection;
    let _: (&ConnectionId, &Name, &Host, &Option<Port>) = (id, name, host, port);
    let _: (&OrFolder<Option<UserName>>, &Option<Notes>) = (user, notes);
    let _: &OrFolder<Option<ConnectionId>> = jump;
    match settings {
        Settings::Ssh(SshSettings {
            sign_in,
            terminal_type,
            start_folder,
            keep_alive,
            forward_agent,
            forward_x11,
            x11_full_access,
            tunnels,
            proxy_command,
            host_keys,
        }) => {
            let _: (&Option<TerminalType>, &Option<ServerFolder>) = (terminal_type, start_folder);
            let _: (u16, u16) = (keep_alive.interval(), keep_alive.missed());
            walk_host_keys(host_keys);
            let _: (&bool, &bool, &bool) = (forward_agent, forward_x11, x11_full_access);
            let _: &Option<ProxyCommand> = proxy_command;
            walk_sign_in(sign_in);
            for Tunnel {
                id,
                listen,
                forward,
                description,
                start,
                enabled,
            } in tunnels
            {
                let _: (&TunnelId, &Endpoint, &Option<Description>, &bool) =
                    (id, listen, description, enabled);
                let (TunnelStart::WithSession | TunnelStart::ByHand) = start;
                let Endpoint { host, port } = listen;
                let _: (&Host, &Port) = (host, port);
                match forward {
                    Forward::Local { to } | Forward::Remote { to } => {
                        let _: &Endpoint = to;
                    }
                    Forward::Socks => {}
                }
            }
        }
        Settings::Rdp(RdpSettings {
            domain,
            credential,
            gateway,
            screen,
            all_monitors,
            share,
            load_balance_info,
            admin_session,
            require_nla,
            keyboard_layout,
        }) => {
            let _: (&Option<Domain>, &OrFolder<Option<CredentialName>>) = (domain, credential);
            let _: [&bool; 3] = [all_monitors, admin_session, require_nla];
            let _: (&Option<LoadBalanceInfo>, &Option<KeyboardLayout>) =
                (load_balance_info, keyboard_layout);
            if let Some(RdpGateway {
                host,
                port,
                credential,
            }) = gateway
            {
                let _: (&Host, &Option<Port>, &Option<CredentialName>) = (host, port, credential);
            }
            match screen {
                RdpScreen::FitWindow | RdpScreen::FullScreen => {}
                RdpScreen::Fixed(size) => {
                    let _: (u16, u16) = (size.width(), size.height());
                }
            }
            let RdpShare {
                clipboard,
                sound,
                folder,
                printers,
                smart_cards,
                microphone,
            } = share;
            let _: [&bool; 6] = [clipboard, sound, folder, printers, smart_cards, microphone];
        }
        Settings::Vnc(VncSettings {
            credential,
            scale_to_window,
            view_only,
            clipboard,
            shared,
            require_encryption,
            ca_file,
        }) => {
            let _: (&OrFolder<Option<CredentialName>>, &Option<CertificateFile>) =
                (credential, ca_file);
            let _: [&bool; 5] = [
                scale_to_window,
                view_only,
                clipboard,
                shared,
                require_encryption,
            ];
        }
    }
}

fn walk_sign_in(sign_in: &OrFolder<SshSignIn>) {
    match sign_in {
        OrFolder::Folder => {}
        OrFolder::Own(SshSignIn::Credential(name)) => {
            let _: &CredentialName = name;
        }
        OrFolder::Own(SshSignIn::VaultCertificate { role }) => {
            let _: &VaultRole = role;
        }
        OrFolder::Own(SshSignIn::Agent | SshSignIn::Ask) => {}
        OrFolder::Own(SshSignIn::KeyFile(path)) => {
            let _: &KeyPath = path;
        }
    }
}

fn walk_host_keys(host_keys: &HostKeySettings) {
    let HostKeySettings {
        alias,
        user_known_hosts,
        global_known_hosts,
        revoked,
        accept_ssh_rsa,
    } = host_keys;
    let _: &bool = accept_ssh_rsa;
    let _: &Option<HostKeyAlias> = alias;
    let _: (&Option<Vec<HostKeyFile>>, &Option<Vec<HostKeyFile>>) =
        (user_known_hosts, global_known_hosts);
    let _: &Vec<HostKeyFile> = revoked;
}

fn walk_recipient(recipient: &Recipient) {
    let Recipient {
        protocol,
        host,
        port,
        user,
    } = recipient;
    let _: (&Protocol, &Host, &Port, &Option<UserName>) = (protocol, host, port, user);
}

fn walk_folder(folder: &Folder) {
    let Folder {
        id,
        name,
        notes,
        defaults,
    } = folder;
    let _: (&FolderId, &Name, &Option<Notes>) = (id, name, notes);
    let FolderDefaults {
        user,
        sign_in,
        jump,
    } = defaults;
    let _: &OrFolder<Option<UserName>> = user;
    let _: &OrFolder<Option<ConnectionId>> = jump;
    walk_sign_in(sign_in);
}

fn walk_powers(powers: &Powers) {
    let Powers {
        recipient,
        jump,
        forward_agent,
        forward_x11,
        x11_full_access,
        key_file,
        proxy_command,
        host_keys,
        tunnels,
        share_folder,
        share_printers,
        share_smart_cards,
        share_microphone,
        vnc_clipboard,
        vnc_ca_file,
    } = powers;
    walk_recipient(recipient);
    walk_host_keys(host_keys);
    match jump {
        Some(JumpPower::Through(hops)) => {
            for HopPower {
                connection,
                recipient,
                host_keys,
            } in hops
            {
                let ConnectionRef { source, id } = connection;
                let _: (&SourceId, &ConnectionId) = (source, id);
                walk_recipient(recipient);
                walk_host_keys(host_keys);
            }
        }
        Some(JumpPower::Unusable { jump, error }) => {
            let _: (&Option<ConnectionId>, &JumpError) = (jump, error);
        }
        None => {}
    }
    let _: (&bool, &bool, &Option<KeyPath>, &Option<ProxyCommand>) =
        (forward_agent, forward_x11, key_file, proxy_command);
    let _: &bool = x11_full_access;
    let _: &Option<CertificateFile> = vnc_ca_file;
    let _: [&bool; 5] = [
        share_folder,
        share_printers,
        share_smart_cards,
        share_microphone,
        vnc_clipboard,
    ];
    for TunnelPower {
        id,
        listen,
        forward,
        start,
    } in tunnels
    {
        let _: (&TunnelId, &Endpoint, &Forward, &TunnelStart) = (id, listen, forward, start);
    }
}

#[test]
fn every_field_is_a_name_an_address_a_path_a_flag_or_an_id() {
    let (source, mut connections) = (SourceId::generate(), sample_connections());
    let bastion = connections[0].id;
    connections[1].jump = OrFolder::some(bastion);
    connections[2].jump = OrFolder::some(ConnectionId::generate());
    let held: SourceConnections<'_> = connections.iter().map(|c| c.effective(&[])).collect();
    let index = ConnectionIndex::new([(source, held)]);
    for connection in &connections {
        walk(connection);
        walk_powers(&connection.effective(&[]).powers(source, &index));
    }
    walk_folder(&Folder::new(Name::new("Production").unwrap()));
}

/// The field names, read from `Debug` (which prints every field of a derived struct), contain no
/// word that means a secret. This catches a field added under a name the exhaustive walk above
/// would also make visible, as a second, independent tripwire.
#[test]
fn no_field_is_named_like_a_secret() {
    for connection in sample_connections() {
        let debug = format!("{connection:?}").to_lowercase();
        for field in debug.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            for word in SECRET_WORDS {
                // Whole words and snake_case parts: `pin` must not match `printers`.
                let named = field == word || field.split('_').any(|part| part == word);
                assert!(!named, "a field or value named like a secret: {field}");
            }
        }
    }
}

/// A credential is only a name: one line of at most 128 characters. A private key (several
/// lines) or a long token cannot be put in its place by mistake.
#[test]
fn a_credential_name_cannot_hold_a_key() {
    let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
    assert!(CredentialName::new(pem).is_err());
    assert!(CredentialName::new("x".repeat(129)).is_err());
    assert!(CredentialName::new("team-deploy").is_ok());
}
