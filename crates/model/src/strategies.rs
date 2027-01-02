//! Proptest strategies that produce valid connections and folders, with the awkward text a real
//! source can hold (quotes, backslashes, `#`, TOML's own triple quotes, any script). Enabled by
//! the `proptest` feature, for tests only.

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use uuid::Uuid;

use crate::{
    CertificateFile, Connection, ConnectionId, CredentialName, Description, Domain, Endpoint,
    Folder, FolderDefaults, FolderId, Forward, Host, HostKeyAlias, HostKeyFile, HostKeySettings,
    KeepAlive, KeyPath, KeyboardLayout, LoadBalanceInfo, Name, Notes, OrFolder, Port, ProxyCommand,
    RdpGateway, RdpScreen, RdpSettings, RdpShare, ScreenSize, ServerFolder, Settings, SourceId,
    SshSettings, SshSignIn, TerminalType, Tunnel, TunnelId, TunnelStart, UserName, VaultRole,
    VncSettings,
};

/// Printable text, any script, with the characters TOML must escape or quote.
const TEXT: &str = "[\\PC\"'\\\\#=\\[\\]]{1,40}";

fn uuid() -> impl Strategy<Value = Uuid> {
    any::<u128>()
        .prop_map(Uuid::from_u128)
        .prop_filter("not nil or max", |u| !u.is_nil() && !u.is_max())
}

/// A connection id (any version).
pub fn connection_id() -> impl Strategy<Value = ConnectionId> {
    uuid().prop_filter_map("valid id", |u| ConnectionId::from_uuid(u).ok())
}

/// A folder id (any version).
pub fn folder_id() -> impl Strategy<Value = FolderId> {
    uuid().prop_filter_map("valid id", |u| FolderId::from_uuid(u).ok())
}

/// A source's local id (any version).
pub fn source_id() -> impl Strategy<Value = SourceId> {
    uuid().prop_filter_map("valid id", |u| SourceId::from_uuid(u).ok())
}

/// A tunnel id (any version).
pub fn tunnel_id() -> impl Strategy<Value = TunnelId> {
    uuid().prop_filter_map("valid id", |u| TunnelId::from_uuid(u).ok())
}

/// A name.
pub fn name() -> impl Strategy<Value = Name> {
    TEXT.prop_filter_map("valid name", |t| Name::new(t).ok())
}

/// A user name.
pub fn user_name() -> impl Strategy<Value = UserName> {
    TEXT.prop_filter_map("valid user name", |t| UserName::new(t).ok())
}

/// A credential name.
pub fn credential_name() -> impl Strategy<Value = CredentialName> {
    TEXT.prop_filter_map("valid credential name", |t| CredentialName::new(t).ok())
}

/// Left to the folder, or said: nothing said, "none" and a value are three answers.
fn or_folder<T: std::fmt::Debug + Clone>(
    value: impl Strategy<Value = T>,
) -> impl Strategy<Value = OrFolder<T>> {
    option::of(value).prop_map(|value| value.map_or(OrFolder::Folder, OrFolder::Own))
}

/// Notes over several lines.
pub fn notes() -> impl Strategy<Value = Notes> {
    "[\\PC\"'\\\\#\n\t]{1,200}".prop_filter_map("valid notes", |t| Notes::new(t).ok())
}

/// A host: a DNS name, an IPv4 address or an IPv6 address with or without a zone.
pub fn host() -> impl Strategy<Value = Host> {
    prop_oneof![
        "[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,20}[a-zA-Z0-9_])?(\\.[a-zA-Z]{1,10}){0,3}\\.?"
            .prop_filter_map("valid host name", |t| Host::parse(&t).ok()),
        any::<u32>().prop_map(|a| Host::Ipv4(Ipv4Addr::from(a))),
        (any::<u128>(), option::of("[a-z0-9]{1,8}")).prop_map(|(a, zone)| Host::Ipv6 {
            addr: Ipv6Addr::from(a),
            zone
        }),
    ]
}

/// A port.
pub fn port() -> impl Strategy<Value = Port> {
    (1..=u16::MAX).prop_filter_map("non-zero", |p| Port::new(p).ok())
}

fn endpoint() -> impl Strategy<Value = Endpoint> {
    (host(), port()).prop_map(|(host, port)| Endpoint { host, port })
}

fn tunnel() -> impl Strategy<Value = Tunnel> {
    let forward = prop_oneof![
        endpoint().prop_map(|to| Forward::Local { to }),
        endpoint().prop_map(|to| Forward::Remote { to }),
        Just(Forward::Socks),
    ];
    let description =
        option::of(TEXT.prop_filter_map("valid description", |t| Description::new(t).ok()));
    let start = prop_oneof![Just(TunnelStart::WithSession), Just(TunnelStart::ByHand)];
    (
        tunnel_id(),
        endpoint(),
        forward,
        description,
        start,
        any::<bool>(),
    )
        .prop_map(
            |(id, listen, forward, description, start, enabled)| Tunnel {
                id,
                listen,
                forward,
                description,
                start,
                enabled,
            },
        )
}

/// Tunnels that pass [`Connection::check`]: distinct ids and listeners.
fn tunnels() -> impl Strategy<Value = Vec<Tunnel>> {
    vec(tunnel(), 0..4).prop_map(|mut tunnels| {
        for (index, tunnel) in tunnels.iter_mut().enumerate() {
            // Distinct listeners: one port per position.
            tunnel.listen.port = Port::new(40000 + index as u16).unwrap_or(tunnel.listen.port);
        }
        tunnels
    })
}

/// A path of a file as each system writes it, most of them valid.
fn file_path() -> impl Strategy<Value = String> {
    "(~/|/|[A-Za-z]:[/\\\\])[\\PC\"'\\\\#]{1,30}"
}

fn ssh_sign_in() -> impl Strategy<Value = SshSignIn> {
    prop_oneof![
        credential_name().prop_map(SshSignIn::Credential),
        "[a-zA-Z0-9._-]{1,20}"
            .prop_filter_map("valid role", |t| VaultRole::new(t).ok())
            .prop_map(|role| SshSignIn::VaultCertificate { role }),
        Just(SshSignIn::Agent),
        file_path()
            .prop_filter_map("valid path", |t| KeyPath::new(t).ok())
            .prop_map(SshSignIn::KeyFile),
        Just(SshSignIn::Ask),
    ]
}

fn host_key_files() -> impl Strategy<Value = Vec<HostKeyFile>> {
    vec(
        file_path().prop_filter_map("valid path", |t| HostKeyFile::new(t).ok()),
        0..4,
    )
}

/// Host-key settings that pass [`HostKeySettings::check`]; the default ones as often as not.
fn host_key_settings() -> impl Strategy<Value = HostKeySettings> {
    let alias =
        option::of("[^\\s]{1,20}".prop_filter_map("valid alias", |t| HostKeyAlias::new(t).ok()));
    let set = (
        alias,
        option::of(host_key_files()),
        option::of(host_key_files()),
        host_key_files(),
        any::<bool>(),
    )
        .prop_map(
            |(alias, user_known_hosts, global_known_hosts, revoked, accept_ssh_rsa)| {
                HostKeySettings {
                    alias,
                    user_known_hosts,
                    global_known_hosts,
                    revoked,
                    accept_ssh_rsa,
                }
            },
        );
    prop_oneof![Just(HostKeySettings::default()), set]
}

fn keep_alive() -> impl Strategy<Value = KeepAlive> {
    (0..=KeepAlive::MAX_INTERVAL, 1..=KeepAlive::MAX_MISSED)
        .prop_filter_map("valid keep-alive", |(every, missed)| {
            KeepAlive::new(every, missed).ok()
        })
}

fn ssh_settings() -> impl Strategy<Value = SshSettings> {
    let terminal = option::of(
        "[a-zA-Z0-9][a-zA-Z0-9._+-]{0,20}"
            .prop_filter_map("valid terminal type", |t| TerminalType::new(t).ok()),
    );
    let start = option::of(TEXT.prop_filter_map("valid folder", |t| ServerFolder::new(t).ok()));
    let proxy = option::of(TEXT.prop_filter_map("valid command", |t| ProxyCommand::new(t).ok()));
    (
        or_folder(ssh_sign_in()),
        (terminal, start, keep_alive()),
        any::<[bool; 3]>(),
        tunnels(),
        proxy,
        host_key_settings(),
    )
        .prop_map(
            |(
                sign_in,
                (terminal_type, start_folder, keep_alive),
                [forward_agent, forward_x11, full],
                tunnels,
                proxy_command,
                host_keys,
            )| SshSettings {
                sign_in,
                terminal_type,
                start_folder,
                keep_alive,
                forward_agent,
                forward_x11,
                // Without the windows it says nothing, and no file keeps it.
                x11_full_access: forward_x11 && full,
                tunnels,
                proxy_command,
                host_keys,
            },
        )
}

fn rdp_settings() -> impl Strategy<Value = RdpSettings> {
    let domain = option::of(TEXT.prop_filter_map("valid domain", |t| Domain::new(t).ok()));
    let gateway = option::of(
        (host(), option::of(port()), option::of(credential_name())).prop_map(
            |(host, port, credential)| RdpGateway {
                host,
                port,
                credential,
            },
        ),
    );
    let screen = prop_oneof![
        Just(RdpScreen::FitWindow),
        Just(RdpScreen::FullScreen),
        (
            ScreenSize::MIN_SIDE..=ScreenSize::MAX_SIDE,
            ScreenSize::MIN_SIDE..=ScreenSize::MAX_SIDE
        )
            .prop_filter_map("valid size", |(w, h)| ScreenSize::new(w, h).ok())
            .prop_map(RdpScreen::Fixed),
    ];
    let share = any::<[bool; 6]>().prop_map(
        |[clipboard, sound, folder, printers, smart_cards, microphone]| RdpShare {
            clipboard,
            sound,
            folder,
            printers,
            smart_cards,
            microphone,
        },
    );
    let balance = option::of(
        "[!-~]([ -~]{0,40}[!-~])?".prop_filter_map("valid info", |t| LoadBalanceInfo::new(t).ok()),
    );
    let layout = option::of(any::<u32>().prop_filter_map("a layout", KeyboardLayout::new));
    (
        domain,
        or_folder(option::of(credential_name())),
        gateway,
        screen,
        any::<[bool; 3]>(),
        share,
        balance,
        layout,
    )
        .prop_map(
            |(
                domain,
                credential,
                gateway,
                screen,
                [all_monitors, admin_session, require_nla],
                share,
                load_balance_info,
                keyboard_layout,
            )| RdpSettings {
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
            },
        )
}

fn vnc_settings() -> impl Strategy<Value = VncSettings> {
    let ca_file =
        option::of(file_path().prop_filter_map("valid path", |t| CertificateFile::new(t).ok()));
    (
        or_folder(option::of(credential_name())),
        any::<[bool; 5]>(),
        ca_file,
    )
        .prop_map(
            |(
                credential,
                [
                    scale_to_window,
                    view_only,
                    clipboard,
                    shared,
                    require_encryption,
                ],
                ca_file,
            )| VncSettings {
                credential,
                scale_to_window,
                view_only,
                clipboard,
                shared,
                require_encryption,
                ca_file,
            },
        )
}

/// A connection of any protocol that passes [`Connection::check`].
pub fn connection() -> impl Strategy<Value = Connection> {
    let settings = prop_oneof![
        ssh_settings().prop_map(Settings::Ssh),
        rdp_settings().prop_map(Settings::Rdp),
        vnc_settings().prop_map(Settings::Vnc),
    ];
    (
        connection_id(),
        name(),
        host(),
        option::of(port()),
        or_folder(option::of(user_name())),
        or_folder(option::of(connection_id())),
        option::of(notes()),
        settings,
    )
        .prop_map(
            |(id, name, host, port, user, jump, notes, settings)| Connection {
                id,
                name,
                host,
                port,
                user,
                // A connection is never its own jump host.
                jump: if jump.named() == Some(&id) {
                    OrFolder::Folder
                } else {
                    jump
                },
                notes,
                settings,
            },
        )
}

/// A folder.
pub fn folder() -> impl Strategy<Value = Folder> {
    let defaults = (
        or_folder(option::of(user_name())),
        or_folder(ssh_sign_in()),
        or_folder(option::of(connection_id())),
    )
        .prop_map(|(user, sign_in, jump)| FolderDefaults {
            user,
            sign_in,
            jump,
        });
    (folder_id(), name(), option::of(notes()), defaults).prop_map(|(id, name, notes, defaults)| {
        Folder {
            id,
            name,
            notes,
            defaults,
        }
    })
}
