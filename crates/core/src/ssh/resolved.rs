//! What a connection came to, before anything is opened: every value of it and of each jump host on its way,
//! owned (docs/SSH.md 7.6).
//!
//! A session needs neither the index nor a source after this, and a file that changes meanwhile changes
//! nothing in it: what was approved is what is used.
//!
//! - [`ResolvedConnection::of_saved`]: a connection of a source. The model says which way it takes
//!   ([`ConnectionIndex::route`]) and what has to be allowed ([`asya_connect_model::Effective::approvals`]);
//!   nothing here decides that again.
//! - [`ResolvedConnection::of_typed`]: what somebody typed into quick connect, looked up in `~/.ssh/config` as
//!   `ssh` would. What is not followed is told ([`ResolvedConnection::notes`]). What `ssh` might do and nobody
//!   here can know, as it hangs on a command that is not run, **refuses** the connection if it could lead
//!   another way.

use std::fmt;
use std::path::{Path, PathBuf};

use asya_connect_broker::{Target, TargetError};
use asya_connect_credentials::{SignInBy, WhichAgent};
use asya_connect_model::{
    ApprovalsError, ConfigDigest, ConnectApprovals, ConnectionIndex, ConnectionPowers,
    ConnectionRef, Description, Effective, HostKeyAlias, HostKeyFile, HostKeySettings, JumpError,
    KeepAlive, MAX_JUMP_HOPS, NoSigner, NotCurrent, PowerKind, ProxyCommand, RouteHop,
    SentCredential, ServerFolder, Settings, SignIn, SshSettings, TerminalType, Tunnel, TunnelId,
    TunnelStart, UsedCredential, UserName, VaultSigner, is_plain_line,
};
use asya_connect_platform::agent::AgentAddress;
use asya_connect_ssh_config::{
    ConfigError, IdentityAgent, NotUsed, Power, Proxy, Query, ResolvedHost, SshConfig,
};

/// The SSH port.
const SSH_PORT: u16 = 22;
/// The most variables that are sent, and how long each half may be.
const MAX_VARIABLES: usize = asya_connect_ssh_wire::MAX_ENVIRONMENT;
const MAX_VARIABLE_NAME: usize = 64;
const MAX_VARIABLE_VALUE: usize = 1024;
/// The longest command in place of a shell.
const MAX_COMMAND: usize = 4096;
/// The key files OpenSSH tries when none is named, in its order (`fill_default_options`, `readconf.c`).
const DEFAULT_KEYS: [&str; 5] = [
    "id_rsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
];

/// Where a connection comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CameFrom {
    /// A source.
    Saved(ConnectionRef),
    /// Quick connect; nothing in `~/.ssh/config` is about it, or there is none.
    Typed,
    /// Quick connect, with what `~/.ssh/config` says.
    UsersConfig,
}

/// How far programs on the server get with the user's screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum X11Access {
    /// They see what is typed into their own windows alone.
    Untrusted,
    /// They see everything.
    Full,
}

/// A connection with everything that it uses.
///
/// Its `Debug` shows neither the command nor a variable's value, as both can hold a secret.
#[derive(Clone)]
pub struct ResolvedConnection {
    /// As every question and card calls it: its name, or what was typed.
    pub name: String,
    /// Where it is from.
    pub from: CameFrom,
    /// The jump hosts, the outermost first; at most [`MAX_JUMP_HOPS`].
    pub hops: Vec<ResolvedHop>,
    /// The server itself.
    pub end: ResolvedHop,
    /// What the server is told the terminal is; `None` for [`TerminalType::DEFAULT`].
    pub terminal_type: Option<TerminalType>,
    /// Variables for the server, from `~/.ssh/config` alone.
    pub environment: Vec<(String, String)>,
    /// What runs in place of a shell, from `~/.ssh/config` alone.
    pub command: Option<String>,
    /// Where the files pane starts.
    pub start_folder: Option<ServerFolder>,
    /// The server may use the user's agent.
    pub forward_agent: bool,
    /// Programs on the server may open windows here.
    pub x11: Option<X11Access>,
    /// The tunnels that are switched on.
    pub tunnels: Vec<Tunnel>,
    /// What each connection of the way does on this computer, and has to be approved.
    pub powers: Vec<ConnectionPowers>,
    /// The credentials that are sent on the way, and have to be allowed.
    pub sends: Vec<SentBy>,
    /// Quick connect: what `~/.ssh/config` does on this computer.
    pub config_powers: Vec<Power>,
    /// What the approval of those is kept under; `None` when there are none.
    pub config_digest: Option<ConfigDigest>,
    /// Settings of `~/.ssh/config` that are not followed.
    pub notes: Vec<NotUsed>,
}

/// One server of a way.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedHop {
    /// Its connection, if it is a saved one.
    pub of: Option<ConnectionRef>,
    /// How it is called.
    pub name: String,
    /// Host and port.
    pub target: Target,
    /// The host as `%n` of a proxy command: for a saved connection its host, never its name.
    pub typed: String,
    /// The user to sign in as, if one is named.
    pub user: Option<UserName>,
    /// How it signs in.
    pub sign_in: SignInBy,
    /// How its host key is looked up.
    pub host_keys: HostKeySettings,
    /// How a server that stopped answering is noticed.
    pub keep_alive: KeepAlive,
    /// The command it is reached through. Only the first of a way can have one.
    pub proxy_command: Option<ProxyCommand>,
}

/// A credential that is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentBy {
    /// The name of the connection that sends it.
    pub hop: String,
    /// What, and to where.
    pub sent: SentCredential,
}

/// The way through a connection's jump hosts, for a remote screen behind them.
#[derive(Debug, Clone)]
pub struct RouteRequest {
    /// The name of the connection that is opened through it.
    pub name: String,
    /// The jump hosts, the outermost first.
    pub hops: Vec<ResolvedHop>,
    /// What these do on this computer. The connection's own powers are asked about by who opens it.
    pub powers: Vec<ConnectionPowers>,
    /// The credentials these send.
    pub sends: Vec<SentBy>,
}

/// Why nothing can be opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CannotResolve {
    /// No open source has this connection.
    #[error("the connection is in no open source")]
    NotFound,
    /// It is a connection of another protocol.
    #[error("it is not an SSH connection")]
    NotSsh,
    /// There is no usable way to it.
    #[error(transparent)]
    Jump(#[from] JumpError),
    /// It changed, and cannot be read.
    #[error(transparent)]
    NotCurrent(#[from] NotCurrent),
    /// It signs in with a certificate, and nobody is set up to sign one.
    #[error(transparent)]
    NoSigner(#[from] NoSigner),
    /// It goes through a command and through jump hosts too.
    #[error("a connection that goes through a jump host has no proxy command")]
    CommandAndJump,
    /// Host or port are none.
    #[error("{0}")]
    Target(#[from] TargetError),
    /// What was typed is no address.
    #[error("that is no address: write it as user@host:port")]
    NotAnAddress,
    /// `~/.ssh/config` cannot be used.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// `~/.ssh/config` may set this, which hangs on something that is not evaluated.
    #[error(
        "whether {0} holds for this host depends on a command, and Asya Connect doesn't run it"
    )]
    Undecided(&'static str),
    /// `~/.ssh/config` sets this to something that is not used.
    #[error("{0} is set to something that Asya Connect doesn't use")]
    Refused(&'static str),
}

impl From<ApprovalsError> for CannotResolve {
    fn from(error: ApprovalsError) -> Self {
        match error {
            ApprovalsError::Way(error) => Self::Jump(error),
            ApprovalsError::NotCurrent(error) => Self::NotCurrent(error),
            ApprovalsError::NoSigner(error) => Self::NoSigner(error),
        }
    }
}

/// What was typed into quick connect: `[ssh://][user@]host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickConnect {
    /// The user.
    pub user: Option<String>,
    /// The host, as `~/.ssh/config` may know it.
    pub host: String,
    /// The port.
    pub port: Option<u16>,
}

impl QuickConnect {
    /// Reads what was typed.
    ///
    /// # Errors
    /// [`CannotResolve::NotAnAddress`] for anything that is not of that form, and for a user or a host that
    /// begins with `-` or holds a space.
    pub fn parse(typed: &str) -> Result<Self, CannotResolve> {
        let bad = || CannotResolve::NotAnAddress;
        let typed = typed.trim();
        let typed = typed.strip_prefix("ssh://").unwrap_or(typed);
        let typed = typed.strip_suffix('/').unwrap_or(typed);
        let (user, rest) = match typed.rsplit_once('@') {
            Some((user, rest)) => (Some(user), rest),
            None => (None, typed),
        };
        let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(bad)?;
            // Only an IPv6 address needs them.
            if host.matches(':').count() < 2 || host.contains('[') {
                return Err(bad());
            }
            let port = match after {
                "" => None,
                after => Some(after.strip_prefix(':').ok_or_else(bad)?),
            };
            (host, port)
        } else {
            match rest.split_once(':') {
                // More than one is an IPv6 address without its brackets.
                Some((host, port)) if !port.contains(':') => (host, Some(port)),
                _ => (rest, None),
            }
        };
        let port = port
            .map(|port| match port.parse::<u16>() {
                Ok(port) if port != 0 => Ok(port),
                _ => Err(bad()),
            })
            .transpose()?;
        let good = |text: &str| {
            !text.is_empty()
                && !text.starts_with('-')
                && is_plain_line(text)
                && !text.contains(char::is_whitespace)
        };
        if !good(host) || user.is_some_and(|user| !good(user)) {
            return Err(bad());
        }
        Ok(Self {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
        })
    }
}

impl fmt::Display for QuickConnect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(user) = &self.user {
            write!(f, "{user}@")?;
        }
        match self.port {
            Some(port) if self.host.contains(':') => write!(f, "[{}]:{port}", self.host),
            Some(port) => write!(f, "{}:{port}", self.host),
            None => f.write_str(&self.host),
        }
    }
}

/// What quick connect has to know of this computer.
#[derive(Debug, Clone, Copy)]
pub struct Here<'a> {
    /// The user's home folder.
    pub home: &'a Path,
    /// The program's own variables. Only the language is taken, and only if a `SendEnv` names it.
    pub environment: &'a [(String, String)],
}

impl ResolvedConnection {
    /// The connection `at` of `index`, with its way. `signer` is the HashiCorp Vault the user has set up for
    /// SSH certificates, if any.
    ///
    /// # Errors
    /// [`CannotResolve`]: there is nothing to open then, and nothing to approve.
    pub fn of_saved(
        at: ConnectionRef,
        index: &ConnectionIndex<'_>,
        signer: Option<&VaultSigner>,
    ) -> Result<Self, CannotResolve> {
        let (this, route, approvals) = way_of(at, index, signer)?;
        let ssh = ssh_of(&this)?;
        let hops = saved_hops(&route, &approvals)?;
        let end = saved_hop(at, &this, &approvals)?;
        if !hops.is_empty() && end.proxy_command.is_some() {
            return Err(CannotResolve::CommandAndJump);
        }
        let names = names(hops.iter().chain([&end]));
        Ok(Self {
            name: end.name.clone(),
            from: CameFrom::Saved(at),
            terminal_type: ssh.terminal_type.clone(),
            environment: Vec::new(),
            command: None,
            start_folder: ssh.start_folder.clone(),
            forward_agent: ssh.forward_agent,
            x11: ssh.forward_x11.then_some(if ssh.x11_full_access {
                X11Access::Full
            } else {
                X11Access::Untrusted
            }),
            tunnels: ssh
                .tunnels
                .iter()
                .filter(|tunnel| tunnel.enabled)
                .cloned()
                .collect(),
            powers: approvals.powers().to_vec(),
            sends: sends(&approvals, &names),
            config_powers: Vec::new(),
            config_digest: None,
            notes: Vec::new(),
            hops,
            end,
        })
    }

    /// What was typed, looked up in `config` as `ssh` would if there is one.
    ///
    /// # Errors
    /// [`CannotResolve`], among them for what `config` says and nobody here can follow without going another
    /// way than the user thinks.
    pub fn of_typed(
        typed: &QuickConnect,
        config: Option<&SshConfig>,
        here: &Here<'_>,
    ) -> Result<Self, CannotResolve> {
        let Some(config) = config else {
            return Self::of_typed_alone(typed, here);
        };
        let host = config.resolve(&Query {
            host: typed.host.clone(),
            user: typed.user.clone(),
            port: typed.port,
        })?;
        if let Some(undecided) = host.way().find_map(|host| host.undecided.first()) {
            return Err(CannotResolve::Undecided(undecided.keyword));
        }
        // The configuration may have a longer way than the model.
        if host.jump().len() > MAX_JUMP_HOPS {
            return Err(CannotResolve::Jump(JumpError::TooManyHops));
        }
        let mut notes: Vec<NotUsed> = host
            .way()
            .flat_map(|host| {
                let criteria = host.unevaluated.iter().map(|unevaluated| NotUsed {
                    // Not what it says: that is a command, and can hold a password.
                    keyword: format!("match {}", unevaluated.criterion),
                    which: None,
                });
                host.not_used.iter().cloned().chain(criteria)
            })
            .collect();
        let hops = host
            .jump()
            .iter()
            .enumerate()
            .map(|(place, hop)| typed_hop(hop, place == 0, &hop.original_host, here))
            .collect::<Result<Vec<_>, _>>()?;
        let end = typed_hop(&host, hops.is_empty(), &typed.to_string(), here)?;
        let powers: Vec<Power> = host.powers().into_iter().cloned().collect();
        let command = match &host.remote_command {
            Some(command) if command.len() > MAX_COMMAND => {
                return Err(CannotResolve::Refused("remotecommand"));
            }
            command => command.clone(),
        };
        Ok(Self {
            name: typed.to_string(),
            from: CameFrom::UsersConfig,
            terminal_type: None,
            environment: environment(&host, here, &mut notes),
            command,
            start_folder: None,
            forward_agent: host.forward_agent,
            x11: host.forward_x11.then_some(X11Access::Untrusted),
            tunnels: host
                .forwardings
                .iter()
                .map(|forwarding| Tunnel {
                    id: TunnelId::generate(),
                    listen: forwarding.listen.clone(),
                    forward: forwarding.forward.clone(),
                    description: None::<Description>,
                    start: TunnelStart::WithSession,
                    enabled: true,
                })
                .collect(),
            powers: Vec::new(),
            sends: Vec::new(),
            config_digest: (!powers.is_empty()).then(|| host.approval_digest()),
            config_powers: powers,
            notes,
            hops,
            end,
        })
    }

    fn of_typed_alone(typed: &QuickConnect, here: &Here<'_>) -> Result<Self, CannotResolve> {
        let user = typed
            .user
            .as_deref()
            .map(UserName::new)
            .transpose()
            .map_err(|_| CannotResolve::NotAnAddress)?;
        Ok(Self {
            name: typed.to_string(),
            from: CameFrom::Typed,
            hops: Vec::new(),
            end: ResolvedHop {
                of: None,
                name: typed.to_string(),
                target: Target::parse(&typed.host, typed.port.unwrap_or(SSH_PORT))?,
                typed: typed.host.clone(),
                user,
                sign_in: SignInBy::AsOpenSsh {
                    files: default_keys(here.home),
                    certificates: Vec::new(),
                    agent: WhichAgent::Users,
                    only_these: false,
                },
                host_keys: HostKeySettings::default(),
                keep_alive: KeepAlive::default(),
                proxy_command: None,
            },
            terminal_type: None,
            environment: Vec::new(),
            command: None,
            start_folder: None,
            forward_agent: false,
            x11: None,
            tunnels: Vec::new(),
            powers: Vec::new(),
            sends: Vec::new(),
            config_powers: Vec::new(),
            config_digest: None,
            notes: Vec::new(),
        })
    }

    /// Every server, the outermost first and the connection's own last.
    pub fn way(&self) -> impl Iterator<Item = &ResolvedHop> {
        self.hops.iter().chain([&self.end])
    }

    /// Takes out what the user did not approve and the connection can do without: the forwarding of the agent
    /// and of windows, older host keys, and the tunnels. `without` names the kinds; `tunnels` the tunnels by
    /// their ids.
    ///
    /// Older host keys are those of the connection `of`, which can be one on the way.
    pub(crate) fn drop_powers(
        &mut self,
        of: ConnectionRef,
        without: &[PowerKind],
        tunnels: &[TunnelId],
    ) {
        for kind in without {
            match kind {
                PowerKind::OlderHostKeys => {
                    for hop in self.hops.iter_mut().chain([&mut self.end]) {
                        if hop.of == Some(of) {
                            hop.host_keys.accept_ssh_rsa = false;
                        }
                    }
                }
                // A jump host has neither: nothing of its session's is used on the way.
                PowerKind::ForwardAgent if self.end.of == Some(of) => self.forward_agent = false,
                PowerKind::ForwardX11 if self.end.of == Some(of) => self.x11 = None,
                PowerKind::FullX11 if self.end.of == Some(of) => {
                    self.x11 = self.x11.map(|_| X11Access::Untrusted);
                }
                _ => {}
            }
        }
        self.tunnels.retain(|tunnel| !tunnels.contains(&tunnel.id));
    }
}

impl RouteRequest {
    /// The jump hosts of the connection `at`, whatever its own protocol is.
    ///
    /// # Errors
    /// As [`ResolvedConnection::of_saved`].
    pub fn of_saved(
        at: ConnectionRef,
        index: &ConnectionIndex<'_>,
        signer: Option<&VaultSigner>,
    ) -> Result<Self, CannotResolve> {
        let (this, route, approvals) = way_of(at, index, signer)?;
        let hops = saved_hops(&route, &approvals)?;
        let names = names(&hops);
        let of_hops = |of: ConnectionRef| hops.iter().any(|hop| hop.of == Some(of));
        Ok(Self {
            name: this.saved().name.as_str().to_owned(),
            powers: approvals
                .powers()
                .iter()
                .filter(|powers| of_hops(powers.connection))
                .cloned()
                .collect(),
            sends: sends(&approvals, &names),
            hops,
        })
    }
}

/// A connection, its way, and what has to be allowed for both.
type Way<'a> = (Effective<'a>, Vec<RouteHop<'a>>, ConnectApprovals<'a>);

fn way_of<'a>(
    at: ConnectionRef,
    index: &ConnectionIndex<'a>,
    signer: Option<&VaultSigner>,
) -> Result<Way<'a>, CannotResolve> {
    let this = index
        .connections()
        .find(|hop| hop.at == at)
        .ok_or(CannotResolve::NotFound)?
        .connection;
    let route = index.route(at.source, &this)?;
    let approvals = this.approvals(at.source, index, signer)?;
    Ok((this, route, approvals))
}

fn ssh_of<'a>(connection: &Effective<'a>) -> Result<&'a SshSettings, CannotResolve> {
    match &connection.saved().settings {
        Settings::Ssh(ssh) => Ok(ssh),
        _ => Err(CannotResolve::NotSsh),
    }
}

fn saved_hops(
    route: &[RouteHop<'_>],
    approvals: &ConnectApprovals<'_>,
) -> Result<Vec<ResolvedHop>, CannotResolve> {
    let hops = route
        .iter()
        .map(|hop| saved_hop(hop.at, &hop.connection, approvals))
        .collect::<Result<Vec<_>, _>>()?;
    // All behind the first are reached through the one before.
    if hops.iter().skip(1).any(|hop| hop.proxy_command.is_some()) {
        return Err(CannotResolve::CommandAndJump);
    }
    Ok(hops)
}

fn saved_hop(
    at: ConnectionRef,
    connection: &Effective<'_>,
    approvals: &ConnectApprovals<'_>,
) -> Result<ResolvedHop, CannotResolve> {
    let saved = connection.saved();
    let ssh = ssh_of(connection)?;
    let sign_in = match connection.sign_in().value {
        SignIn::Credential(name) => SignInBy::Credential(name.clone()),
        SignIn::VaultCertificate(role) => {
            let signed_by =
                |send: &asya_connect_model::CredentialSend<'_>| match &send.sent.credential {
                    UsedCredential::Certificate(certificate) if send.connection == at => {
                        Some(certificate.clone())
                    }
                    _ => None,
                };
            // What was approved is what signs.
            SignInBy::VaultCertificate(
                approvals
                    .credentials()
                    .iter()
                    .find_map(signed_by)
                    .ok_or_else(|| NoSigner {
                        connection: at,
                        role: role.clone(),
                    })?,
            )
        }
        SignIn::Agent => SignInBy::Agent,
        SignIn::KeyFile(path) => SignInBy::KeyFile(path.clone()),
        SignIn::Ask => SignInBy::Ask,
    };
    let host = saved.host.to_string();
    Ok(ResolvedHop {
        of: Some(at),
        name: saved.name.as_str().to_owned(),
        target: Target::parse(&host, saved.effective_port().get())?,
        typed: host,
        user: connection.user().value.cloned(),
        sign_in,
        host_keys: ssh.host_keys.clone(),
        keep_alive: ssh.keep_alive,
        proxy_command: ssh.proxy_command.clone(),
    })
}

fn names<'a>(hops: impl IntoIterator<Item = &'a ResolvedHop>) -> Vec<(ConnectionRef, String)> {
    hops.into_iter()
        .filter_map(|hop| Some((hop.of?, hop.name.clone())))
        .collect()
}

/// What is sent by the connections that have a name here.
fn sends(approvals: &ConnectApprovals<'_>, names: &[(ConnectionRef, String)]) -> Vec<SentBy> {
    approvals
        .credentials()
        .iter()
        .filter_map(|send| {
            let (_, hop) = names.iter().find(|(of, _)| *of == send.connection)?;
            Some(SentBy {
                hop: hop.clone(),
                sent: send.sent.clone(),
            })
        })
        .collect()
}

fn default_keys(home: &Path) -> Vec<PathBuf> {
    let folder = home.join(".ssh");
    DEFAULT_KEYS.iter().map(|name| folder.join(name)).collect()
}

/// A server of `~/.ssh/config`. Its values may have been written by a program, so each is checked again as one
/// of a saved connection is.
fn typed_hop(
    host: &ResolvedHost,
    first: bool,
    name: &str,
    here: &Here<'_>,
) -> Result<ResolvedHop, CannotResolve> {
    let files = if host.identity_files.is_empty() {
        default_keys(here.home)
    } else {
        // `none` stands for no file, and for no default either.
        host.identity_files
            .iter()
            .filter(|path| path.as_os_str() != "none")
            .cloned()
            .collect()
    };
    let refused = host
        .refused_agents
        .iter()
        .any(|agent| agent.keyword == "identityagent");
    let agent = match &host.identity_agent {
        // One that was left out is not to be taken for the user's own.
        _ if refused => WhichAgent::None,
        None | Some(IdentityAgent::OfTheUser) => WhichAgent::Users,
        Some(IdentityAgent::None) => WhichAgent::None,
        Some(IdentityAgent::At(path)) => WhichAgent::At(AgentAddress::At(
            path.to_open(here.home)
                .map_err(|_| CannotResolve::Refused("identityagent"))?,
        )),
    };
    let proxy_command = match &host.proxy {
        Proxy::Command(command) if first => Some(
            ProxyCommand::new(command.as_str())
                .map_err(|_| CannotResolve::Refused("proxycommand"))?,
        ),
        Proxy::Command(_) => return Err(CannotResolve::CommandAndJump),
        Proxy::Direct | Proxy::Jump(_) => None,
    };
    Ok(ResolvedHop {
        of: None,
        name: name.to_owned(),
        target: Target::parse(&host.host_name, host.port)?,
        typed: host.original_host.clone(),
        user: Some(UserName::new(host.user.as_str()).map_err(|_| CannotResolve::Refused("user"))?),
        sign_in: SignInBy::AsOpenSsh {
            files,
            certificates: host.certificate_files.clone(),
            agent,
            only_these: host.identities_only,
        },
        host_keys: HostKeySettings {
            alias: host
                .host_key_alias
                .as_deref()
                .map(HostKeyAlias::new)
                .transpose()
                .map_err(|_| CannotResolve::Refused("hostkeyalias"))?,
            // Only what is set: the lists hold OpenSSH's own files otherwise, which are read in any case.
            user_known_hosts: is_set(host, |power| {
                matches!(power, Power::UserKnownHostsFile(files) if *files == host.user_known_hosts_files)
            })
                .then(|| host_key_files(&host.user_known_hosts_files, "userknownhostsfile"))
                .transpose()?,
            global_known_hosts: is_set(host, |power| {
                matches!(power, Power::GlobalKnownHostsFile(files) if *files == host.global_known_hosts_files)
            })
            .then(|| host_key_files(&host.global_known_hosts_files, "globalknownhostsfile"))
            .transpose()?,
            revoked: host_key_files(&host.revoked_host_keys, "revokedhostkeys")?,
            // `HostKeyAlgorithms` is not followed, and this is given in a saved connection alone.
            accept_ssh_rsa: false,
        },
        keep_alive: keep_alive(host),
        proxy_command,
    })
}

fn is_set(host: &ResolvedHost, what: impl Fn(&Power) -> bool) -> bool {
    // Those of its jump hosts are among them, which is why `what` looks at the files too.
    host.powers().into_iter().any(what)
}

fn host_key_files(
    paths: &[PathBuf],
    keyword: &'static str,
) -> Result<Vec<HostKeyFile>, CannotResolve> {
    paths
        .iter()
        .map(|path| {
            path.to_str()
                .and_then(|path| HostKeyFile::new(path).ok())
                .ok_or(CannotResolve::Refused(keyword))
        })
        .collect()
}

/// `ServerAlive…` where it is set, within our bounds; otherwise our own.
fn keep_alive(host: &ResolvedHost) -> KeepAlive {
    let usual = KeepAlive::default();
    let bounded = |value: Option<u32>, usual: u16, most: u16| {
        value.map_or(usual, |value| {
            u16::try_from(value).unwrap_or(most).min(most)
        })
    };
    KeepAlive::new(
        bounded(
            host.server_alive_interval,
            usual.interval(),
            KeepAlive::MAX_INTERVAL,
        ),
        bounded(
            host.server_alive_count_max,
            usual.missed(),
            KeepAlive::MAX_MISSED,
        )
        .max(1),
    )
    .unwrap_or(usual)
}

/// What is set for the server, and the language where a `SendEnv` names it.
fn environment(
    host: &ResolvedHost,
    here: &Here<'_>,
    notes: &mut Vec<NotUsed>,
) -> Vec<(String, String)> {
    let set = host
        .set_env
        .iter()
        .map(|(name, value)| ("setenv", name.to_owned(), value.to_owned()));
    let sent = here
        .environment
        .iter()
        .filter(|(name, _)| host.sends(name))
        .map(|(name, value)| ("sendenv", name.clone(), value.clone()));
    let mut variables: Vec<(String, String)> = Vec::new();
    for (keyword, name, value) in set.chain(sent) {
        if variables.iter().any(|(there, _)| *there == name) {
            continue;
        }
        let fits = variables.len() < MAX_VARIABLES
            && name.len() <= MAX_VARIABLE_NAME
            && value.len() <= MAX_VARIABLE_VALUE
            && !value.contains('\0');
        if fits {
            variables.push((name, value));
        } else {
            notes.push(NotUsed {
                keyword: keyword.to_owned(),
                which: Some(name),
            });
        }
    }
    variables
}

impl fmt::Debug for ResolvedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedConnection")
            .field("name", &self.name)
            .field("from", &self.from)
            .field("hops", &self.hops)
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ResolvedHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedHop")
            .field("of", &self.of)
            .field("name", &self.name)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{
        Connection, ConnectionId, CredentialName, Host, Name, OrFolder, Protocol, SourceId,
        SshSignIn, VaultAddress, VaultMount, VaultRole,
    };
    use asya_connect_ssh_config::LocalContext;
    use proptest::prelude::*;

    use super::*;

    fn connection(name: &str) -> Connection {
        Connection::new(
            Name::new(name).expect("a name"),
            Host::parse(&format!("{name}.example.internal")).expect("a host"),
            Protocol::Ssh,
        )
    }

    fn ssh(connection: &mut Connection) -> &mut SshSettings {
        match &mut connection.settings {
            Settings::Ssh(ssh) => ssh,
            _ => panic!("not SSH"),
        }
    }

    fn behind(connection: &mut Connection, hop: &Connection) {
        connection.jump = OrFolder::some(hop.id);
    }

    fn index<'a>(source: SourceId, all: &[&'a Connection]) -> ConnectionIndex<'a> {
        ConnectionIndex::new([(source, all.iter().map(|c| c.effective(&[])).collect())])
    }

    fn at(source: SourceId, id: ConnectionId) -> ConnectionRef {
        ConnectionRef { source, id }
    }

    fn signer() -> VaultSigner {
        VaultSigner {
            server: VaultAddress::new("https://vault.example.internal:8200").expect("an address"),
            namespace: None,
            mount: VaultMount::new("ssh-client-signer").expect("a mount"),
        }
    }

    #[test]
    fn a_saved_connection_has_its_whole_way() {
        let source = SourceId::generate();
        let bastion = connection("bastion-01");
        let mut web = connection("web-01");
        behind(&mut web, &bastion);
        web.user = OrFolder::some(UserName::new("deploy").expect("a user"));
        let role = VaultRole::new("ops").expect("a role");
        ssh(&mut web).sign_in = OrFolder::Own(SshSignIn::VaultCertificate { role: role.clone() });
        ssh(&mut web).forward_x11 = true;
        let index = index(source, &[&bastion, &web]);

        let resolved = ResolvedConnection::of_saved(at(source, web.id), &index, Some(&signer()))
            .expect("it resolves");
        assert_eq!(resolved.name, "web-01");
        let way: Vec<_> = resolved.way().map(|hop| hop.name.as_str()).collect();
        assert_eq!(way, ["bastion-01", "web-01"]);
        assert_eq!(
            resolved.end.target.to_string(),
            "web-01.example.internal:22"
        );
        // `%n` is the host. The name is in no digest.
        assert_eq!(resolved.end.typed, "web-01.example.internal");
        assert_eq!(resolved.x11, Some(X11Access::Untrusted));
        assert_eq!(resolved.powers.len(), 2);
        assert!(matches!(&resolved.end.sign_in, SignInBy::VaultCertificate(c) if c.role == role));
        let [sent] = resolved.sends.as_slice() else {
            panic!("one credential is sent");
        };
        assert_eq!(sent.hop, "web-01");

        // Without a signer there is nothing to open.
        assert!(matches!(
            ResolvedConnection::of_saved(at(source, web.id), &index, None),
            Err(CannotResolve::NoSigner(_))
        ));
        // For a remote screen the same way, without what is the connection's own.
        let route = RouteRequest::of_saved(at(source, web.id), &index, Some(&signer()))
            .expect("it resolves");
        assert_eq!(route.hops, resolved.hops);
        assert_eq!(route.powers.len(), 1);
        assert!(route.sends.is_empty());
    }

    #[test]
    fn what_is_not_there_is_not_opened() {
        let source = SourceId::generate();
        let bastion = connection("bastion-01");
        let mut web = connection("web-01");
        behind(&mut web, &bastion);
        let index = index(source, &[&web]);
        assert!(matches!(
            ResolvedConnection::of_saved(at(source, web.id), &index, None),
            Err(CannotResolve::Jump(JumpError::Missing(_)))
        ));
        assert!(matches!(
            ResolvedConnection::of_saved(at(source, bastion.id), &index, None),
            Err(CannotResolve::NotFound)
        ));
    }

    #[test]
    fn without_what_was_not_approved() {
        let source = SourceId::generate();
        let mut web = connection("web-01");
        ssh(&mut web).forward_agent = true;
        ssh(&mut web).forward_x11 = true;
        ssh(&mut web).x11_full_access = true;
        ssh(&mut web).host_keys.accept_ssh_rsa = true;
        let index = index(source, &[&web]);
        let this = at(source, web.id);
        let whole = ResolvedConnection::of_saved(this, &index, None).expect("it resolves");
        assert_eq!(whole.x11, Some(X11Access::Full));

        let mut less = whole.clone();
        less.drop_powers(this, &[PowerKind::FullX11, PowerKind::OlderHostKeys], &[]);
        assert_eq!(less.x11, Some(X11Access::Untrusted));
        assert!(!less.end.host_keys.accept_ssh_rsa);
        assert!(less.forward_agent);

        // What belongs to another connection of the way is not touched.
        let mut same = whole;
        let other = at(source, ConnectionId::generate());
        same.drop_powers(
            other,
            &[PowerKind::ForwardAgent, PowerKind::OlderHostKeys],
            &[],
        );
        assert!(same.forward_agent && same.end.host_keys.accept_ssh_rsa);
    }

    #[test]
    fn what_was_typed_is_read() {
        let read = |typed: &str| {
            QuickConnect::parse(typed)
                .ok()
                .map(|quick| (quick.user, quick.host, quick.port))
        };
        let some = |user: Option<&str>, host: &str, port| {
            Some((user.map(str::to_owned), host.to_owned(), port))
        };
        assert_eq!(read("web-01"), some(None, "web-01", None));
        assert_eq!(
            read(" deploy@web-01:2222 "),
            some(Some("deploy"), "web-01", Some(2222))
        );
        assert_eq!(
            read("ssh://deploy@web-01/"),
            some(Some("deploy"), "web-01", None)
        );
        assert_eq!(read("a@b@web-01"), some(Some("a@b"), "web-01", None));
        assert_eq!(read("2001:db8::1"), some(None, "2001:db8::1", None));
        assert_eq!(
            read("[2001:db8::1]:22"),
            some(None, "2001:db8::1", Some(22))
        );
        for bad in [
            "",
            "@web-01",
            "-oProxyCommand=x",
            "-x@web-01",
            "web-01:0",
            "web-01:70000",
            "web-01:x",
            "[2001:db8::1",
            "[2001:db8::1]22",
            "web 01",
            "web\u{202e}01",
            "web-01:",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    fn here() -> (PathBuf, Vec<(String, String)>) {
        let home = if cfg!(windows) {
            r"C:\Users\somebody"
        } else {
            "/home/somebody"
        };
        let environment = [
            ("LANG", "en_US.UTF-8"),
            ("LC_TIME", "C"),
            ("SECRET_TOKEN", "x"),
        ];
        (
            PathBuf::from(home),
            environment
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .to_vec(),
        )
    }

    fn typed(config: &str, what: &str) -> Result<ResolvedConnection, CannotResolve> {
        let (home, environment) = here();
        let local = LocalContext::new("somebody", 1000, "/home/somebody", "laptop");
        let config = SshConfig::from_text(config, local).expect("the configuration is read");
        ResolvedConnection::of_typed(
            &QuickConnect::parse(what).expect("an address"),
            Some(&config),
            &Here {
                home: &home,
                environment: &environment,
            },
        )
    }

    #[test]
    fn quick_connect_does_as_ssh_does() {
        let resolved = typed(
            "Host web\n HostName web-01.example.internal\n Port 2222\n User deploy\n \
             ProxyJump bastion\n IdentityFile /keys/web\n IdentitiesOnly yes\n SendEnv LANG\n \
             SetEnv STAGE=test\n LocalForward 8080 db-primary:5432\n Ciphers aes128-ctr\n \
             ServerAliveInterval 99999\nHost bastion\n HostName bastion-01.example.internal\n \
             User jump\n",
            "web",
        )
        .expect("it resolves");
        assert_eq!(resolved.name, "web");
        assert_eq!(resolved.from, CameFrom::UsersConfig);
        assert_eq!(
            resolved.end.target.to_string(),
            "web-01.example.internal:2222"
        );
        assert_eq!(resolved.end.typed, "web");
        let [bastion] = resolved.hops.as_slice() else {
            panic!("one jump host");
        };
        assert_eq!(bastion.user.as_ref().map(UserName::as_str), Some("jump"));
        assert_eq!(bastion.target.to_string(), "bastion-01.example.internal:22");
        assert!(matches!(
            &resolved.end.sign_in,
            SignInBy::AsOpenSsh { files, only_these: true, agent: WhichAgent::Users, .. }
                if *files == [PathBuf::from("/keys/web")]
        ));
        // Nothing is named for the bastion, so OpenSSH's own files are tried there.
        assert!(matches!(
            &bastion.sign_in,
            SignInBy::AsOpenSsh { files, only_these: false, .. } if files.len() == DEFAULT_KEYS.len()
        ));
        let names: Vec<_> = resolved
            .environment
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(names, ["STAGE", "LANG"]);
        assert_eq!(resolved.tunnels.len(), 1);
        assert_eq!(resolved.end.keep_alive.interval(), KeepAlive::MAX_INTERVAL);
        assert!(resolved.notes.iter().any(|note| note.keyword == "ciphers"));
        assert!(resolved.config_digest.is_some());
        assert!(!resolved.config_powers.is_empty());
        // No file of known hosts is set, so the usual ones count.
        assert_eq!(resolved.end.host_keys, HostKeySettings::default());
    }

    #[test]
    fn what_could_lead_another_way_is_refused() {
        let undecided = typed(
            "Match host web exec \"true\"\n ProxyJump bastion\nHost web\n HostName web-01\n",
            "web",
        );
        assert!(matches!(
            undecided,
            Err(CannotResolve::Undecided("proxyjump"))
        ));
    }

    #[test]
    fn nothing_that_may_be_secret_is_in_debug() {
        let resolved = typed(
            "Host web\n RemoteCommand deploy --token s3cret\n SetEnv TOKEN=s3cret\n",
            "web",
        )
        .expect("it resolves");
        assert!(resolved.command.is_some());
        assert!(!format!("{resolved:?}").contains("s3cret"));
    }

    #[test]
    fn without_a_configuration_the_address_is_enough() {
        let (home, environment) = here();
        let resolved = ResolvedConnection::of_typed(
            &QuickConnect::parse("deploy@192.0.2.7:2200").expect("an address"),
            None,
            &Here {
                home: &home,
                environment: &environment,
            },
        )
        .expect("it resolves");
        assert_eq!(resolved.name, "deploy@192.0.2.7:2200");
        assert!(resolved.hops.is_empty() && resolved.config_powers.is_empty());
        assert_eq!(resolved.end.target.to_string(), "192.0.2.7:2200");
    }

    proptest! {
        #[test]
        fn what_is_read_can_be_written_and_read_again(typed in "[a-z0-9@:.\\[\\]-]{0,24}") {
            if let Ok(quick) = QuickConnect::parse(&typed) {
                prop_assert!(!quick.host.starts_with('-'));
                let again = QuickConnect::parse(&quick.to_string()).ok();
                // An address in brackets without a port loses them, and is the same.
                prop_assert_eq!(again, Some(quick));
            }
        }
    }
}
