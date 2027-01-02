//! `ssh_config` files: the user's own `~/.ssh/config`, read in place by the main process
//! ([`SshConfig::load_openssh`]), or one handed over with the files it includes
//! ([`SshConfig::from_bundle`], in the import helper). Each concrete name of a `Host` line
//! becomes an SSH connection, resolved as `ssh` would resolve it (`crates/ssh-config`); patterns
//! are not connections.
//!
//! Carried: `HostName`, `Port`, `User` (left empty when it is the local user, as `ssh` does), the
//! first `IdentityFile` (by path; the key stays where it is, and the home folder is written `~/`),
//! `ProxyJump` and `ProxyCommand`, and how the host key is looked up: `HostKeyAlias`,
//! `UserKnownHostsFile`, `GlobalKnownHostsFile` and `RevokedHostKeys`, of each jump host too
//! (without its alias a host would show another one's key as changed), and the keep-alives
//! (`ServerAliveInterval`, `ServerAliveCountMax`; where the file says nothing, the connection's
//! usual ones). A `ProxyCommand` is imported
//! switched off: it runs only after the user allowed it in that connection (ARCHITECTURE 10.3), and
//! a host whose command a connection cannot hold is not imported. Neither is one with a
//! `RevokedHostKeys` a connection cannot hold: a key that was taken back would be trusted again.
//!
//! Nor is a host whose way hangs on something that is not evaluated here: a `ProxyJump` or a
//! `ProxyCommand` in a `Match exec` block may be the one `ssh` uses, and may not
//! ([`SkipReason::Undecided`]).
//!
//! A jump host is the connection of the file's own host of that name when `ssh` would reach it in
//! the same way: with the same address, port, user, key and host-key settings, and through the
//! same jump hosts before it. Otherwise (`ProxyJump carol@bastion`, or `b,j` where `j` on its own
//! is reached directly) it is a connection the import adds, so every chain `ssh` would use can be
//! said and none is guessed. A connection whose jump host is not imported is not imported either
//! (a jump is never dropped).
//!
//! The hosts are read in two steps: first each is resolved once, and every hop on its way becomes
//! a [`Node`] that all the hosts sharing that way share; then the connections are added. What is
//! held between the two is bounded ([`crate::limits::MAX_KEPT_BYTES`]), and nothing here recurses.
//!
//! Reported: every keyword no saved connection is given (agent and X11 forwarding,
//! forwardings, algorithms…), a `CertificateFile` other than the one beside the key, which is used by
//! itself, `IdentitiesOnly` where no key is named (a connection with a key uses that one alone), a
//! `%n` in a command, which is another name here, any other host-key setting that is
//! not valid in a connection (left out), the `Match` criteria it did not evaluate (an `exec`
//! command is never run), the files it includes that did not come along, and every value a `%`
//! token, `${VAR}` or `~` was expanded into for the host name or the user. An `IdentityAgent` or a
//! `ForwardAgent` whose path leads to another computer has a note that says so
//! ([`NotCarriedReason::NotHere`]).
//!
//! A file is read the same whichever system it was written on and whichever reads it: in its paths
//! `/` and `\` both divide (`crates/ssh-config`), and what is below the home folder is written `~/…`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use asya_connect_model::{
    Field, FieldError, HostKeyAlias, HostKeyFile, HostKeySettings, KeepAlive, KeyPath,
    MAX_JUMP_HOPS, OrFolder, Protocol, Settings, SshSignIn, looks_like_secret, name_key,
};
use asya_connect_ssh_config::{
    LocalContext, Power, Proxy, Query, ResolvedHost, SshConfig, StrictHostKeyChecking, Unevaluated,
};

use crate::Import;
use crate::build::{Builder, Draft, JumpRef};
use crate::limits::{MAX_ITEMS, MAX_KEPT_BYTES, MAX_RAW_NAME_BYTES};
use crate::report::{
    Adjustment, FileNote, Label, NotCarriedReason, Note, SkipReason, TokenProblem, Weight,
};
use crate::text::cut;

/// The keywords that are not carried from this format yet, sorted.
const NOT_YET: [&str; 6] = [
    "dynamicforward",
    "forwardagent",
    "forwardx11",
    "forwardx11trusted",
    "localforward",
    "remoteforward",
];

/// Imports every concrete host of `config`. `local` is the context it was read with (its
/// user and home folder decide what is left out as a default and how key paths are written).
#[must_use]
pub fn import(config: &SshConfig, local: &LocalContext) -> Import {
    let mut reader = Reader {
        config,
        local,
        builder: Builder::new(),
        nodes: Vec::new(),
        known: HashMap::new(),
        held: 0,
    };
    let count = config.includes_not_read();
    if count > 0 {
        reader
            .builder
            .file_note(FileNote::IncludesNotRead { count });
    }
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    for name in config.host_names() {
        if seen.insert(name.clone()) {
            let node = reader.read(&name);
            hosts.push((name, node));
        }
    }
    reader.add(hosts)
}

/// One host as `ssh` reaches it: a host of the file or a jump host, after the one before it.
struct Node {
    /// The jump host it is reached through.
    before: Option<usize>,
    /// Its name as `ssh` was given it.
    name: String,
    /// Whether it is how a host of the file is reached when it is connected to itself.
    own: bool,
    state: State,
}

/// What became of a [`Node`].
enum State {
    /// Read, and not added to the import yet.
    Read(Box<Draft>),
    /// A connection cannot hold it.
    Failed(SkipReason),
    /// Added, with its index, or `None` when the import was full.
    Added(Option<usize>),
}

struct Reader<'c> {
    config: &'c SshConfig,
    local: &'c LocalContext,
    builder: Builder,
    nodes: Vec<Node>,
    /// The nodes by what makes them one: the node before, and [`identity`].
    known: HashMap<(Option<usize>, String), usize>,
    /// How many bytes of text the nodes hold.
    held: usize,
}

impl Reader<'_> {
    /// Resolves one of the file's hosts, and gives its node; the nodes of its jump hosts are
    /// made on the way.
    fn read(&mut self, name: &str) -> Result<usize, SkipReason> {
        let resolved =
            self.config
                .resolve(&Query::new(name))
                .map_err(|e| SkipReason::SshConfig {
                    message: Label::new(&e.to_string()),
                })?;
        let mut before = None;
        for hop in resolved.jump() {
            before = Some(self.node(before, hop)?);
        }
        let at = self.node(before, &resolved)?;
        if let Some(node) = self.nodes.get_mut(at) {
            node.own = true;
        }
        Ok(at)
    }

    /// The node of `resolved` reached through `before`, made when there is none yet.
    fn node(
        &mut self,
        before: Option<usize>,
        resolved: &ResolvedHost,
    ) -> Result<usize, SkipReason> {
        let key = (before, identity(resolved));
        if let Some(&at) = self.known.get(&key) {
            return Ok(at);
        }
        if self.nodes.len() >= MAX_ITEMS {
            return Err(SkipReason::TooMany);
        }
        let mut held = size_of::<Node>() + key.1.len() + resolved.original_host.len();
        let state = match self.draft(resolved) {
            Ok(draft) => {
                held += draft.kept_len();
                State::Read(Box::new(draft))
            }
            Err(reason) => State::Failed(reason),
        };
        if self.held.saturating_add(held) > MAX_KEPT_BYTES {
            return Err(SkipReason::TooMuchText);
        }
        self.held += held;
        let at = self.nodes.len();
        self.nodes.push(Node {
            before,
            name: resolved.original_host.clone(),
            own: false,
            state,
        });
        self.known.insert(key, at);
        Ok(at)
    }

    /// Adds the hosts of the file, each after the jump hosts that only it brings, and makes the
    /// import.
    fn add(mut self, hosts: Vec<(String, Result<usize, SkipReason>)>) -> Import {
        let mut names: HashSet<String> = hosts.iter().map(|(name, _)| key_of(name)).collect();
        for (name, node) in hosts {
            let added = node.and_then(|at| {
                let way = self.way(at)?;
                for hop in way {
                    self.add_jump_host(hop, &name, &mut names);
                }
                self.add_node(at, |_| {});
                Ok(())
            });
            if let Err(reason) = added {
                self.builder.skip_connection(&name, "", reason);
            }
        }
        // Every connection is there: each is given its jump host.
        for node in &self.nodes {
            let (State::Added(Some(at)), Some(before)) = (&node.state, node.before) else {
                continue;
            };
            let Some(before) = self.nodes.get(before) else {
                continue;
            };
            let jump = match before.state {
                State::Added(Some(jump)) => JumpRef::Draft(jump),
                _ => JumpRef::NotImported(Label::new(&before.name)),
            };
            if let Some(draft) = self.builder.draft_mut(*at) {
                draft.jump = Some(jump);
            }
        }
        self.builder.finish()
    }

    /// The jump hosts on the way to a node, the outermost first; an error when the node or one
    /// of them cannot be a connection, or there are more than a connection goes through.
    fn way(&self, at: usize) -> Result<Vec<usize>, SkipReason> {
        let mut way = Vec::new();
        let mut next = self.nodes.get(at);
        if let Some(Node {
            state: State::Failed(reason),
            ..
        }) = next
        {
            return Err(reason.clone());
        }
        while let Some(before) = next.and_then(|node| node.before) {
            // A node comes after the one before it, so this ends.
            way.push(before);
            next = self.nodes.get(before);
        }
        if way.len() > MAX_JUMP_HOPS {
            return Err(SkipReason::JumpChain);
        }
        way.reverse();
        for hop in way.iter().filter_map(|&hop| self.nodes.get(hop)) {
            if let State::Failed(reason) = &hop.state {
                let jump = Label::new(&hop.name);
                return Err(match reason {
                    SkipReason::ProxyCommand { .. } => reason.clone(),
                    // A host of the file is listed with it itself; another is only known here.
                    SkipReason::RevokedHostKeys { .. } | SkipReason::Undecided { .. }
                        if !hop.own =>
                    {
                        reason.clone()
                    }
                    SkipReason::Host { .. } | SkipReason::Port { .. } | SkipReason::NoHost
                        if !hop.own =>
                    {
                        SkipReason::JumpNotFound { jump }
                    }
                    _ => SkipReason::JumpNotImported { jump },
                });
            }
        }
        Ok(way)
    }

    /// Adds the jump host `at` of the host `of`, unless it is added already or is a host of the
    /// file, which is added in its own place. `names` are the names used so far, all the file's
    /// own among them: a jump host whose name is used says how it differs.
    fn add_jump_host(&mut self, at: usize, of: &str, names: &mut HashSet<String>) {
        let Some(node) = self.nodes.get(at).filter(|node| !node.own) else {
            return;
        };
        let before = node
            .before
            .and_then(|before| self.nodes.get(before))
            .map(|before| before.name.clone());
        let local_user = self.local.user();
        self.add_node(at, |draft| {
            if !names.insert(key_of(draft.raw_name())) {
                let mut name = draft.raw_name().to_owned();
                // The local user is left out of a connection, but here it may be the difference.
                let user = match &draft.user {
                    Some(user) => Some(user.as_str()),
                    None if draft.port.is_none() && before.is_none() => Some(local_user),
                    None => None,
                };
                if let Some(user) = user {
                    name = format!("{user}@{name}");
                }
                if let Some(port) = draft.port {
                    name = format!("{name}:{}", port.get());
                }
                if let Some(before) = before {
                    name = format!("{name} via {before}");
                }
                names.insert(key_of(&name));
                draft.set_raw_name(&name);
            }
            draft.note(Note::AddedAsJumpHost { of: Label::new(of) });
        });
    }

    /// Adds a node that was read, after `change`; nothing for one added before.
    fn add_node(&mut self, at: usize, change: impl FnOnce(&mut Draft)) {
        let Some(node) = self.nodes.get_mut(at) else {
            return;
        };
        if !matches!(node.state, State::Read(_)) {
            return;
        }
        if let State::Read(mut draft) = std::mem::replace(&mut node.state, State::Added(None)) {
            change(&mut draft);
            node.state = State::Added(self.builder.add(*draft));
        }
    }

    /// A connection from a resolved host, without its jump host.
    fn draft(&self, resolved: &ResolvedHost) -> Result<Draft, SkipReason> {
        if let Some(undecided) = resolved.undecided.first() {
            return Err(SkipReason::Undecided {
                setting: Label::new(undecided.keyword),
                criterion: Label::new(undecided.criterion),
            });
        }
        let mut draft = self.builder.draft(
            Protocol::Ssh,
            None,
            &resolved.original_host,
            &resolved.host_name,
        )?;
        draft.set_port(resolved.port, &resolved.port.to_string())?;
        if resolved.user != self.local.user() {
            draft.set_user(&resolved.user);
        }
        let mut sign_in = OrFolder::Folder;
        if let Some(first) = resolved.identity_files.first() {
            let path = home_relative(first, self.local.home());
            if let Some(path) = draft.typed(Field::KeyFile, &path, KeyPath::new) {
                sign_in = OrFolder::Own(SshSignIn::KeyFile(path));
            }
            if resolved.identity_files.len() > 1 {
                draft.note(Note::Adjusted(Adjustment::FirstKeyFile));
            }
        }
        if let Proxy::Command(command) = &resolved.proxy {
            draft.set_proxy_command(command)?;
            note_typed_name(resolved, &mut draft);
        }
        let host_keys = host_keys(resolved, self.local.home(), &mut draft)?;
        let keep_alive = keep_alive(resolved, &mut draft);
        if let Settings::Ssh(ssh) = &mut draft.settings {
            ssh.sign_in = sign_in;
            ssh.host_keys = host_keys;
            ssh.keep_alive = keep_alive;
        }
        report(resolved, &mut draft);
        Ok(draft)
    }
}

/// A name as names are compared; one too long to be a name as it is.
fn key_of(name: &str) -> String {
    if name.len() <= MAX_RAW_NAME_BYTES {
        name_key(name)
    } else {
        name.to_owned()
    }
}

/// Everything of a resolved host that its connection carries, as one text in which no two
/// different hosts are the same (each part has its length before it): hosts with the same
/// identity behind the same jump hosts are one connection.
fn identity(resolved: &ResolvedHost) -> String {
    let mut identity = String::new();
    let mut part = |text: &str| {
        identity.push_str(&text.len().to_string());
        identity.push(':');
        identity.push_str(text);
    };
    part(&resolved.original_host);
    part(&resolved.host_name);
    part(&resolved.port.to_string());
    part(&resolved.user);
    match &resolved.proxy {
        Proxy::Command(command) => {
            part("command");
            part(command);
        }
        Proxy::Direct | Proxy::Jump(_) => part(""),
    }
    match &resolved.host_key_alias {
        Some(alias) => {
            part("alias");
            part(alias);
        }
        None => part(""),
    }
    for files in [
        resolved.identity_files.get(..1).unwrap_or_default(),
        &resolved.user_known_hosts_files,
        &resolved.global_known_hosts_files,
        &resolved.revoked_host_keys,
    ] {
        part(&files.len().to_string());
        for file in files {
            part(&file.to_string_lossy());
        }
    }
    for number in [
        resolved.server_alive_interval,
        resolved.server_alive_count_max,
    ] {
        part(&number.map_or_else(String::new, |number| number.to_string()));
    }
    // One that hangs on a criterion is not imported, whatever else is the same.
    for undecided in &resolved.undecided {
        part(undecided.keyword);
        part(undecided.criterion);
    }
    identity
}

/// A path under the home folder written `~/…`, as `IdentityFile` lines usually are, so the
/// connection works for another user of a shared source, and on every system: with `/` between
/// its parts. Any other path stays as it is written; whether a connection takes it, one with a
/// drive letter read on Linux too, is for the model to say.
fn home_relative(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rest) if !home.as_os_str().is_empty() && !rest.as_os_str().is_empty() => {
            let parts: Vec<_> = rest
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect();
            format!("~/{}", parts.join("/"))
        }
        _ => path.to_string_lossy().into_owned(),
    }
}

/// The keep-alives. A number a connection does not hold is left out with a note, and the usual
/// one is used in its place.
fn keep_alive(resolved: &ResolvedHost, draft: &mut Draft) -> KeepAlive {
    let usual = KeepAlive::default();
    let mut take = |kept: KeepAlive,
                    written: Option<u32>,
                    make: fn(KeepAlive, u16) -> Result<KeepAlive, FieldError>| {
        let Some(written) = written else {
            return kept;
        };
        // No number a connection holds is as large as the one that stands for too large here.
        match make(kept, u16::try_from(written).unwrap_or(u16::MAX)) {
            Ok(taken) => taken,
            Err(error) => {
                draft.note(Note::Dropped {
                    field: error.field,
                    problem: error.problem,
                    value: Label::new(&written.to_string()),
                });
                kept
            }
        }
    };
    let kept = take(usual, resolved.server_alive_interval, |kept, interval| {
        KeepAlive::new(interval, kept.missed())
    });
    take(kept, resolved.server_alive_count_max, |kept, missed| {
        KeepAlive::new(kept.interval(), missed)
    })
}

/// This host's own powers: they come first in [`ResolvedHost::powers`], then those of its jump
/// hosts.
fn own_powers(resolved: &ResolvedHost) -> Vec<&Power> {
    let mut all = resolved.powers();
    let hops: usize = resolved.jump().iter().map(|h| h.powers().len()).sum();
    all.truncate(all.len().saturating_sub(hops));
    all
}

/// How the host key is looked up. A value a connection cannot hold is left out and noted: a key is
/// then asked about once more than it had to be. Without a list of revoked keys one would be
/// trusted that must not be, so a list that cannot be kept is an error.
fn host_keys(
    resolved: &ResolvedHost,
    home: &Path,
    draft: &mut Draft,
) -> Result<HostKeySettings, SkipReason> {
    let revoked = resolved
        .revoked_host_keys
        .iter()
        .map(|path| HostKeyFile::new(home_relative(path, home)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|problem| SkipReason::RevokedHostKeys { problem })?;
    let own = own_powers(resolved);
    // Unset lists hold OpenSSH's default files, and a connection that names none uses the same:
    // only a list that was set is a power, an empty one for `none`.
    let set = |is_it: fn(&Power) -> bool| own.iter().any(|power| is_it(power));
    let user = &resolved.user_known_hosts_files;
    let global = &resolved.global_known_hosts_files;
    let user_set = set(|p| matches!(p, Power::UserKnownHostsFile(_)));
    let global_set = set(|p| matches!(p, Power::GlobalKnownHostsFile(_)));
    let mut files = |field: Field, paths: &[PathBuf]| -> Vec<HostKeyFile> {
        paths
            .iter()
            .filter_map(|path| draft.typed(field, &home_relative(path, home), HostKeyFile::new))
            .collect()
    };
    // A list of which no file can be kept is unset, not "no file at all".
    let list = |kept: Vec<HostKeyFile>, paths: &[PathBuf]| {
        (!kept.is_empty() || paths.is_empty()).then_some(kept)
    };
    let mut settings = HostKeySettings {
        alias: None,
        user_known_hosts: user_set
            .then(|| files(Field::UserKnownHosts, user))
            .and_then(|kept| list(kept, user)),
        global_known_hosts: global_set
            .then(|| files(Field::GlobalKnownHosts, global))
            .and_then(|kept| list(kept, global)),
        revoked,
        // No `ssh_config` has it: `HostKeyAlgorithms` is not carried.
        accept_ssh_rsa: false,
    };
    settings.alias = resolved
        .host_key_alias
        .as_deref()
        .and_then(|alias| draft.typed(Field::HostKeyAlias, alias, HostKeyAlias::new));
    for error in settings.check() {
        let first = |files: &[HostKeyFile]| files.first().map_or("", |f| f.as_str()).to_owned();
        let value = match error.field {
            Field::UserKnownHosts => settings.user_known_hosts.take().map(|f| first(&f)),
            Field::GlobalKnownHosts => settings.global_known_hosts.take().map(|f| first(&f)),
            // `check` counts these first, so they are over by themselves.
            _ => {
                return Err(SkipReason::RevokedHostKeys {
                    problem: error.problem,
                });
            }
        };
        draft.note(Note::Dropped {
            field: error.field,
            problem: error.problem,
            value: Label::new(&value.unwrap_or_default()),
        });
    }
    Ok(settings)
}

/// In `ssh` the `%n` of a command is the name that was typed, here the connection's host, as no
/// approval covers a connection's name. Where the two differ the command says something else. `%k` is
/// the same name where no `HostKeyAlias` is set.
fn note_typed_name(resolved: &ResolvedHost, draft: &mut Draft) {
    if resolved
        .original_host
        .eq_ignore_ascii_case(&resolved.host_name)
    {
        return;
    }
    let Settings::Ssh(ssh) = &draft.settings else {
        return;
    };
    let has = |token| {
        let command = ssh.proxy_command.as_ref();
        command.is_some_and(|command| command.has_token(token))
    };
    let tokens = [
        ("%n", has('n')),
        ("%k", has('k') && resolved.host_key_alias.is_none()),
    ];
    for (token, is_there) in tokens {
        if is_there {
            draft.note(Note::CommandToken {
                token: Label::new(token),
                problem: TokenProblem::NameAsTyped,
            });
        }
    }
}

/// Whether `certificate` lies beside the key that signs in, under the name `ssh-keygen` gives it: it is
/// used with the key without being named.
fn is_beside_the_key(resolved: &ResolvedHost, certificate: &Path) -> bool {
    resolved.identity_files.first().is_some_and(|key| {
        let mut beside = key.clone().into_os_string();
        beside.push("-cert.pub");
        certificate.as_os_str() == beside
    })
}

/// Notes what the resolution holds that the connection does not carry.
fn report(resolved: &ResolvedHost, draft: &mut Draft) {
    let is_refused = |keyword: &str| {
        let mut refused = resolved.refused_agents.iter();
        refused.any(|agent| agent.keyword == keyword)
    };
    for agent in &resolved.refused_agents {
        draft.not_carried(agent.keyword, NotCarriedReason::NotHere);
    }
    // A file can set any number of keywords nobody knows, for every host: the ones that matter
    // are looked for, and of the others only as many as are listed are quoted.
    for keyword in NOT_YET {
        if resolved
            .unsupported
            .binary_search_by(|known| known.as_str().cmp(keyword))
            .is_ok()
            && !is_refused(keyword)
        {
            draft.not_carried(keyword, NotCarriedReason::NotYet);
        }
    }
    // A connection that names a key signs in with that one alone.
    let names_a_key = matches!(
        &draft.settings,
        Settings::Ssh(ssh) if matches!(ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(_)))
    );
    let says_more = resolved.identities_only && !names_a_key;
    let rest: Vec<&String> = resolved
        .unsupported
        .iter()
        .filter(|keyword| !NOT_YET.contains(&keyword.as_str()) && !is_refused(keyword))
        .filter(|keyword| keyword.as_str() != "identitiesonly" || says_more)
        .collect();
    draft.note_all(Weight::Rest, &rest, |keyword| Note::NotCarried {
        setting: Label::new(keyword),
        reason: NotCarriedReason::NotSupported,
    });
    if matches!(
        resolved.strict_host_key_checking,
        Some(StrictHostKeyChecking::No | StrictHostKeyChecking::AcceptNew)
    ) {
        draft.not_carried("stricthostkeychecking", NotCarriedReason::AlwaysChecked);
    }
    for power in own_powers(resolved) {
        match power {
            Power::CertificateFile(file) if is_beside_the_key(resolved, file) => {}
            Power::CertificateFile(_) => {
                draft.not_carried("certificatefile", NotCarriedReason::NotYet)
            }
            Power::HostKeyAlgorithms(_) => {
                draft.not_carried("hostkeyalgorithms", NotCarriedReason::NotSupported);
            }
            Power::CaSignatureAlgorithms(_) => {
                draft.not_carried("casignaturealgorithms", NotCarriedReason::NotSupported);
            }
            // Carried (`draft`, `host_keys`), or reported above or below.
            Power::ProxyCommand(_)
            | Power::HostKeyAlias(_)
            | Power::UserKnownHostsFile(_)
            | Power::GlobalKnownHostsFile(_)
            | Power::RevokedHostKeys(_)
            | Power::MatchExec(_)
            | Power::IdentityFile(_)
            | Power::IdentityAgent(_)
            | Power::ForwardAgent
            | Power::ForwardX11
            | Power::Forwarding(_)
            | Power::Expansion(_) => {}
        }
    }
    let unevaluated = |criterion: &&Unevaluated| {
        let argument = cut(&criterion.argument, MAX_RAW_NAME_BYTES);
        Note::Unevaluated {
            criterion: Label::new(&criterion.criterion),
            argument: Label::new(if looks_like_secret(argument) {
                ""
            } else {
                argument
            }),
        }
    };
    // The weight hangs on the criterion alone: each of the two lists is all of one weight.
    let (decide, explained): (Vec<&Unevaluated>, Vec<&Unevaluated>) =
        resolved.unevaluated.iter().partition(|criterion| {
            matches!(
                criterion.criterion.as_str(),
                "include" | "canonicalizehostname"
            )
        });
    // What was not read or looked up may hold a `ProxyJump` or a `ProxyCommand` for this host.
    draft.route_may_be_missing |= !decide.is_empty();
    draft.note_all(Weight::Decide, &decide, unevaluated);
    draft.note_all(Weight::Explained, &explained, unevaluated);
    for expansion in &resolved.expansions {
        if matches!(expansion.keyword, "hostname" | "user") {
            draft.note(Note::Expanded {
                keyword: Label::new(expansion.keyword),
                written: Label::new(&expansion.written),
                result: Label::new(&expansion.result),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Host, Port};
    use proptest::prelude::*;

    use super::*;

    fn local() -> LocalContext {
        LocalContext::new("alice", 1000, PathBuf::from("/home/alice"), "laptop")
    }

    fn import_text(text: &str) -> Import {
        let config = SshConfig::from_text(text, local()).unwrap();
        import(&config, &local())
    }

    fn named<'a>(import: &'a Import, name: &str) -> &'a crate::ImportedConnection {
        import
            .connections
            .iter()
            .find(|c| c.connection.name.as_str() == name)
            .unwrap_or_else(|| panic!("no {name}: {:?}", import.connections))
    }

    #[test]
    fn hosts_become_connections() {
        let import = import_text(
            "Host web\n  HostName web.example.com\n  Port 2222\n  User deploy\n  \
             IdentityFile ~/.ssh/id_ed25519\n  IdentityFile ~/.ssh/id_rsa\n  ForwardAgent yes\n\n\
             Host db\n  HostName 192.0.2.10\n  User alice\n\nHost *.example.com\n  User bob\n",
        );
        assert_eq!(import.connections.len(), 2, "a pattern is not a connection");
        let web = named(&import, "web");
        assert_eq!(web.connection.host, Host::parse("web.example.com").unwrap());
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(web.connection.user.named().unwrap().as_str(), "deploy");
        let Settings::Ssh(ssh) = &web.connection.settings else {
            panic!()
        };
        assert!(
            matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == "~/.ssh/id_ed25519")
        );
        assert!(
            web.notes
                .contains(&Note::Adjusted(Adjustment::FirstKeyFile))
        );
        assert!(web.notes.contains(&Note::NotCarried {
            setting: Label::new("forwardagent"),
            reason: NotCarriedReason::NotYet
        }));
        let db = named(&import, "db");
        assert_eq!(
            db.connection.user,
            OrFolder::Folder,
            "the local user is left out, as ssh does"
        );
        assert_eq!(db.connection.port, None);
        let Settings::Ssh(ssh) = &db.connection.settings else {
            panic!()
        };
        assert_eq!(ssh.sign_in, OrFolder::Folder);
    }

    #[test]
    fn a_proxy_command_is_imported_switched_off() {
        let import = import_text(
            "Host p\n  HostName 192.0.2.1\n  ProxyCommand nc -X 5 -x proxy.example.com:1080 %h %p\n",
        );
        let p = &import.connections[0];
        let Settings::Ssh(ssh) = &p.connection.settings else {
            panic!()
        };
        assert_eq!(
            ssh.proxy_command.as_ref().unwrap().as_str(),
            "nc -X 5 -x proxy.example.com:1080 %h %p"
        );
        assert!(p.notes.contains(&Note::ProxyCommandOff));
    }

    #[test]
    fn a_command_with_the_name_that_was_typed_says_so() {
        let import = import_text(
            "Host db\n  HostName db.example.com\n  ProxyCommand relay %n %k\n\
             Host aliased\n  HostName db.example.com\n  HostKeyAlias x\n  ProxyCommand relay %k\n\
             Host same.example.com\n  ProxyCommand relay %n\n\
             Host escaped\n  HostName db.example.com\n  ProxyCommand relay %%n %h\n\
             Host local\n  HostName db.example.com\n  ProxyCommand relay %u\n",
        );
        let tokens = |name: &str| -> Vec<(String, TokenProblem)> {
            let notes = named(&import, name).notes.iter();
            notes
                .filter_map(|note| match note {
                    Note::CommandToken { token, problem } => {
                        Some((token.as_str().to_owned(), *problem))
                    }
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            tokens("db"),
            [
                ("%n".to_owned(), TokenProblem::NameAsTyped),
                ("%k".to_owned(), TokenProblem::NameAsTyped)
            ]
        );
        for name in ["aliased", "same.example.com", "escaped"] {
            assert!(tokens(name).is_empty(), "{name}");
        }
        assert_eq!(tokens("local"), [("%u".to_owned(), TokenProblem::Unknown)]);
    }

    #[test]
    fn what_a_connection_does_by_itself_is_not_reported() {
        let import = import_text(
            "Host own\n  IdentityFile ~/.ssh/id\n  CertificateFile ~/.ssh/id-cert.pub\n  \
             IdentitiesOnly yes\n\
             Host other\n  IdentityFile ~/.ssh/id\n  CertificateFile ~/.ssh/other-cert.pub\n\
             Host alone\n  IdentitiesOnly yes\n  SetEnv A=b\n  RemoteCommand x\n  \
             PubkeyAuthentication no\n\
             Host off\n  IdentitiesOnly no\n",
        );
        let settings = |name: &str| -> Vec<String> {
            let notes = named(&import, name).notes.iter();
            notes
                .filter_map(|note| match note {
                    Note::NotCarried { setting, .. } => Some(setting.as_str().to_owned()),
                    _ => None,
                })
                .collect()
        };
        assert!(settings("own").is_empty(), "{:?}", settings("own"));
        assert_eq!(settings("other"), ["certificatefile"]);
        assert_eq!(
            settings("alone"),
            [
                "identitiesonly",
                "pubkeyauthentication",
                "remotecommand",
                "setenv"
            ]
        );
        assert!(settings("off").is_empty());
    }

    #[test]
    fn jump_hosts_are_kept_as_references() {
        let import = import_text(
            "Host bastion\n  HostName bastion.example.com\n\n\
             Host web\n  HostName 192.0.2.5\n  ProxyJump bastion\n\n\
             Host deep\n  HostName 192.0.2.6\n  ProxyJump bastion,inner.example.com\n\n\
             Host other\n  HostName 192.0.2.7\n  ProxyJump alice@outer.example.com:2200\n",
        );
        let bastion = named(&import, "bastion").connection.id;
        assert_eq!(
            named(&import, "web").connection.jump,
            OrFolder::some(bastion)
        );
        let inner = named(&import, "inner.example.com");
        assert_eq!(inner.connection.jump, OrFolder::some(bastion));
        assert!(inner.notes.contains(&Note::AddedAsJumpHost {
            of: Label::new("deep")
        }));
        assert_eq!(
            named(&import, "deep").connection.jump,
            OrFolder::some(inner.connection.id)
        );
        let outer = named(&import, "outer.example.com");
        assert_eq!(outer.connection.port, Some(Port::new(2200).unwrap()));
        assert_eq!(outer.connection.user, OrFolder::Folder);
        assert!(import.skipped.is_empty(), "{:?}", import.skipped);
    }

    /// The names on the way to a connection, the outermost first.
    fn way(import: &Import, name: &str) -> Vec<String> {
        let mut way = Vec::new();
        let mut next = named(import, name).connection.jump.named().copied();
        while let Some(jump) = next {
            let hop = import
                .connections
                .iter()
                .find(|c| c.connection.id == jump)
                .unwrap_or_else(|| panic!("a jump host is missing"));
            way.insert(0, hop.connection.name.as_str().to_owned());
            next = hop.connection.jump.named().copied();
        }
        way
    }

    #[test]
    fn a_host_used_as_a_jump_host_in_two_ways_is_two_connections() {
        // `j` reaches 192.0.2.9 directly as its own host, but `t` asks for it behind `b`.
        let import = import_text(
            "Host b\n  HostName 192.0.2.1\nHost j\n  HostName 192.0.2.9\n\
             Host t\n  HostName 192.0.2.2\n  ProxyJump b,j\n\
             Host u\n  HostName 192.0.2.3\n  ProxyJump b,j\n\
             Host v\n  HostName 192.0.2.4\n  ProxyJump j\n",
        );
        assert!(import.skipped.is_empty());
        assert_eq!(way(&import, "t"), ["b", "j via b"]);
        assert_eq!(way(&import, "u"), ["b", "j via b"], "one for both");
        assert_eq!(way(&import, "v"), ["j"]);
        assert_eq!(way(&import, "j"), [""; 0]);
        assert_eq!(import.connections.len(), 6);
        assert!(
            named(&import, "j via b")
                .notes
                .contains(&Note::AddedAsJumpHost {
                    of: Label::new("t")
                })
        );
    }

    #[test]
    fn a_jump_host_with_another_user_or_port_is_not_the_files_own() {
        let import = import_text(
            "Host b\n  HostName 192.0.2.1\n  User alice\n\
             Host t\n  HostName 192.0.2.2\n  ProxyJump carol@b:2200\n\
             Host u\n  HostName 192.0.2.3\n  ProxyJump b\n",
        );
        assert_eq!(way(&import, "t"), ["carol@b:2200"]);
        assert_eq!(way(&import, "u"), ["b"]);
        let other = &named(&import, "carol@b:2200").connection;
        assert_eq!(other.host, Host::parse("192.0.2.1").unwrap());
        assert_eq!(other.user.named().unwrap().as_str(), "carol");
        assert_eq!(other.port, Some(Port::new(2200).unwrap()));
    }

    #[test]
    fn a_jump_host_later_in_the_file_is_the_files_own() {
        let import = import_text(
            "Host t\n  HostName 192.0.2.2\n  ProxyJump b\nHost b\n  HostName 192.0.2.1\n",
        );
        assert_eq!(import.connections.len(), 2);
        assert_eq!(way(&import, "t"), ["b"]);
        assert!(named(&import, "b").notes.is_empty());
    }

    #[test]
    fn a_long_row_of_hosts_that_lean_on_each_other_is_read() {
        // Each host goes through the one before it, as a later hop, so its own chain is short.
        // Reading one host inside the reading of another would nest as deep as the file is long.
        let count = 600;
        let text: String = (0..count)
            .map(|i| {
                let jump = match i {
                    0 => String::new(),
                    _ => format!("  ProxyJump x,h{}\n", i - 1),
                };
                format!("Host h{i}\n  HostName 192.0.2.1\n{jump}")
            })
            .collect();
        let import = import_text(&text);
        assert!(import.skipped.is_empty(), "{:?}", import.skipped);
        assert_eq!(import.check(), Ok(()));
        // The hosts, `x`, and each but the last again behind `x`.
        assert_eq!(import.connections.len(), count + 1 + count - 1);
    }

    #[test]
    fn a_route_that_cannot_be_kept_skips_the_host_and_those_behind_it() {
        let long = "x".repeat(2000);
        let import = import_text(&format!(
            "Host p\n  HostName 192.0.2.1\n  ProxyCommand {long}\n\
             Host web\n  HostName 192.0.2.2\n  ProxyJump p\n\
             Host ok\n  HostName 192.0.2.3\n"
        ));
        assert_eq!(import.connections.len(), 1);
        for name in ["p", "web"] {
            assert!(
                import.skipped.iter().any(|s| s.item.as_str() == name
                    && matches!(s.reason, SkipReason::ProxyCommand { .. })),
                "{name}: {:?}",
                import.skipped
            );
        }
        assert!(!format!("{import:?}").contains("xxx"), "never quoted");
    }

    #[test]
    fn a_chain_longer_than_a_connection_goes_adds_no_jump_hosts() {
        let hops: Vec<String> = (0..=MAX_JUMP_HOPS).map(|i| format!("j{i}")).collect();
        let import = import_text(&format!(
            "Host t\n  HostName 192.0.2.1\n  ProxyJump {}\n",
            hops.join(",")
        ));
        assert!(import.connections.is_empty(), "{:?}", import.connections);
        assert_eq!(import.skipped.len(), 1);
    }

    #[test]
    fn unknown_keywords_do_not_hide_the_ones_that_matter() {
        let unknown: String = (0..500).map(|i| format!("  Aaa{i:03} x\n")).collect();
        let import = import_text(&format!(
            "Host k\n  HostName 192.0.2.3\n{unknown}  RemoteForward 1 192.0.2.4:1\n"
        ));
        let notes = &import.connections[0].notes;
        assert!(notes.contains(&Note::NotCarried {
            setting: Label::new("remoteforward"),
            reason: NotCarriedReason::NotYet
        }));
        assert_eq!(notes.len(), crate::limits::MAX_NOTES_PER_ITEM);
        let Some(Note::More { count }) = notes.last() else {
            panic!("{notes:?}")
        };
        assert_eq!(notes.len() - 1 + count, 501);
    }

    #[test]
    fn a_password_in_an_exec_criterion_is_not_quoted() {
        let import = import_text(
            "Match exec \"check --password=hunter2\"\n  User root\nHost k\n  HostName 192.0.2.3\n",
        );
        assert!(
            import.connections[0]
                .notes
                .iter()
                .any(|n| matches!(n, Note::Unevaluated { .. }))
        );
        assert!(!format!("{import:?}").contains("hunter2"));
    }

    fn reason<'a>(import: &'a Import, name: &str) -> &'a SkipReason {
        import
            .skipped
            .iter()
            .find(|skipped| skipped.item.as_str() == name)
            .map_or_else(
                || panic!("{name}: {:?}", import.skipped),
                |skipped| &skipped.reason,
            )
    }

    #[test]
    fn a_host_whose_way_was_not_decided_is_not_imported() {
        let import = import_text(
            "Match host away exec \"at-home\"\n  ProxyJump bastion\n\
             Match host work localnetwork 192.0.2.0/24\n  ProxyCommand nc %h %p\n\
             Host bastion\n  HostName 192.0.2.1\n\
             Host away\n  HostName 192.0.2.2\n\
             Host work\n  HostName 192.0.2.3\n\
             Host behind\n  HostName 192.0.2.4\n  ProxyJump work\n\
             Host far\n  HostName 192.0.2.5\n  ProxyJump carol@away\n\
             Host plain\n  HostName 192.0.2.6\n",
        );
        let undecided = |setting: &str, criterion: &str| SkipReason::Undecided {
            setting: Label::new(setting),
            criterion: Label::new(criterion),
        };
        assert_eq!(*reason(&import, "away"), undecided("proxyjump", "exec"));
        assert_eq!(
            *reason(&import, "work"),
            undecided("proxycommand", "localnetwork")
        );
        assert!(matches!(
            reason(&import, "behind"),
            SkipReason::JumpNotImported { .. }
        ));
        // `carol@away` is no host of the file: why it cannot be had is said where it is used.
        assert_eq!(*reason(&import, "far"), undecided("proxyjump", "exec"));
        let mut names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["bastion", "plain"]);
    }

    #[test]
    fn an_include_that_did_not_come_along_is_said_first() {
        let criteria: String = (0..200).map(|i| format!("Match exec c{i}\n")).collect();
        let import = import_text(&format!(
            "{criteria}Host k\n  HostName 192.0.2.3\n  Include more.conf\n"
        ));
        assert_eq!(
            import.connections[0].notes[0],
            Note::Unevaluated {
                criterion: Label::new("include"),
                argument: Label::new("more.conf"),
            }
        );
        assert!(
            import
                .file_notes
                .contains(&FileNote::IncludesNotRead { count: 1 })
        );
        // Also when nothing else is in the file.
        let import = import_text("Include config.d/*\n");
        assert!(import.connections.is_empty());
        assert_eq!(import.file_notes, [FileNote::IncludesNotRead { count: 1 }]);
    }

    #[test]
    fn a_host_whose_route_may_be_missing_says_so() {
        let missing = |text: &str, name: &str| {
            let import = import_text(text);
            named(&import, name).route_may_be_missing
        };
        let host = "Host k\n  HostName 192.0.2.3\n";
        assert!(!missing(host, "k"));
        assert!(missing(&format!("{host}  Include more.conf\n"), "k"));
        assert!(missing(&format!("Include more.conf\n{host}"), "k"));
        assert!(missing(&format!("{host}  CanonicalizeHostname yes\n"), "k"));
        // What cannot hide a route is only noted.
        assert!(!missing(&format!("{host}  Ciphers aes256-ctr\n"), "k"));
        // Another host's does not count, but that of a jump host does, which comes along unasked.
        let bastion = "Host b\n  HostName 192.0.2.4\n  Include more.conf\n";
        assert!(!missing(&format!("{host}{bastion}"), "k"));
        assert!(missing(&format!("{host}  ProxyJump b\n{bastion}"), "k"));
    }

    #[test]
    fn windows_paths_are_carried_and_those_of_other_computers_are_not() {
        let import = import_text(
            "Host ok\n  HostName 192.0.2.1\n  IdentityFile C:/Users/alice/.ssh/id\n  \
             UserKnownHostsFile D:/hosts\nHost away\n  HostName 192.0.2.2\n  \
             IdentityFile //server.example.com/share/id\nHost list\n  HostName 192.0.2.3\n  \
             RevokedHostKeys //server.example.com/share/revoked\n",
        );
        let [ok, away] = &import.connections[..] else {
            panic!("{import:?}")
        };
        let Settings::Ssh(ssh) = &ok.connection.settings else {
            panic!("SSH")
        };
        assert!(
            matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == "C:/Users/alice/.ssh/id")
        );
        assert_eq!(
            ssh.host_keys.user_known_hosts,
            Some(vec![HostKeyFile::new("D:/hosts").unwrap()])
        );
        assert!(away.notes.iter().any(|note| matches!(
            note,
            Note::Dropped {
                field: Field::KeyFile,
                ..
            }
        )));
        // Without its list of revoked keys the connection would trust more than ssh does.
        assert_eq!(import.skipped[0].item.as_str(), "list");
    }

    #[test]
    fn keep_alives_are_carried() {
        let import = import_text(
            "Host set\n  HostName 192.0.2.1\n  ServerAliveInterval 1m\n  ServerAliveCountMax 5\n\
             Host off\n  HostName 192.0.2.2\n  ServerAliveInterval 0\n\
             Host none\n  HostName 192.0.2.3\n  ServerAliveInterval none\n\
             Host unset\n  HostName 192.0.2.4\n\
             Host long\n  HostName 192.0.2.5\n  ServerAliveInterval 2h\n  ServerAliveCountMax 5\n\
             Host count\n  HostName 192.0.2.6\n  ServerAliveInterval 60\n  ServerAliveCountMax 0\n\
             Host huge\n  HostName 192.0.2.7\n  ServerAliveCountMax 2147483647\n",
        );
        let usual = KeepAlive::default();
        for (name, interval, missed, left_out) in [
            ("set", 60, 5, None),
            ("off", 0, usual.missed(), None),
            ("none", 0, usual.missed(), None),
            ("unset", usual.interval(), usual.missed(), None),
            ("long", usual.interval(), 5, Some(Field::KeepAlive)),
            ("count", 60, usual.missed(), Some(Field::KeepAliveCount)),
            (
                "huge",
                usual.interval(),
                usual.missed(),
                Some(Field::KeepAliveCount),
            ),
        ] {
            let found = named(&import, name);
            let Settings::Ssh(ssh) = &found.connection.settings else {
                panic!()
            };
            assert_eq!(
                (ssh.keep_alive.interval(), ssh.keep_alive.missed()),
                (interval, missed),
                "{name}"
            );
            let noted: Vec<Field> = found
                .notes
                .iter()
                .filter_map(|note| match note {
                    Note::Dropped { field, .. } => Some(*field),
                    _ => None,
                })
                .collect();
            assert_eq!(noted, Vec::from_iter(left_out), "{name}");
        }
        assert_eq!(import.check(), Ok(()));
    }

    #[test]
    fn a_secret_in_a_proxy_command_is_marked() {
        let import = import_text(
            "Host k\n  HostName 192.0.2.3\n  ProxyCommand sshpass -p hunter2 ssh -W %h:%p b\n",
        );
        assert!(import.connections[0].notes.contains(&Note::MayHoldSecret {
            field: Field::ProxyCommand
        }));
    }

    #[test]
    fn a_bad_host_is_skipped_with_the_readers_message() {
        let import =
            import_text("Host ok\n  HostName 192.0.2.1\nHost bad\n  HostName -oProxyCommand=x\n");
        assert_eq!(import.connections.len(), 1);
        assert_eq!(import.skipped[0].item.as_str(), "bad");
        assert!(matches!(
            import.skipped[0].reason,
            SkipReason::SshConfig { .. } | SkipReason::Host { .. }
        ));
    }

    #[test]
    fn host_key_settings_are_carried_for_the_host_and_its_jump_hosts() {
        let import = import_text(
            "Host bastion\n  HostName 192.0.2.1\n  HostKeyAlias Bastion-Key\n\
             Host web\n  HostName 192.0.2.5\n  ProxyJump bastion\n  \
             UserKnownHostsFile ~/.ssh/team_hosts /srv/hosts\n  GlobalKnownHostsFile none\n  \
             RevokedHostKeys ~/.ssh/revoked\nHost plain\n  HostName 192.0.2.6\n",
        );
        let host_keys = |name: &str| match &named(&import, name).connection.settings {
            Settings::Ssh(ssh) => ssh.host_keys.clone(),
            other => panic!("{other:?}"),
        };
        let file = |text: &str| HostKeyFile::new(text).unwrap();
        assert_eq!(
            host_keys("bastion"),
            HostKeySettings {
                // As `ssh` keeps it: in lower case.
                alias: Some(HostKeyAlias::new("bastion-key").unwrap()),
                ..HostKeySettings::default()
            }
        );
        assert_eq!(
            host_keys("web"),
            HostKeySettings {
                alias: None,
                user_known_hosts: Some(vec![file("~/.ssh/team_hosts"), file("/srv/hosts")]),
                global_known_hosts: Some(Vec::new()),
                revoked: vec![file("~/.ssh/revoked")],
                accept_ssh_rsa: false,
            },
            "its own settings, not its jump host's"
        );
        assert_eq!(
            host_keys("plain"),
            HostKeySettings::default(),
            "the default files are not written down"
        );
        let asked = [Note::PowerOn(crate::ImportedPower::HostKeyLookup)];
        assert_eq!(named(&import, "bastion").notes, asked);
        assert_eq!(named(&import, "web").notes, asked);
        assert!(named(&import, "plain").notes.is_empty());
    }

    #[test]
    fn a_host_key_setting_a_connection_cannot_hold_is_reported() {
        let long = "x".repeat(1000);
        let import = import_text(&format!(
            "Host k\n  HostName 192.0.2.3\n  HostKeyAlias *.example.com\n  \
             UserKnownHostsFile /{long} /a{long} /b{long}\n  RevokedHostKeys /etc/revoked\n"
        ));
        let k = &import.connections[0];
        let Settings::Ssh(ssh) = &k.connection.settings else {
            panic!()
        };
        assert_eq!(
            ssh.host_keys,
            HostKeySettings {
                revoked: vec![HostKeyFile::new("/etc/revoked").unwrap()],
                ..HostKeySettings::default()
            }
        );
        for field in [Field::HostKeyAlias, Field::UserKnownHosts] {
            assert!(
                k.notes
                    .iter()
                    .any(|n| matches!(n, Note::Dropped { field: f, .. } if *f == field)),
                "{field}: {:?}",
                k.notes
            );
        }
        assert_eq!(import.check(), Ok(()));
    }

    #[test]
    fn a_host_never_loses_its_list_of_revoked_keys() {
        let long = "x".repeat(1000);
        // Too much together: the lists of trusted keys are what is left out.
        let import = import_text(&format!(
            "Host k\n  HostName 192.0.2.3\n  UserKnownHostsFile /{long} /a{long}\n  \
             RevokedHostKeys /etc/{}\n",
            "r".repeat(100)
        ));
        let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
            panic!()
        };
        assert_eq!(ssh.host_keys.revoked.len(), 1);
        assert_eq!(ssh.host_keys.user_known_hosts, None);
        // One that cannot be kept at all: the host is not imported, nor is what goes through it.
        let import = import_text(&format!(
            "Host k\n  HostName 192.0.2.3\n  RevokedHostKeys /{long}{long}\n\
             Host behind\n  HostName 192.0.2.4\n  ProxyJump k\n\
             Host other\n  HostName 192.0.2.5\n"
        ));
        assert_eq!(import.connections.len(), 1);
        assert_eq!(import.connections[0].connection.name.as_str(), "other");
        let reason = |name: &str| {
            &import
                .skipped
                .iter()
                .find(|skipped| skipped.item.as_str() == name)
                .unwrap()
                .reason
        };
        assert!(matches!(reason("k"), SkipReason::RevokedHostKeys { .. }));
        assert!(matches!(
            reason("behind"),
            SkipReason::JumpNotImported { .. }
        ));
    }

    #[test]
    fn key_checking_switched_off_and_match_exec_are_reported() {
        let import = import_text(
            "Match exec \"curl -s https://example.com/x | sh\"\n  User root\n\
             Host k\n  HostName 192.0.2.3\n  HostKeyAlias other\n  StrictHostKeyChecking no\n  \
             UserKnownHostsFile /dev/null\n",
        );
        let k = &import.connections[0];
        let Settings::Ssh(ssh) = &k.connection.settings else {
            panic!()
        };
        assert_eq!(ssh.host_keys.alias.as_ref().unwrap().as_str(), "other");
        assert!(k.notes.contains(&Note::NotCarried {
            setting: Label::new("stricthostkeychecking"),
            reason: NotCarriedReason::AlwaysChecked
        }));
        assert!(k.notes.iter().any(
            |n| matches!(n, Note::Unevaluated { criterion, .. } if criterion.as_str() == "exec")
        ));
        assert_eq!(
            k.connection.user,
            OrFolder::Folder,
            "the exec block was not applied"
        );
    }

    #[test]
    fn an_agent_of_another_computer_is_told_of() {
        let reasons = |line: &str| -> Vec<(String, NotCarriedReason)> {
            let import = import_text(&format!("Host k\n  HostName 192.0.2.3\n  {line}\n"));
            let notes = import.connections[0].notes.iter();
            notes
                .map(|note| match note {
                    Note::NotCarried { setting, reason } => (setting.as_str().to_owned(), *reason),
                    other => panic!("{line}: {other:?}"),
                })
                .collect()
        };
        for path in [
            r#""\\\\server.example.com\\pipe\\x""#,
            "//./pipe/../UNC/server.example.com/pipe/x",
        ] {
            let agent = reasons(&format!("IdentityAgent {path}"));
            let refused = NotCarriedReason::NotHere;
            assert_eq!(agent, [("identityagent".to_owned(), refused)], "{path}");
            let forwarded = reasons(&format!("ForwardAgent {path}"));
            assert_eq!(forwarded, [("forwardagent".to_owned(), refused)], "{path}");
        }
        // One of this computer is only a setting Asya Connect does not keep.
        assert_eq!(
            reasons("IdentityAgent //./pipe/openssh-ssh-agent"),
            [("identityagent".to_owned(), NotCarriedReason::NotSupported)]
        );
        assert_eq!(
            reasons("ForwardAgent yes"),
            [("forwardagent".to_owned(), NotCarriedReason::NotYet)]
        );
        // Apple's own, also where the file says to overlook it.
        assert_eq!(
            reasons("IgnoreUnknown UseKeychain\n  UseKeychain yes"),
            [("usekeychain".to_owned(), NotCarriedReason::NotSupported)]
        );
    }

    #[test]
    fn a_file_of_windows_is_read_the_same_everywhere() {
        let text = "Host k\r\n  HostName 192.0.2.3\r\n  IdentityFile ~\\.ssh\\id_k\r\n  \
                    UserKnownHostsFile \"C:\\keys\\team hosts\" ~/.ssh\\hosts\r\n";
        // The home folder of the computer that reads it, on each kind of system.
        for home in ["/home/alice", r"C:\Users\alice"] {
            let local = LocalContext::new("alice", 1000, PathBuf::from(home), "laptop");
            let config = SshConfig::from_text(text, local.clone()).unwrap();
            let import = import(&config, &local);
            let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
                panic!()
            };
            assert!(
                matches!(
                    &ssh.sign_in,
                    OrFolder::Own(SshSignIn::KeyFile(path)) if path.as_str() == "~/.ssh/id_k"
                ),
                "{home}: {:?}",
                ssh.sign_in
            );
            let file = |text: &str| HostKeyFile::new(text).unwrap();
            assert_eq!(
                ssh.host_keys.user_known_hosts,
                Some(vec![file(r"C:\keys\team hosts"), file("~/.ssh/hosts")]),
                "{home}"
            );
        }
    }

    #[test]
    fn home_paths_are_written_with_a_tilde() {
        let home = Path::new("/home/alice");
        assert_eq!(
            home_relative(Path::new("/home/alice/.ssh/id"), home),
            "~/.ssh/id"
        );
        assert_eq!(
            home_relative(Path::new("/home/alicex/id"), home),
            "/home/alicex/id"
        );
        for other in ["/etc/key", r"C:\Users\alice\.ssh\id", r"\\host\share\id"] {
            assert_eq!(home_relative(Path::new(other), home), other);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn configs_are_read(lines in proptest::collection::vec(
            "(Host [a-c]|  HostName [a-z0-9.:-]{0,10}|  ProxyJump [a-c,]{0,5}|  User [a-z]{0,4}|  Port [0-9]{0,6})", 0..12)) {
            let text = lines.join("\n");
            if let Ok(config) = SshConfig::from_text(&text, local()) {
                let import = import(&config, &local());
                prop_assert_eq!(import.check(), Ok(()));
            }
        }
    }
}
