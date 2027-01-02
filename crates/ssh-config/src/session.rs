//! What a configuration asks for once `ssh` is signed in (forwardings, environment, a command), read
//! as `readconf.c` reads it, and what of a configuration is not followed when a connection is made
//! straight from it ([`NotUsed`], docs/SSH.md section 7.6).
//!
//! Only TCP is forwarded: a forwarding to or from a socket path is read and not followed. Neither is
//! one whose values a tunnel cannot hold, or that `ssh` itself would refuse to read: the line stops
//! nothing here, and is told of.

use asya_connect_model::{Endpoint, Forward, Host, MAX_TUNNELS, Port};

use crate::files::FileProvider;
use crate::keywords::a2port;
use crate::pattern::{Budget, match_pattern};
use crate::reader::Options;
use crate::{ConfigError, NOT_CARRIED, RefusedAgent};

/// The most `SetEnv` variables carried.
pub const MAX_ENVIRONMENT: usize = 16;
/// The longest name of one, in bytes.
pub const MAX_VARIABLE_NAME: usize = 64;
/// The longest value of one, in bytes.
pub const MAX_VARIABLE_VALUE: usize = 1024;
/// How many words of a `SetEnv` line are looked at.
pub(crate) const MAX_SET_ENV_WORDS: usize = 64;
/// How many `SendEnv` patterns of a host are looked at.
pub(crate) const MAX_SEND_ENV: usize = 256;
/// How many forwardings that are not followed are told of one by one.
pub(crate) const MAX_LEFT_FORWARDINGS: usize = 32;

/// A `LocalForward`, `RemoteForward` or `DynamicForward` between ports. It starts with the session.
///
/// Where the line names no address to listen on it is `localhost`, whatever `GatewayPorts` says; for
/// every address (`*`, or nothing before the `:`) it is `::`, as in a saved tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarding {
    /// Where it listens: here, or on the server for a remote one.
    pub listen: Endpoint,
    /// What it is, with its target.
    pub forward: Forward,
}

/// A forwarding line as it was written, and what it is, if it can be followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ForwardLine {
    /// Its words, as an error quotes them.
    pub(crate) written: String,
    pub(crate) forwarding: Option<Forwarding>,
}

impl ForwardLine {
    /// `parse_forward`: `first` is the listening side, or the whole for a SOCKS proxy; `target` the
    /// second word.
    pub(crate) fn read(
        first: &str,
        target: Option<&str>,
        remote: bool,
        files: &dyn FileProvider,
    ) -> Self {
        let whole = match target {
            Some(target) => format!("{first}:{target}"),
            None => first.to_owned(),
        };
        let written = match target {
            Some(target) => crate::excerpt(&format!("{first} {target}")),
            None => crate::excerpt(first),
        };
        // `RemoteForward` with a port alone is a SOCKS proxy on the server: no tunnel here is one.
        let forwarding = match (target, remote) {
            (None, true) => None,
            (None, false) => socks(&whole, files),
            (Some(_), _) => to_target(&whole, remote, files),
        };
        Self {
            written,
            forwarding,
        }
    }
}

fn socks(text: &str, files: &dyn FileProvider) -> Option<Forwarding> {
    let fields = fields(text)?;
    let listen = match fields.as_slice() {
        [port] => listen(None, port, files)?,
        [host, port] => listen(Some(host.as_str()), port, files)?,
        _ => return None,
    };
    Some(Forwarding {
        listen,
        forward: Forward::Socks,
    })
}

fn to_target(text: &str, remote: bool, files: &dyn FileProvider) -> Option<Forwarding> {
    let fields = fields(text)?;
    let (on, at, host, port) = match fields.as_slice() {
        [at, host, port] => (None, at, host, port),
        [on, at, host, port] => (Some(on.as_str()), at, host, port),
        _ => return None,
    };
    let to = Endpoint {
        host: Host::parse(host).ok()?,
        port: port_of(port, files)?,
    };
    Some(Forwarding {
        listen: listen(on, at, files)?,
        forward: if remote {
            Forward::Remote { to }
        } else {
            Forward::Local { to }
        },
    })
}

fn listen(host: Option<&str>, port: &str, files: &dyn FileProvider) -> Option<Endpoint> {
    let host = match host {
        None => "localhost",
        Some("" | "*") => "::",
        Some(host) => host,
    };
    Some(Endpoint {
        host: Host::parse(host).ok()?,
        port: port_of(port, files)?,
    })
}

/// A port a tunnel can have: not 0, which lets the server choose one.
fn port_of(text: &str, files: &dyn FileProvider) -> Option<Port> {
    a2port(text, files).and_then(|port| Port::new(port).ok())
}

/// `parse_fwd_field`, up to four times: the parts between the `:`. `None` when one is a path, or the
/// text is none `ssh` reads.
fn fields(text: &str) -> Option<Vec<String>> {
    let mut rest = text.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let mut fields = Vec::new();
    while !rest.is_empty() {
        if fields.len() == 4 {
            return None;
        }
        let (field, after) = field(rest)?;
        fields.push(field);
        rest = after;
    }
    Some(fields)
}

/// The first part, and what comes after its `:`.
fn field(text: &str) -> Option<(String, &str)> {
    if let Some(inside) = text.strip_prefix('[') {
        // Between brackets everything is itself: an IPv6 address.
        let (field, after) = inside.split_once(']')?;
        let after = match after.strip_prefix(':') {
            Some(after) => after,
            None if after.is_empty() => after,
            None => return None,
        };
        return (!field.contains('/')).then(|| (field.to_owned(), after));
    }
    let mut field = String::new();
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => field.push(chars.next()?.1),
            '/' => return None,
            ':' => return Some((field, &text[at + 1..])),
            c => field.push(c),
        }
    }
    Some((field, ""))
}

/// A setting of the configuration that is not followed when a connection is made from it. For the log
/// and the connecting card; it changes nothing by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotUsed {
    /// The setting, in lower case, under OpenSSH's main name.
    pub keyword: String,
    /// Which one, where a host can have several: the forwarding as it is written, the name of the
    /// variable (never its value), the agent's path. It is the configuration's text, to be shown as
    /// plain text only.
    pub which: Option<String>,
}

/// What the end of a way does with its session. No `Debug`: the variables have their values here.
#[derive(Default)]
pub(crate) struct Session {
    pub(crate) set_env: Vec<(String, String)>,
    pub(crate) send_env: Vec<String>,
    pub(crate) forward_agent: bool,
    pub(crate) forward_x11: bool,
    pub(crate) forwardings: Vec<Forwarding>,
}

/// The settings that say what is asked for after the sign-in: `ssh -W`, which a jump host is reached
/// with, asks for none of it.
const OF_THE_SESSION: &[&str] = &[
    "escapechar",
    "exitonforwardfailure",
    "forkafterauthentication",
    "forwardx11timeout",
    "forwardx11trusted",
    "gatewayports",
    "localcommand",
    "permitlocalcommand",
    "permitremoteopen",
    "requesttty",
    "sessiontype",
    "stdinnull",
    "streamlocalbindmask",
    "streamlocalbindunlink",
    "xauthlocation",
];

/// The settings of [`NOT_CARRIED`] that are followed here, or told of one by one.
const FOLLOWED: &[&str] = &[
    "clearallforwardings",
    "dynamicforward",
    "forwardagent",
    "forwardx11",
    "identitiesonly",
    "identityagent",
    "localforward",
    "remotecommand",
    "remoteforward",
    "sendenv",
    "setenv",
];

/// The values that say what is done here anyway, so that nobody is told of a setting that changes
/// nothing.
const AS_HERE: &[(&str, &[&str])] = &[
    ("batchmode", &["no", "false"]),
    ("canonicalizehostname", &["no", "false"]),
    ("checkhostip", &["no", "false"]),
    ("compression", &["no"]),
    ("controlmaster", &["no", "false"]),
    ("controlpath", &["none"]),
    ("enablesshkeysign", &["no", "false"]),
    ("exitonforwardfailure", &["no", "false"]),
    ("forkafterauthentication", &["no", "false"]),
    ("forwardx11trusted", &["no", "false"]),
    ("gatewayports", &["no", "false"]),
    ("gssapiauthentication", &["no", "false"]),
    ("gssapidelegatecredentials", &["no", "false"]),
    ("hostbasedauthentication", &["no", "false"]),
    ("kbdinteractiveauthentication", &["yes", "true"]),
    ("knownhostscommand", &["none"]),
    ("localcommand", &["none"]),
    ("nohostauthenticationforlocalhost", &["no", "false"]),
    ("passwordauthentication", &["yes", "true"]),
    ("permitlocalcommand", &["no", "false"]),
    ("pkcs11provider", &["none"]),
    ("proxyusefdpass", &["no", "false"]),
    ("pubkeyauthentication", &["yes", "true"]),
    ("requesttty", &["yes", "true", "force", "auto"]),
    ("sessiontype", &["default"]),
    ("stdinnull", &["no", "false"]),
    ("tcpkeepalive", &["yes", "true"]),
    ("tunnel", &["no", "false"]),
    ("verifyhostkeydns", &["no", "false"]),
    ("visualhostkey", &["no", "false"]),
];

/// Whether a flag is set and on.
pub(crate) fn is_on(options: &Options, keyword: &str) -> bool {
    matches!(options.text(keyword), Some("yes" | "true"))
}

/// What is asked for after the sign-in, and everything that is not followed. `end` says that this is
/// the host itself and not one on the way to it.
///
/// # Errors
/// [`ConfigError::TooComplex`] when the patterns of `SendEnv` take more steps than are left.
pub(crate) fn read(
    options: &Options,
    refused_agents: &[RefusedAgent],
    end: bool,
    budget: &mut Budget,
) -> Result<(Session, Vec<NotUsed>), ConfigError> {
    let mut session = Session::default();
    let mut not_used: Vec<NotUsed> = Vec::new();
    let mut tell = |keyword: &str, which: Option<String>| {
        let item = NotUsed {
            keyword: keyword.to_owned(),
            which,
        };
        if !not_used.contains(&item) {
            not_used.push(item);
        }
    };
    if end {
        session.forward_x11 = is_on(options, "forwardx11");
        // A path or a variable names another agent than the user's own.
        session.forward_agent = options.forwards_agent == Some(true);
        if let (true, Some(path)) = (session.forward_agent, &options.forward_agent) {
            session.forward_agent = false;
            tell("forwardagent", Some(crate::excerpt(path)));
        }
        if !is_on(options, "clearallforwardings") {
            session.forwardings.clone_from(&options.forwardings);
            for (keyword, written) in &options.left_forwardings {
                tell(keyword, Some(written.clone()));
            }
        }
        for word in options.set_env.iter().flatten() {
            let Some((name, value)) = word.split_once('=') else {
                continue;
            };
            if session.set_env.iter().any(|(known, _)| known == name) {
                continue;
            }
            let fits = (1..=MAX_VARIABLE_NAME).contains(&name.len())
                && value.len() <= MAX_VARIABLE_VALUE
                && session.set_env.len() < MAX_ENVIRONMENT;
            if fits {
                session.set_env.push((name.to_owned(), value.to_owned()));
            } else {
                tell("setenv", Some(crate::excerpt(name)));
            }
        }
        session.send_env = patterns(&options.send_env, budget)?;
        for pattern in &session.send_env {
            if pattern != "LANG" && !pattern.starts_with("LC_") {
                tell("sendenv", Some(crate::excerpt(pattern)));
            }
        }
        if options.text("remotecommand").is_some() && !runs_a_command(options) {
            tell("remotecommand", None);
        }
    }
    for agent in refused_agents {
        if agent.keyword == "identityagent" {
            tell(agent.keyword, Some(crate::excerpt(&agent.written)));
        }
    }
    let canonicalizes = options
        .canonicalize_host_name
        .as_deref()
        .is_some_and(|value| !matches!(value, "no" | "false"));
    for &keyword in &options.set {
        let as_here = AS_HERE.iter().any(|(known, values)| {
            *known == keyword && options.text(keyword).is_some_and(|v| values.contains(&v))
        });
        let idle = (!end && OF_THE_SESSION.contains(&keyword))
            || (!session.forward_x11
                && matches!(
                    keyword,
                    "forwardx11trusted" | "forwardx11timeout" | "xauthlocation"
                ))
            || (!canonicalizes && keyword.starts_with("canonical"));
        if NOT_CARRIED.contains(&keyword) && !FOLLOWED.contains(&keyword) && !as_here && !idle {
            tell(keyword, None);
        }
    }
    for (keyword, is_set) in [
        ("hostkeyalgorithms", options.host_key_algorithms.is_some()),
        (
            "casignaturealgorithms",
            options.ca_signature_algorithms.is_some(),
        ),
        (
            "stricthostkeychecking",
            options
                .strict_host_key_checking
                .as_deref()
                .is_some_and(|value| value != "ask"),
        ),
    ] {
        if is_set {
            tell(keyword, None);
        }
    }
    for keyword in &options.unknown {
        tell(keyword, None);
    }
    Ok((session, not_used))
}

/// Whether `RemoteCommand` is a command: with `SessionType subsystem` it is a subsystem's name, and
/// with `none` nothing runs.
pub(crate) fn runs_a_command(options: &Options) -> bool {
    matches!(options.session_type.as_deref(), None | Some("default"))
}

/// The `SendEnv` patterns that hold: one that begins with `-` takes back those before it that it
/// matches (`rm_env`).
fn patterns(written: &[String], budget: &mut Budget) -> Result<Vec<String>, ConfigError> {
    let mut kept: Vec<String> = Vec::new();
    for pattern in written {
        let Some(removed) = pattern.strip_prefix('-') else {
            if !kept.contains(pattern) {
                kept.push(pattern.clone());
            }
            continue;
        };
        let mut left = Vec::with_capacity(kept.len());
        for known in kept {
            let gone = match_pattern(known.as_bytes(), removed.as_bytes(), budget)
                .map_err(|_| ConfigError::TooComplex)?;
            if !gone {
                left.push(known);
            }
        }
        kept = left;
    }
    Ok(kept)
}

/// Whether the variable `name` is sent for these patterns: only the language is, whatever they name.
pub(crate) fn sends(patterns: &[String], name: &str) -> bool {
    if name != "LANG" && !name.starts_with("LC_") {
        return false;
    }
    let mut budget = Budget::new();
    patterns.iter().any(|pattern| {
        // One that takes too long is not followed.
        match_pattern(name.as_bytes(), pattern.as_bytes(), &mut budget).unwrap_or(false)
    })
}

/// Keeps what a forwarding line says, as `add_local_forward` does: once, and no more than a session
/// of ours opens.
pub(crate) fn keep(options: &mut Options, keyword: &'static str, line: &ForwardLine) {
    match &line.forwarding {
        Some(forwarding) if options.forwardings.contains(forwarding) => {}
        Some(forwarding) if options.forwardings.len() < MAX_TUNNELS => {
            options.forwardings.push(forwarding.clone());
        }
        _ => {
            let left = (keyword, line.written.clone());
            if options.left_forwardings.len() < MAX_LEFT_FORWARDINGS
                && !options.left_forwardings.contains(&left)
            {
                options.left_forwardings.push(left);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::*;
    use crate::{LocalContext, MemoryFiles, Power, Proxy, Query, ResolvedHost, SshConfig};

    fn local() -> LocalContext {
        LocalContext::new("alice", 1000, "/h", "desk.example.org")
    }

    /// The host `a` of the user's own configuration.
    fn own(text: &str) -> ResolvedHost {
        try_own(text).unwrap()
    }

    fn try_own(text: &str) -> Result<ResolvedHost, ConfigError> {
        let files = MemoryFiles::new().with_file("/h/.ssh/config", text, 1000, 0o600);
        SshConfig::load_from(Arc::new(files), Path::new("/h/.ssh/config"), local())?
            .resolve(&Query::new("a"))
    }

    fn told(host: &ResolvedHost) -> Vec<(&str, Option<&str>)> {
        let all = host.not_used.iter();
        all.map(|item| (item.keyword.as_str(), item.which.as_deref()))
            .collect()
    }

    fn endpoint(host: &str, port: u16) -> Endpoint {
        Endpoint {
            host: Host::parse(host).unwrap(),
            port: Port::new(port).unwrap(),
        }
    }

    #[test]
    fn forwardings_are_read_as_ssh_reads_them() {
        let to = |host: &str, port: u16| Forward::Local {
            to: endpoint(host, port),
        };
        for (line, listen, forward) in [
            (
                "LocalForward 8080 web.example.org:80",
                endpoint("localhost", 8080),
                to("web.example.org", 80),
            ),
            (
                "LocalForward 192.0.2.1:8080 [2001:db8::1]:80",
                endpoint("192.0.2.1", 8080),
                to("2001:db8::1", 80),
            ),
            (
                "LocalForward [::1]:8080 localhost:80",
                endpoint("::1", 8080),
                to("localhost", 80),
            ),
            (
                "LocalForward *:8080 localhost:80",
                endpoint("::", 8080),
                to("localhost", 80),
            ),
            (
                "LocalForward :8080 localhost:80",
                endpoint("::", 8080),
                to("localhost", 80),
            ),
            (
                "RemoteForward 9000 localhost:90",
                endpoint("localhost", 9000),
                Forward::Remote {
                    to: endpoint("localhost", 90),
                },
            ),
            (
                "DynamicForward 1080",
                endpoint("localhost", 1080),
                Forward::Socks,
            ),
            (
                "DynamicForward 127.0.0.1:1080",
                endpoint("127.0.0.1", 1080),
                Forward::Socks,
            ),
        ] {
            let host = own(&format!("{line}\n{line}\n"));
            let expected = Forwarding { listen, forward };
            assert_eq!(host.forwardings, [expected.clone()], "{line}");
            assert!(host.not_used.is_empty(), "{line}: {:?}", host.not_used);
            assert!(host.powers().contains(&&Power::Forwarding(expected)));
        }
    }

    #[test]
    fn a_forwarding_that_is_no_tunnel_is_told_of() {
        for (keyword, line) in [
            ("localforward", "/run/a.sock /run/b.sock"),
            ("localforward", "8080 /run/b.sock"),
            ("localforward", "/run/a.sock localhost:80"),
            ("localforward", "0 localhost:80"),
            ("localforward", "8080 localhost"),
            ("localforward", "8080 a:b:c:80"),
            ("localforward", "[::1 localhost:80"),
            ("localforward", "8080 bad_ho$t:80"),
            ("remoteforward", "0 localhost:80"),
            // A SOCKS proxy on the server.
            ("remoteforward", "1080"),
            ("dynamicforward", "a:b:1080"),
        ] {
            let host = own(&format!("{keyword} {line}\n"));
            assert!(host.forwardings.is_empty(), "{line}");
            assert_eq!(told(&host), [(keyword, Some(line))], "{line}");
            assert!(host.powers().is_empty(), "{line}");
        }
        assert_eq!(field(r"a\:b:c"), Some(("a:b".to_owned(), "c")));
        assert_eq!(field(r"a\"), None);
    }

    #[test]
    fn no_more_forwardings_than_a_session_opens() {
        let text: String = (1..=MAX_TUNNELS + 2)
            .map(|port| format!("DynamicForward {port}\n"))
            .collect();
        let host = own(&text);
        assert_eq!(host.forwardings.len(), MAX_TUNNELS);
        assert_eq!(
            told(&host),
            [
                ("dynamicforward", Some("33")),
                ("dynamicforward", Some("34"))
            ]
        );
        let host = own("ClearAllForwardings yes\nDynamicForward 1080\nLocalForward 1 /a\n");
        assert!(host.forwardings.is_empty() && host.not_used.is_empty());
    }

    #[test]
    fn the_environment_is_the_first_line_s_and_the_language() {
        let host = own("SetEnv A=b A=c D=\"x y=z\"\nSetEnv E=f\nSendEnv LANG LC_*\n");
        let pairs: Vec<_> = host.set_env.iter().collect();
        assert_eq!(pairs, [("A", "b"), ("D", "x y=z")]);
        assert!(host.sends("LANG") && host.sends("LC_TIME"));
        assert!(!host.sends("HOME") && !host.sends("LANGUAGE"));
        assert!(host.not_used.is_empty());

        // `*` names the language too, and nothing else is sent for it.
        let host = own("SendEnv * TOKEN\n");
        assert!(host.sends("LANG") && !host.sends("TOKEN"));
        assert_eq!(
            told(&host),
            [("sendenv", Some("*")), ("sendenv", Some("TOKEN"))]
        );
        // What was named is taken back.
        let host = own("SendEnv LANG LC_* TOKEN\nSendEnv -LC_* -TOK*\n");
        assert!(host.sends("LANG") && !host.sends("LC_TIME"));
        assert!(host.not_used.is_empty());
        assert!(!own("Port 22\n").sends("LANG"));
    }

    #[test]
    fn a_variable_that_does_not_fit_is_named_without_its_value() {
        let many: Vec<String> = (0..=MAX_ENVIRONMENT)
            .map(|index| format!("V{index}=hunter2"))
            .collect();
        let host = own(&format!("SetEnv {}\n", many.join(" ")));
        assert_eq!(host.set_env.iter().len(), MAX_ENVIRONMENT);
        let shown = format!("{host:?}");
        assert!(
            shown.contains("V0") && !shown.contains("hunter2"),
            "{shown}"
        );
        assert_eq!(told(&host), [("setenv", Some("V16"))]);
        let long = "x".repeat(MAX_VARIABLE_VALUE + 1);
        let host = own(&format!("SetEnv A={long} =b\n"));
        assert!(host.set_env.is_empty());
        assert_eq!(told(&host), [("setenv", Some("A")), ("setenv", Some(""))]);
    }

    #[test]
    fn a_remote_command_has_its_tokens_replaced() {
        let host = own("HostName b.example.org\nUser ops\nRemoteCommand tmux new -s %n-%h-%r\n");
        assert_eq!(
            host.remote_command.as_deref(),
            Some("tmux new -s a-b.example.org-ops")
        );
        assert!(host.not_used.is_empty());
        assert_eq!(
            own("RemoteCommand none\nRemoteCommand x\n").remote_command,
            None
        );
        let host = own("RemoteCommand sftp\nSessionType subsystem\n");
        assert_eq!(host.remote_command, None);
        assert_eq!(
            told(&host),
            [("remotecommand", None), ("sessiontype", None)]
        );
        // `ssh` stops too, and what somebody else wrote is only left without it.
        let wrong = "RemoteCommand x %z\n";
        assert!(matches!(try_own(wrong), Err(ConfigError::Expansion { .. })));
        let imported = SshConfig::from_text(wrong, local()).unwrap();
        let host = imported.resolve(&Query::new("a")).unwrap();
        assert_eq!(host.remote_command, None);
        assert!(host.unsupported.iter().any(|k| k == "remotecommand"));
    }

    #[test]
    fn the_agent_and_windows_are_forwarded_as_the_first_line_says() {
        let host = own("ForwardAgent yes\nForwardX11 yes\nForwardX11Trusted yes\n");
        assert!(host.forward_agent && host.forward_x11);
        assert_eq!(host.powers(), [&Power::ForwardAgent, &Power::ForwardX11]);
        // Full access is given in a saved connection only.
        assert_eq!(told(&host), [("forwardx11trusted", None)]);

        let host = own("ForwardAgent no\nForwardAgent yes\nForwardX11 no\nForwardX11Trusted yes\n");
        assert!(!host.forward_agent && !host.forward_x11);
        assert!(host.powers().is_empty() && host.not_used.is_empty());

        // Another agent than the user's own.
        for path in ["/run/agent", "$OTHER"] {
            let host = own(&format!("ForwardAgent {path}\n"));
            assert!(!host.forward_agent, "{path}");
            assert_eq!(told(&host), [("forwardagent", Some(path))]);
        }
        // `no` came first: the path is not used by `ssh` either.
        assert!(
            own("ForwardAgent no\nForwardAgent /a\n")
                .not_used
                .is_empty()
        );
    }

    #[test]
    fn identities_only_is_carried() {
        assert!(own("IdentitiesOnly yes\nIdentitiesOnly no\n").identities_only);
        assert!(!own("IdentitiesOnly no\n").identities_only);
        assert!(own("IdentitiesOnly yes\n").not_used.is_empty());
    }

    #[test]
    fn what_changes_nothing_here_is_not_told_of() {
        let host = own(
            "GSSAPIAuthentication no\nCompression no\nRequestTTY force\nControlMaster no\n\
             CanonicalDomains example.org\nPasswordAuthentication yes\nStrictHostKeyChecking ask\n",
        );
        assert!(host.not_used.is_empty(), "{:?}", host.not_used);
        let host = own(
            "GSSAPIAuthentication yes\nCompression yes\nRequestTTY no\nUpdateHostKeys no\n\
             PubkeyAuthentication no\nStrictHostKeyChecking no\nHostKeyAlgorithms +ssh-rsa\n\
             UseKeychain yes\nNobodyKnows x\n",
        );
        let keywords: Vec<&str> = told(&host).iter().map(|(keyword, _)| *keyword).collect();
        assert_eq!(
            keywords,
            [
                "compression",
                "gssapiauthentication",
                "pubkeyauthentication",
                "requesttty",
                "updatehostkeys",
                "hostkeyalgorithms",
                "stricthostkeychecking",
                "nobodyknows",
                "usekeychain"
            ]
        );
    }

    /// `ssh -W` is what reaches through a jump host: no session, and so none of what one asks for.
    #[test]
    fn a_jump_host_has_no_session() {
        let host = own(
            "Host a\n  ProxyJump b\nHost *\n  ForwardAgent yes\n  ForwardX11 yes\n  \
             LocalForward 8080 localhost:80\n  SetEnv A=b\n  SendEnv LANG\n  \
             RemoteCommand x\n  IdentitiesOnly yes\n  RequestTTY no\n  SessionType none\n  \
             Compression yes\n",
        );
        let Proxy::Jump(hops) = &host.proxy else {
            panic!("there is a jump host");
        };
        let hop = &hops[0];
        assert!(!hop.forward_agent && !hop.forward_x11 && hop.forwardings.is_empty());
        assert!(hop.set_env.is_empty() && !hop.sends("LANG") && hop.identities_only);
        assert!(hop.powers().is_empty());
        assert_eq!(told(hop), [("compression", None)]);
        assert!(host.forward_agent && !host.forwardings.is_empty());
    }

    #[test]
    fn the_tables_name_keywords_that_are_not_carried() {
        let as_here = AS_HERE.iter().map(|(keyword, _)| keyword);
        for keyword in OF_THE_SESSION.iter().chain(FOLLOWED).chain(as_here) {
            assert!(NOT_CARRIED.contains(keyword), "{keyword}");
        }
    }

    proptest! {
        #[test]
        fn any_forwarding_line_is_read_without_a_panic(
            first in "[ -~\u{e9}]{0,40}",
            target in proptest::option::of("[ -~\u{e9}]{0,40}"),
            remote in any::<bool>(),
        ) {
            let files = MemoryFiles::new();
            let line = ForwardLine::read(&first, target.as_deref(), remote, &files);
            if let Some(Forwarding { forward: Forward::Socks, .. }) = &line.forwarding {
                prop_assert!(target.is_none() && !remote);
            }
        }

        #[test]
        fn a_forwarding_between_two_ports_is_read_back(
            listen in 1..=u16::MAX,
            port in 1..=u16::MAX,
            remote in any::<bool>(),
        ) {
            let line = ForwardLine::read(
                &format!("[::1]:{listen}"),
                Some(&format!("192.0.2.7:{port}")),
                remote,
                &MemoryFiles::new(),
            );
            let to = endpoint("192.0.2.7", port);
            let forward = if remote { Forward::Remote { to } } else { Forward::Local { to } };
            prop_assert_eq!(
                line.forwarding,
                Some(Forwarding { listen: endpoint("::1", listen), forward })
            );
        }
    }
}
