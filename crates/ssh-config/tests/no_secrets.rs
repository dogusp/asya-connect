//! Nothing that is read from a configuration shows a secret in its `Debug` (the `credential-safety`
//! skill): people write passwords into proxy commands, and the value of a `${VAR}` may be one. Each
//! value below is found where it belongs and nowhere in what is printed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::path::Path;
use std::sync::Arc;

use asya_connect_ssh_config::{
    ConfigError, FileProvider, IdentityAgent, LocalContext, MemoryFiles, Power, Proxy, Query,
    SshConfig,
};

/// In every made-up secret.
const MARK: &str = "hunter2";

const CONFIG: &str = "\
Match exec \"check --password hunter2-exec\"
  Port 2
Host db
  HostName db.example.org
  User ${SECRET}
  ProxyJump gw
  IdentityFile /k/${SECRET}/key
  CertificateFile /k/${SECRET}/cert
  UserKnownHostsFile /k/${SECRET}/hosts
  GlobalKnownHostsFile /k/hunter2-global
  RevokedHostKeys /k/${SECRET}/revoked
  IdentityAgent /k/${SECRET}/agent
  SetEnv TOKEN=hunter2-variable
  RemoteCommand deploy --token hunter2-remote
Host gw
  HostName gw.example.org
  ProxyCommand sshpass -p hunter2-proxy nc %h %p
";

fn local() -> LocalContext {
    LocalContext::new("alice", 1000, "/h", "desk.example.org")
        .with_variable("SECRET", "hunter2-value")
        .with_variable("BROKEN", "hunter2;value")
}

/// The user's own configuration, in which `${VAR}` has a value.
fn own(text: &str) -> SshConfig {
    let files = MemoryFiles::new().with_file("/h/.ssh/config", text, 1000, 0o600);
    asya_connect_ssh_config::fuzzing::load_from(
        Arc::new(files),
        Path::new("/h/.ssh/config"),
        local(),
    )
    .unwrap()
}

fn is_clean(what: &str, shown: &str) {
    assert!(!shown.contains(MARK), "{what}: {shown}");
}

#[test]
fn a_resolved_host_prints_no_command_and_no_expanded_value() {
    let config = own(CONFIG);
    let host = config.resolve(&Query::new("db")).unwrap();

    // They are all there.
    assert_eq!(host.user, "hunter2-value");
    assert!(host.identity_files[0].to_string_lossy().contains(MARK));
    assert!(
        matches!(&host.identity_agent, Some(IdentityAgent::At(at)) if at.as_str().contains(MARK))
    );
    assert!(host.remote_command.as_deref().unwrap().contains(MARK));
    assert!(host.set_env.iter().any(|(_, value)| value.contains(MARK)));
    assert!(
        host.unevaluated
            .iter()
            .any(|item| item.argument.contains(MARK))
    );
    assert!(
        host.expansions
            .iter()
            .any(|item| item.result.contains(MARK))
    );
    let gate = &host.jump()[0];
    assert!(matches!(&gate.proxy, Proxy::Command(command) if command.contains(MARK)));

    for (what, shown) in [
        ("the host", format!("{host:?}")),
        ("the host, on several lines", format!("{host:#?}")),
        ("its jump host", format!("{gate:?}")),
        ("its way", format!("{:?}", host.proxy)),
        ("the command", format!("{:?}", gate.proxy)),
        ("its powers", format!("{:?}", host.powers())),
        ("its expansions", format!("{:?}", host.expansions)),
        ("what was not evaluated", format!("{:?}", host.unevaluated)),
        ("its variables", format!("{:?}", host.set_env)),
        ("the configuration", format!("{config:?}")),
        ("this computer", format!("{:?}", local())),
    ] {
        is_clean(what, &shown);
    }

    // What is printed still says which connection and which powers it is about.
    let shown = format!("{host:?}");
    for part in [
        "db.example.org",
        "gw.example.org",
        "TOKEN",
        "ProxyCommand",
        "MatchExec",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
}

#[test]
fn each_power_is_named_in_its_debug() {
    let host = own(CONFIG).resolve(&Query::new("db")).unwrap();
    for power in host.powers() {
        let name = match power {
            Power::ProxyCommand(_) => "ProxyCommand(",
            Power::MatchExec(_) => "MatchExec(",
            Power::IdentityFile(_) => "IdentityFile(",
            Power::CertificateFile(_) => "CertificateFile(",
            Power::UserKnownHostsFile(_) => "UserKnownHostsFile { files: 1",
            Power::GlobalKnownHostsFile(_) => "GlobalKnownHostsFile { files: 1",
            Power::RevokedHostKeys(_) => "RevokedHostKeys { files: 1",
            Power::IdentityAgent(_) => "IdentityAgent(",
            Power::Expansion(_) => "Expansion { keyword: ",
            other => panic!("not in this configuration: {other:?}"),
        };
        assert!(format!("{power:?}").starts_with(name), "{power:?}");
    }
}

#[test]
fn an_error_quotes_what_is_written_and_not_what_it_became() {
    let error = own("Host db\n  User ${BROKEN}\n")
        .resolve(&Query::new("db"))
        .unwrap_err();
    assert!(
        matches!(&error, ConfigError::BadUser(Some(user)) if user == "${BROKEN}"),
        "{error:?}"
    );
    is_clean("the error", &format!("{error} {error:?}"));
}

#[test]
fn files_in_memory_print_none_of_their_bytes() {
    let files = MemoryFiles::new().with_file("/h/.ssh/config", CONFIG, 1000, 0o600);
    let data = files.read(Path::new("/h/.ssh/config")).unwrap().unwrap();
    // As text, and as the numbers a list of bytes is printed as.
    let numbers = format!("{:?}", MARK.as_bytes());
    let numbers = numbers.trim_matches(['[', ']']);
    for shown in [format!("{files:?}"), format!("{data:?}")] {
        is_clean("the files", &shown);
        assert!(!shown.contains(numbers), "{shown}");
        assert!(
            shown.contains(&format!("{} bytes", CONFIG.len())),
            "{shown}"
        );
    }
}
