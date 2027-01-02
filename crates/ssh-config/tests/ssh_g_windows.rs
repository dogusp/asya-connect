//! What is different on Windows, compared with `ssh -G` of the OpenSSH that comes with it: how paths
//! are written, who the user is, where the system's files are, and who may have written a file. The
//! rest is the same on every system, and `ssh_g.rs` compares it with OpenSSH 10; Windows' own is
//! older. It must be installed; the tests fail if it is not, rather than skipping.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use asya_connect_ssh_config::{ConfigError, LocalContext, Query, ResolvedHost, SshConfig};

/// Windows' own `ssh`, and not one of Git's, which is a Unix program.
fn ssh(config: &Path, host: &str) -> Output {
    let program =
        PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\OpenSSH\ssh.exe");
    Command::new(&program)
        .arg("-F")
        .arg(config)
        .args(["-G", host])
        // `~` in an `Include` follows it, in both.
        .env_remove("HOME")
        .output()
        .unwrap_or_else(|error| panic!("{program:?} must be there for these tests: {error}"))
}

/// What `ssh -G` prints, keyword to value.
fn theirs(config: &Path, host: &str) -> BTreeMap<String, String> {
    let output = ssh(config, host);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn local() -> LocalContext {
    let local = LocalContext::from_system().unwrap();
    let home = local.home().to_path_buf();
    local.with_include_home(home)
}

fn ours(config: &Path, host: &str) -> ResolvedHost {
    SshConfig::load(config, local())
        .unwrap()
        .resolve(&Query::new(host))
        .unwrap()
}

/// Paths one after the other, written in one way: `ssh` mixes the separators, and keeps
/// `__PROGRAMDATA__` until it opens a file.
fn same(paths: &str) -> String {
    let program_data = std::env::var("ProgramData").unwrap();
    paths
        .replace("__PROGRAMDATA__", &program_data)
        .replace('\\', "/")
        .to_lowercase()
}

fn joined(paths: &[PathBuf]) -> String {
    let paths: Vec<&str> = paths.iter().map(|path| path.to_str().unwrap()).collect();
    same(&paths.join(" "))
}

fn write(path: &Path, text: &str) -> PathBuf {
    fs::write(path, text).unwrap();
    path.to_path_buf()
}

#[test]
fn the_user_and_the_systems_files_are_those_of_ssh() {
    let dir = tempfile::tempdir().unwrap();
    let config = write(
        &dir.path().join("config"),
        "UserKnownHostsFile ~/a_%u_%i ~\\b %d\\c_%l_%L\r\n",
    );
    let (ours, theirs) = (ours(&config, "a"), theirs(&config, "a"));
    assert_eq!(ours.user, theirs["user"]);
    assert_eq!(
        joined(&ours.user_known_hosts_files),
        same(&theirs["userknownhostsfile"])
    );
    assert_eq!(
        joined(&ours.global_known_hosts_files),
        same(&theirs["globalknownhostsfile"])
    );
}

#[test]
fn includes_are_found_where_ssh_finds_them() {
    let dir = tempfile::tempdir().unwrap();
    let parts = dir.path().join("conf.d");
    fs::create_dir(&parts).unwrap();
    write(&parts.join("10-port.conf"), "Port 2201\r\n");
    write(&parts.join("20-user.conf"), "User from-include\r\n");
    write(&parts.join("x[1].conf"), "HostKeyAlias bracket\r\n");
    write(&parts.join("Case.Conf"), "ServerAliveCountMax 7\r\n");
    write(&parts.join("n\u{e9}.conf"), "ServerAliveInterval 8\r\n");
    let folder = dir.path().display().to_string();
    let slashes = folder.replace('\\', "/");
    for include in [
        format!(r"{folder}\conf.d\*0-*.conf"),
        format!("{slashes}/conf.d/*0-*.conf"),
        format!(r"{slashes}\conf.d/*0-*.conf"),
        // `\` divides and never quotes.
        format!(r"{folder}\conf.d\x\[1\].conf"),
        format!(r"{folder}\conf.d\x[[]1].conf"),
        format!(r"{folder}\conf.d\missing*"),
        // A pattern tells capital and small letters apart; a name without one is the disk's to find.
        format!(r"{folder}\conf.d\case*.conf"),
        format!(r"{folder}\conf.d\Case*.Conf"),
        format!(r"{folder}\conf.d\case.conf"),
        // Only `!` turns brackets round, and matching goes by bytes.
        format!(r"{folder}\conf.d\[!2]0-*.conf"),
        format!(r"{folder}\conf.d\[^2]0-*.conf"),
        format!(r"{folder}\conf.d\n?.conf"),
        format!(r"{folder}\conf.d\n??.conf"),
    ] {
        let config = write(
            &dir.path().join("config"),
            &format!("Include \"{include}\"\r\n"),
        );
        let (ours, theirs) = (ours(&config, "a"), theirs(&config, "a"));
        assert_eq!(ours.port.to_string(), theirs["port"], "{include}");
        assert_eq!(ours.user, theirs["user"], "{include}");
        assert_eq!(
            ours.host_key_alias.as_ref(),
            theirs.get("hostkeyalias"),
            "{include}"
        );
        let (interval, count) = (ours.server_alive_interval, ours.server_alive_count_max);
        assert_eq!(
            count.unwrap_or(3).to_string(),
            theirs["serveralivecountmax"],
            "{include}"
        );
        assert_eq!(
            interval.unwrap_or(0).to_string(),
            theirs["serveraliveinterval"],
            "{include}"
        );
    }
}

#[test]
fn a_file_others_can_write_is_refused_as_ssh_refuses_it() {
    let dir = tempfile::tempdir().unwrap();
    let included = write(&dir.path().join("included"), "Port 2201\r\n");
    let config = write(
        &dir.path().join("config"),
        &format!("Include \"{}\"\r\n", included.display()),
    );
    assert_eq!(ours(&config, "a").port, 2201);
    assert_eq!(theirs(&config, "a")["port"], "2201");
    let status = Command::new("icacls")
        .arg(&included)
        .args(["/grant", "*S-1-1-0:(M)"])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(matches!(
        SshConfig::load(&config, local()),
        Err(ConfigError::BadOwnerOrMode(_))
    ));
    let refused = ssh(&config, "a");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("Bad owner or permissions"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
}
