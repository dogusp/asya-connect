//! macOS: the options through `setsockopt`, the silence through the packet filter.
//!
//! The rules go into an anchor below "com.apple/", which the system's own /etc/pf.conf evaluates, so no file
//! and no rule of the system is changed. `pfctl -E` counts who wants the filter on and gives a token;
//! giving it back turns the filter off only if nobody else wants it.

use std::io::Write;
use std::net::{Ipv4Addr, TcpStream};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

use crate::{OptionName, Setting};

const ANCHOR: &str = "com.apple/asya-measure";
/// Only root can write here. It is there so that `cleanup` can give back the token of a run that was killed.
const TOKEN: &str = "/var/run/asya-measure.pf-token";

/// Seconds until a connection with unanswered data is dropped (netinet/tcp.h; the `libc` crate lacks it).
const TCP_RXT_CONNDROPTIME: libc::c_int = 0x80;

fn number(name: OptionName) -> (libc::c_int, libc::c_int) {
    match name {
        OptionName::KeepAlive => (libc::SOL_SOCKET, libc::SO_KEEPALIVE),
        OptionName::Idle => (libc::IPPROTO_TCP, libc::TCP_KEEPALIVE),
        OptionName::Interval => (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL),
        OptionName::Count => (libc::IPPROTO_TCP, libc::TCP_KEEPCNT),
        OptionName::Unanswered => (libc::IPPROTO_TCP, TCP_RXT_CONNDROPTIME),
    }
}

pub fn set(stream: &TcpStream, (name, value): Setting) -> std::io::Result<()> {
    let (level, option) = number(name);
    // SAFETY: an open socket, and a number with its size.
    let result = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            4,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn get(stream: &TcpStream, name: OptionName) -> std::io::Result<u32> {
    let (level, option) = number(name);
    let (mut value, mut size): (u32, libc::socklen_t) = (0, 4);
    // SAFETY: an open socket, and room with its size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            level,
            option,
            (&raw mut value).cast(),
            &mut size,
        )
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn pfctl(arguments: &[&str], rules: Option<&str>) -> Result<String, String> {
    let failed = |error: std::io::Error| format!("pfctl: {error}");
    let mut child = Command::new("/sbin/pfctl")
        .args(arguments)
        .stdin(if rules.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    if let (Some(rules), Some(mut stdin)) = (rules, child.stdin.take()) {
        stdin.write_all(rules.as_bytes()).map_err(failed)?;
    }
    // It says a few lines and waits for nobody.
    let output = child.wait_with_output().map_err(failed)?;
    let text = String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        Ok(text.into_owned())
    } else {
        Err(format!("pfctl {}: {}", arguments.join(" "), text.trim()))
    }
}

pub struct Silence;

impl Silence {
    /// From here on no TCP segment from this address and port arrives, and none sent to that port from it.
    pub fn new(address: Ipv4Addr, port: u16) -> Result<Self, String> {
        // Only what arrives ("in") is dropped, without an answer: the sender learns nothing.
        let rules = format!(
            "block drop in quick inet proto tcp from {address} port {port} to any\n\
             block drop in quick inet proto tcp from {address} to any port {port}\n"
        );
        let silence = Self;
        let said = pfctl(&["-E"], None)?;
        // "Token : 1234567890"
        let token = said
            .lines()
            .find_map(|line| line.strip_prefix("Token")?.split_once(':'));
        match token {
            Some((_, token)) => {
                std::fs::write(TOKEN, token.trim()).map_err(|error| format!("{TOKEN}: {error}"))?
            }
            None => return Err(format!("pfctl -E gave no token: {}", said.trim())),
        }
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules))?;
        Ok(silence)
    }
}

impl Drop for Silence {
    fn drop(&mut self) {
        if let Err(error) = cleanup() {
            println!("  (not cleaned up: {error})");
        }
    }
}

/// Takes away the rules, and gives the token back.
pub fn cleanup() -> Result<(), String> {
    let rules = pfctl(&["-a", ANCHOR, "-F", "all"], None).map(drop);
    let token = match std::fs::read_to_string(TOKEN) {
        Ok(token) => pfctl(&["-X", token.trim()], None).map(drop).and_then(|()| {
            std::fs::remove_file(TOKEN).map_err(|error| format!("{TOKEN}: {error}"))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{TOKEN}: {error}")),
    };
    rules.and(token)
}
