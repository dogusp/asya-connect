//! What is damaged in Asya Connect's **own** known_hosts file (ARCHITECTURE section 4.1).
//!
//! OpenSSH skips what it cannot read and looks only at the lines that name the host. For a file only we
//! write, that is too little: a changed byte can turn a marker into a host's name (`?revoked`) or a
//! host's name into another one, and then a key that changed or was revoked looks new. So every line is
//! looked at, whatever host it names. What cannot be seen is a change that gives another valid line.

use base64ct::{Base64, Encoding};

use crate::error::algorithm_name;
use crate::hashed;
use crate::key::{MAX_KEY_BLOB, PublicKey};
use crate::known_hosts::{
    Entry, Line, LineProblem, is_hashed, parse_line, skip_blanks, split_field, split_marker,
};
use crate::pattern::{ListMatch, match_hostname};
use crate::store::is_known_algorithm;

/// Why a line (without its `\n`) is damaged; `None` for a sound entry, a comment or a blank line.
pub(crate) fn problem(line: &[u8]) -> Option<LineProblem> {
    match parse_line(1, line) {
        Line::Comment => None,
        Line::Skipped(problem) => Some(problem),
        Line::Entry(entry) => match entry.key() {
            Err(problem) if !has_other_key_type(&entry) => Some(problem),
            _ => names_problem(entry.hosts_field()),
        },
    }
}

/// Whether the entry's key is whole, but of a type this version does not know: a newer Asya Connect or
/// the user wrote it. It is no damage, and no server's key is equal to it.
pub(crate) fn has_other_key_type(entry: &Entry<'_>) -> bool {
    let (name, encoded) = entry.key_fields();
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    if is_known_algorithm(name)
        || algorithm_name(name) != name
        || encoded.len() > MAX_KEY_BLOB.div_ceil(3) * 4
    {
        return false;
    }
    let Some(blob) = std::str::from_utf8(encoded)
        .ok()
        .and_then(|encoded| Base64::decode_vec(encoded).ok())
    else {
        return false;
    };
    // Every key is a row of fields with their lengths, the type first (RFC 4253, section 6.6).
    let Some((first, mut rest)) = field(&blob) else {
        return false;
    };
    if first != name.as_bytes() || rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        match field(rest) {
            Some((_, after)) => rest = after,
            None => return false,
        }
    }
    true
}

fn field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = bytes.split_first_chunk::<4>()?;
    rest.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)
}

/// What is wrong with a host-names field: a hash that cannot be read, or characters no host name or
/// pattern has.
fn names_problem(hosts: &[u8]) -> Option<LineProblem> {
    if is_hashed(hosts) {
        let is_sound = hashed::matches("", hosts).is_ok() && hashed::has_whole_hash(hosts);
        return (!is_sound).then_some(LineProblem::BadHash);
    }
    let is_sound = |item: &[u8]| {
        let item = item.strip_prefix(b"!").unwrap_or(item);
        let is_plain = |bytes: &[u8]| {
            bytes.iter().all(|&byte| {
                byte.is_ascii_graphic()
                    && !matches!(
                        byte,
                        b'@' | b'#' | b'|' | b'!' | b'[' | b']' | b'\'' | b'"' | b'\\'
                    )
            })
        };
        match item.strip_prefix(b"[") {
            // `[host]:port`
            Some(rest) => match rest.iter().position(|&byte| byte == b']') {
                Some(end) => is_plain(&rest[..end]) && is_plain(&rest[end + 1..]),
                None => false,
            },
            None => is_plain(item),
        }
    };
    (!hosts.split(|&byte| byte == b',').all(is_sound)).then_some(LineProblem::BadNames)
}

/// Whether a **damaged** line may have said that `key`, or the certificate authority `ca`, is revoked for
/// a host called one of `names`: it has the marker `@revoked`, and what cannot be read of it may be about
/// them; or it starts with `@`, and its marker cannot be read.
pub(crate) fn may_revoke(
    line: &[u8],
    names: &[String],
    key: &PublicKey,
    ca: Option<&PublicKey>,
) -> bool {
    let start = skip_blanks(line.strip_suffix(b"\r").unwrap_or(line));
    if start.first() != Some(&b'@') {
        return false;
    }
    let Some((marker, rest)) = split_marker(start) else {
        return true;
    };
    let rest = skip_blanks(rest);
    if rest.first() == Some(&b'@') {
        return true;
    }
    match marker {
        b"@cert-authority" => return false,
        b"@revoked" => {}
        _ => return true,
    }
    let (hosts, _) = split_field(rest);
    let revoked = match parse_line(1, line) {
        Line::Entry(entry) => entry.key().ok(),
        Line::Comment | Line::Skipped(_) => None,
    };
    if hosts.is_empty() || names_problem(hosts).is_some() {
        return revoked.is_none_or(|revoked| revoked == *key || Some(&revoked) == ca);
    }
    // Its names can be read, so its key cannot.
    names.iter().any(|name| {
        if is_hashed(hosts) {
            hashed::matches(name, hosts).unwrap_or(true)
        } else {
            match_hostname(name, hosts) == ListMatch::Positive
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJqCYPJAzU3si4cB1C/HSKw4itGEF6d6pi62laOd7U/7";
    const EC: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPjRpiOKr8vQ48yH970TEqTJs4sJ6LgdW3OVTuLE/OCdwVIwG7oyMxYZHuaXMpdsssPdfdFV4p3QBio2GgNOQ68=";

    /// A certificate's authority is looked for as well as its key.
    #[test]
    fn a_damaged_line_may_revoke_the_authority_too() {
        let names = ["a.example.org".to_owned()];
        let key = PublicKey::from_openssh(ED).unwrap();
        let authority = PublicKey::from_openssh(EC).unwrap();
        let line = format!("@revoked a.ex\u{7f}mple.org {EC}");
        assert_eq!(problem(line.as_bytes()), Some(LineProblem::BadNames));
        assert!(may_revoke(line.as_bytes(), &names, &key, Some(&authority)));
        assert!(!may_revoke(line.as_bytes(), &names, &key, Some(&key)));
        assert!(!may_revoke(line.as_bytes(), &names, &key, None));
    }
}
