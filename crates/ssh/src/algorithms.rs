//! Which algorithms are spoken, and in which order (docs/SSH.md section 2.1).
//!
//! The lists are written out here and never taken from russh's defaults, so that an update of russh
//! cannot add one. In SSH the client's order decides (RFC 4253 section 7.1).

use std::borrow::Cow;
use std::time::Duration;

use asya_connect_ipc::BoundedString;
use asya_connect_ssh_wire::{Agreed, Algorithm as Name};
use russh::client::{Config, GexParams};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg};
use russh::{Limits, Names, Preferred, SshId, cipher, compression, kex, mac};

/// What we say we are (RFC 4253 section 4.2). Without a version: a server has no use for it, and
/// neither has whoever listens.
const CLIENT_ID: &str = "SSH-2.0-AsyaConnect";

/// Bytes a server may send into a channel before we have read them; one value for all channels, as
/// russh has one.
pub(crate) const WINDOW: u32 = 512 * 1024;

/// The largest piece of data in one message, as in OpenSSH.
const PACKET: u32 = 32 * 1024;

/// How many messages that are not data may wait in one channel (docs/SSH.md section 7.3).
const CHANNEL_MESSAGES: usize = 1024;

/// 256 connections of tunnels, 32 of X11, 32 ways, 8 to the agent, 4 terminals and the files, and a
/// few that are being closed.
const MAX_CHANNELS: usize = 384;

/// Groups for `diffie-hellman-group-exchange-sha256` (RFC 4419; RFC 8270 wants 2,048 at least). russh
/// asks for 3,072 at least, which servers with an old `moduli` file do not have.
const GROUP_BITS: (usize, usize, usize) = (2048, 3072, 8192);

/// The ending that makes the name of a key's algorithm that of a certificate's.
const CERTIFICATE: &str = "-cert-v01@openssh.com";

/// The key exchanges. The last two are no algorithms: we take `SSH_MSG_EXT_INFO` (RFC 8308), and want
/// the strict key exchange (OpenSSH's PROTOCOL, section 1.10), which russh leaves out of a later
/// exchange as it has to.
const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::SNTRUP761X25519_SHA512,
    kex::SNTRUP761X25519_SHA512_OPENSSH,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_GEX_SHA256,
    kex::DH_G16_SHA512,
    kex::DH_G18_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

const CIPHERS: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

const MACS: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
];

const COMPRESSION: &[compression::Name] = &[compression::NONE];

/// The kind of host key with this name, if it is one we take. `ssh-rsa` is among them: whether a
/// connection accepts it is the main process's decision, which then names it. DSA never is, and
/// `ssh-mldsa87-p384` is not, as `crates/hostkeys` cannot read it.
fn host_key(name: &str) -> Option<Algorithm> {
    Some(match name {
        "ssh-ed25519" => Algorithm::Ed25519,
        "ecdsa-sha2-nistp256" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        "ecdsa-sha2-nistp384" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        "ecdsa-sha2-nistp521" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
        "rsa-sha2-512" => Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        },
        "rsa-sha2-256" => Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
        "ssh-mldsa44-ed25519" => Algorithm::MlDsa44Ed25519,
        "ssh-rsa" => Algorithm::Rsa { hash: None },
        _ => return None,
    })
}

/// The host keys among `names`, in their order, each once, and `ssh-rsa` after all others whatever
/// the order says.
fn host_keys(names: &[Name]) -> Vec<Algorithm> {
    let mut taken = Vec::new();
    for name in names {
        let plain = name.as_str();
        let plain = plain.strip_suffix(CERTIFICATE).unwrap_or(plain);
        if let Some(algorithm) = host_key(plain)
            && !taken.contains(&algorithm)
        {
            taken.push(algorithm);
        }
    }
    let sha1 = Algorithm::Rsa { hash: None };
    if let Some(at) = taken.iter().position(|algorithm| *algorithm == sha1) {
        let sha1 = taken.remove(at);
        taken.push(sha1);
    }
    taken
}

/// How russh is to speak with a server whose host keys may be of these kinds.
///
/// # Errors
///
/// russh refuses the group sizes; it does not with the ones above.
pub(crate) fn config(plain: &[Name], certificates: &[Name]) -> Result<Config, russh::Error> {
    let (least, wanted, most) = GROUP_BITS;
    let mut config = Config::default();
    config.client_id = SshId::Standard(Cow::Borrowed(CLIENT_ID));
    // RFC 4253 section 9: after an hour or a gigabyte.
    config.limits = Limits::new(1 << 30, 1 << 30, Duration::from_secs(3600));
    config.window_size = WINDOW;
    config.maximum_packet_size = PACKET;
    config.channel_buffer_size = CHANNEL_MESSAGES;
    config.max_channels = MAX_CHANNELS;
    config.preferred = Preferred {
        kex: Cow::Borrowed(KEX),
        key: Cow::Owned(host_keys(plain)),
        host_key_certificates: Cow::Owned(host_keys(certificates)),
        cipher: Cow::Borrowed(CIPHERS),
        mac: Cow::Borrowed(MACS),
        compression: Cow::Borrowed(COMPRESSION),
    };
    // Ours, from the counter around the stream (`silence.rs`): russh's comes an interval late.
    config.inactivity_timeout = None;
    config.keepalive_interval = None;
    config.gex = GexParams::new(least, wanted, most)?;
    Ok(config)
}

/// Whether `cipher` guards its packets itself, so that no MAC is in use.
fn guards_itself(cipher: &cipher::Name) -> bool {
    [
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
    ]
    .contains(cipher)
}

/// What was agreed on, for the log. Each way has its own cipher; what the server sends with is named,
/// as both are the same with every server that has one list for both.
pub(crate) fn agreed(names: &Names) -> Agreed {
    let mac = if guards_itself(&names.server_cipher) {
        ""
    } else {
        names.server_mac.as_ref()
    };
    Agreed {
        kex: BoundedString::truncating(names.kex.as_ref()),
        host_key: BoundedString::truncating(names.key.as_str()),
        cipher: BoundedString::truncating(names.server_cipher.as_ref()),
        mac: BoundedString::truncating(mac),
    }
}

/// Whether the key exchange holds against a quantum computer.
pub(crate) fn is_post_quantum(names: &Names) -> bool {
    [
        kex::MLKEM768X25519_SHA256,
        kex::SNTRUP761X25519_SHA512,
        kex::SNTRUP761X25519_SHA512_OPENSSH,
    ]
    .contains(&names.kex)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<Name> {
        names
            .iter()
            .map(|name| Name::new((*name).to_owned()).unwrap())
            .collect()
    }

    fn shown(algorithms: &[Algorithm]) -> Vec<&str> {
        algorithms.iter().map(Algorithm::as_str).collect()
    }

    #[test]
    fn the_lists_are_those_of_the_document() {
        let config = config(&names(&["ssh-ed25519"]), &[]).unwrap();
        let kex: Vec<&str> = config.preferred.kex.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            kex,
            [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "ecdh-sha2-nistp384",
                "ecdh-sha2-nistp521",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group18-sha512",
                "diffie-hellman-group14-sha256",
                "ext-info-c",
                "kex-strict-c-v00@openssh.com",
            ]
        );
        let ciphers: Vec<&str> = config.preferred.cipher.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            ciphers,
            [
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
                "aes256-ctr",
                "aes192-ctr",
                "aes128-ctr",
            ]
        );
        let macs: Vec<&str> = config.preferred.mac.iter().map(AsRef::as_ref).collect();
        assert_eq!(
            macs,
            [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512",
                "hmac-sha2-256",
            ]
        );
        assert_eq!(config.preferred.compression.len(), 1);
        assert!(config.keepalive_interval.is_none() && config.inactivity_timeout.is_none());
    }

    #[test]
    fn host_keys_keep_their_order_and_what_we_do_not_take_is_left_out() {
        let taken = host_keys(&names(&[
            "rsa-sha2-512",
            "ssh-dss",
            "ssh-mldsa87-p384",
            "ssh-ed25519",
            "rsa-sha2-512",
            "ecdsa-sha2-nistp384",
            "made-up@example.com",
        ]));
        assert_eq!(
            shown(&taken),
            ["rsa-sha2-512", "ssh-ed25519", "ecdsa-sha2-nistp384"]
        );
    }

    #[test]
    fn sha1_comes_last_and_only_when_it_is_named() {
        let taken = host_keys(&names(&["ssh-rsa", "ssh-ed25519", "rsa-sha2-256"]));
        assert_eq!(shown(&taken), ["ssh-ed25519", "rsa-sha2-256", "ssh-rsa"]);
        let taken = host_keys(&names(&["ssh-ed25519", "rsa-sha2-256"]));
        assert!(!shown(&taken).contains(&"ssh-rsa"));
    }

    #[test]
    fn certificates_are_named_by_either_name() {
        let taken = host_keys(&names(&[
            "ssh-ed25519-cert-v01@openssh.com",
            "rsa-sha2-512",
        ]));
        assert_eq!(shown(&taken), ["ssh-ed25519", "rsa-sha2-512"]);
        let config = config(&names(&["ssh-ed25519"]), &[]).unwrap();
        assert!(config.preferred.host_key_certificates.is_empty());
    }
}
