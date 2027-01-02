//! Key files, and what lies beside them.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use asya_connect_fs::{Folder, FsError, Others, Privacy, place_of, read_file};
use asya_connect_hashivault::UserCertificate;
use asya_connect_hostkeys::PublicKey;
use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::key::{self, KeyProblem, MAX_FILE_BYTES, ReadKey};

/// Why a key file gave no key.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FileProblem {
    /// What is in it, or that it is not there.
    #[error(transparent)]
    Key(#[from] KeyProblem),
    /// It cannot be read.
    #[error("the key can't be read: {0}")]
    Read(#[source] FsError),
}

/// A key file that was read.
pub(crate) struct KeyFile {
    pub(crate) key: ReadKey,
    /// `<file>-cert.pub`, when it is there. For a key that nobody knows yet it may still be another one's.
    pub(crate) certificate: Option<Result<UserCertificate, CertificateProblem>>,
    /// Others can read it.
    pub(crate) is_open_to_others: bool,
}

/// Why a certificate in a file is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertificateProblem {
    /// It is not one, or its authority did not sign it.
    #[error("it is not a valid certificate")]
    Unreadable,
    /// It is too old, or not valid yet.
    #[error("it is not valid at this time")]
    NotNow,
    /// It is for another key.
    #[error("it is for another key")]
    AnotherKey,
}

/// Reads a whole file, bounded, into memory that is wiped.
fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, FileProblem> {
    match read_file(path, MAX_FILE_BYTES) {
        Ok(Some(text)) => Ok(Zeroizing::new(text)),
        Ok(None) | Err(FsError::NotFound) => Err(KeyProblem::NotThere.into()),
        Err(FsError::TooLarge { .. }) => Err(KeyProblem::NotAKey.into()),
        Err(error) => Err(FileProblem::Read(error)),
    }
}

/// `path` with something behind its name.
fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(OsStr::new(ending));
    PathBuf::from(name)
}

/// Reads a private key and what is beside it. Blocks as long as the disk does.
pub(crate) fn load(path: &Path, now: SystemTime) -> Result<KeyFile, FileProblem> {
    let key = key::read(&read(path)?)?.or_beside(|| public_line(&beside(path, ".pub")));
    let certificate = match load_certificate(&beside(path, "-cert.pub"), now) {
        Err(FileProblem::Key(KeyProblem::NotThere)) => None,
        Ok(Ok(certificate)) => Some(match key.public() {
            Some(public) if public != certificate.key() => Err(CertificateProblem::AnotherKey),
            _ => Ok(certificate),
        }),
        Ok(Err(problem)) => Some(Err(problem)),
        Err(_) => Some(Err(CertificateProblem::Unreadable)),
    };
    Ok(KeyFile {
        key,
        certificate,
        is_open_to_others: is_open_to_others(path),
    })
}

/// A public key in a file: for `IdentityFile` with the key itself in the agent, which names the public
/// half, or the private one that is not there.
pub(crate) fn load_public(path: &Path) -> Option<PublicKey> {
    public_line(path).or_else(|| public_line(&beside(path, ".pub")))
}

fn public_line(path: &Path) -> Option<PublicKey> {
    let text = read(path).ok()?;
    PublicKey::from_openssh(std::str::from_utf8(&text).ok()?).ok()
}

pub(crate) fn load_certificate(
    path: &Path,
    now: SystemTime,
) -> Result<Result<UserCertificate, CertificateProblem>, FileProblem> {
    Ok(certificate(&read(path)?, now))
}

/// A certificate in OpenSSH's one line, from a file or from a vault: both are bounded.
pub(crate) fn certificate(
    line: &[u8],
    now: SystemTime,
) -> Result<UserCertificate, CertificateProblem> {
    let certificate = Some(line)
        .filter(|line| u64::try_from(line.len()).is_ok_and(|length| length <= MAX_FILE_BYTES))
        .and_then(|line| std::str::from_utf8(line).ok())
        .and_then(|line| line.split_ascii_whitespace().nth(1))
        .and_then(|encoded| Base64::decode_vec(encoded).ok())
        .and_then(|blob| UserCertificate::from_wire(&blob).ok())
        .ok_or(CertificateProblem::Unreadable)?;
    if certificate.is_valid_at(now) {
        Ok(certificate)
    } else {
        Err(CertificateProblem::NotNow)
    }
}

/// Whether others can read a key file, for the log. OpenSSH refuses such a file; the connection would not
/// become safer by it. What can't be found out is not said.
fn is_open_to_others(path: &Path) -> bool {
    let Ok(place) = place_of(path) else {
        return false;
    };
    let others =
        Folder::open(&place.folder, Privacy::Private).and_then(|folder| folder.others(&place.name));
    matches!(others, Ok(Some(Others::Read | Others::Write)))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use super::*;
    use crate::key::tests::{certified, ed25519, encrypted_pkcs8};
    use crate::key::vectors::vector;

    const CERTIFICATE: &str = include_str!("key/vectors/id_ed25519-cert-with-p256-ca.pub");

    fn key() -> &'static [u8] {
        vector("ssh-key/id_ed25519")
    }

    fn problem(path: &Path) -> String {
        load(path, SystemTime::now()).err().unwrap().to_string()
    }

    /// A moment at which the published certificate is valid.
    fn valid() -> SystemTime {
        let (_, line) = certified();
        let blob = Base64::decode_vec(line.split(' ').nth(1).unwrap()).unwrap();
        let certificate = UserCertificate::from_wire(&blob).unwrap();
        SystemTime::UNIX_EPOCH + Duration::from_secs(certificate.valid_after())
    }

    #[test]
    fn what_cannot_be_read_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        assert_eq!(problem(&path), KeyProblem::NotThere.to_string());
        // A folder is no file.
        assert!(problem(dir.path()).starts_with("the key can't be read"));
        let mut large = key().to_vec();
        large.resize(64 * 1024 + 1, b'\n');
        fs::write(&path, &large).unwrap();
        assert_eq!(problem(&path), KeyProblem::NotAKey.to_string());
        large.pop();
        fs::write(&path, &large).unwrap();
        load(&path, SystemTime::now()).unwrap();
    }

    #[test]
    fn a_certificate_beside_is_used_if_it_fits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        let beside = dir.path().join("id_ed25519-cert.pub");
        fs::write(&path, key()).unwrap();
        assert!(load(&path, valid()).unwrap().certificate.is_none());

        fs::write(&beside, CERTIFICATE).unwrap();
        let found = load(&path, valid()).unwrap().certificate.unwrap().unwrap();
        assert_eq!(*found.key(), certified().0.public);
        let early = valid() - Duration::from_secs(3600);
        let found = load(&path, early).unwrap().certificate.unwrap();
        assert_eq!(found.err(), Some(CertificateProblem::NotNow));

        fs::write(&path, vector("sec1/p256-priv.pem")).unwrap();
        let found = load(&path, valid()).unwrap().certificate.unwrap();
        assert_eq!(found.err(), Some(CertificateProblem::AnotherKey));
        for bad in [&b"ssh-ed25519"[..], b"a AAAA", b"", &[0xff; 8]] {
            fs::write(&beside, bad).unwrap();
            let found = load(&path, valid()).unwrap().certificate.unwrap();
            assert_eq!(found.err(), Some(CertificateProblem::Unreadable));
        }
    }

    #[test]
    fn a_key_that_says_nothing_is_known_by_what_is_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, encrypted_pkcs8()).unwrap();
        assert!(load(&path, valid()).unwrap().key.public().is_none());
        let line = include_str!("key/vectors/id_ed25519.pub");
        fs::write(dir.path().join("key.pub"), line).unwrap();
        let public = PublicKey::from_openssh(line).unwrap();
        assert_eq!(load(&path, valid()).unwrap().key.public(), Some(&public));
        assert_eq!(load_public(&dir.path().join("key")), Some(public.clone()));
        assert_eq!(load_public(&dir.path().join("key.pub")), Some(public));
        assert_eq!(load_public(&dir.path().join("none")), None);
    }

    #[test]
    fn a_certificate_waits_for_a_key_that_says_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, encrypted_pkcs8()).unwrap();
        fs::write(dir.path().join("key-cert.pub"), CERTIFICATE).unwrap();
        // It may be this key's, and nobody knows before the key is open.
        assert!(matches!(
            load(&path, valid()).unwrap().certificate,
            Some(Ok(_))
        ));
        // With a name beside it that is known at once.
        for (line, fits) in [
            (include_str!("key/vectors/id_ed25519.pub").to_owned(), true),
            (ed25519().public.to_openssh().unwrap(), false),
        ] {
            fs::write(dir.path().join("key.pub"), line).unwrap();
            let found = load(&path, valid()).unwrap().certificate.unwrap();
            assert_eq!(found.is_ok(), fits);
        }
    }

    #[test]
    fn a_certificates_line_is_bounded() {
        let long = format!("{} {}", CERTIFICATE.trim_end(), "c".repeat(64 * 1024));
        assert!(certificate(CERTIFICATE.as_bytes(), valid()).is_ok());
        assert_eq!(
            certificate(long.as_bytes(), valid()).err(),
            Some(CertificateProblem::Unreadable)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_others_can_read_is_noted_and_used() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        fs::write(&path, key()).unwrap();
        for (mode, expected) in [(0o600, false), (0o644, true)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let found = load(&path, SystemTime::now()).unwrap();
            assert_eq!(found.is_open_to_others, expected, "{mode:o}");
        }
    }
}
