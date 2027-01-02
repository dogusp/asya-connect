//! Whether a server's host key is trusted (docs/SSH.md 4).
//!
//! For each server of a way, at every connection:
//!
//! 1. [`HostCheck::open`] reads the files of known hosts once, the connection's own ones too. A list of
//!    withdrawn keys that cannot be read ends it here, before anything is opened.
//! 2. [`HostCheck::algorithms`] says for which kinds of key the server is asked, the saved ones first.
//! 3. [`HostCheck::check`] decides about the key it showed, by what was read then.
//!
//! Nothing here asks the user and nothing is written: [`super::hop`] does that, with what this says.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use asya_connect_hostkeys::{
    CertificateOutcome, HostKey, KnownHosts, KnownHostsError, PublicKey, SavedKey, Snapshot,
    Source, Target, TrustedBy, Verdict,
};
use asya_connect_model::HostKeyFile;

use super::log::LogLine;
use super::resolved::ResolvedHop;
use super::types::{HostKeyProblem, TrustedBecause};

/// The kinds of host key we take (docs/SSH.md 2.1), the best first.
const ALGORITHMS: [&str; 7] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-mldsa44-ed25519",
];
/// RSA with SHA-1, only where the connection accepts it.
const OLDER: &str = "ssh-rsa";
/// The smallest RSA key that is taken.
const MIN_RSA_BITS: u32 = 2048;

/// The files of known hosts of this computer.
#[derive(Clone)]
pub struct KnownHostsFiles {
    /// Asya Connect's own, the only one that is written.
    pub own: PathBuf,
    /// The user's, as OpenSSH has them. A connection can name others.
    pub user: Vec<PathBuf>,
    /// The whole computer's. The same.
    pub system: Vec<PathBuf>,
}

impl std::fmt::Debug for KnownHostsFiles {
    /// Without the paths, which can hold the user's name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnownHostsFiles").finish_non_exhaustive()
    }
}

/// A host key that the user trusted in a tab, and that is in no file.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct TrustedOnce {
    /// As the key is looked up.
    target: String,
    fingerprint: [u8; 32],
}

impl TrustedOnce {
    pub(crate) fn new(target: &Target, key: &PublicKey) -> Self {
        Self {
            target: target.lookup_name(),
            fingerprint: *key.fingerprint().as_bytes(),
        }
    }
}

/// The known hosts as they were read for one connection to one server.
pub(crate) struct HostCheck {
    known: KnownHosts,
    target: Target,
    snapshot: Snapshot,
    accept_older: bool,
}

/// What becomes of a host key.
#[derive(Debug)]
pub(crate) enum Checked {
    /// Go on.
    Trusted {
        key: PublicKey,
        by: TrustedBecause,
        /// It is saved by a plain line of our own file, which what the server announces needs.
        ours: bool,
        certificate: Option<CertificateOutcome>,
    },
    /// The user has to look at it.
    New {
        key: PublicKey,
        certificate: Option<CertificateOutcome>,
    },
    /// Others are saved.
    Changed {
        key: PublicKey,
        certificate: Option<CertificateOutcome>,
        saved: Vec<SavedKey>,
        /// It came with a certificate, so it is not looked up among the announced ones.
        certified: bool,
    },
    /// There is no way on.
    Stop(HostKeyProblem),
}

impl HostCheck {
    /// Reads the files. Blocks.
    pub(crate) fn open(
        files: &KnownHostsFiles,
        home: Option<&Path>,
        hop: &ResolvedHop,
    ) -> Result<Self, HostKeyProblem> {
        let to_open = |named: &[HostKeyFile]| -> Result<Vec<PathBuf>, HostKeyProblem> {
            named
                .iter()
                .map(|file| {
                    home.and_then(|home| file.to_open(home).ok())
                        .ok_or(HostKeyProblem::BadPath)
                })
                .collect()
        };
        let settings = &hop.host_keys;
        let or_usual = |named: &Option<Vec<HostKeyFile>>, usual: &[PathBuf]| match named {
            Some(named) => to_open(named),
            None => Ok(usual.to_vec()),
        };
        let known = KnownHosts::new(
            files.own.clone(),
            or_usual(&settings.user_known_hosts, &files.user)?,
            or_usual(&settings.global_known_hosts, &files.system)?,
        )
        .with_revoked_host_keys(to_open(&settings.revoked)?);
        let target = Target::new(&hop.target.host().to_string(), hop.target.port().get())
            .and_then(|target| match &settings.alias {
                Some(alias) => target.with_alias(alias.as_str()),
                None => Ok(target),
            })
            .map_err(unreadable)?;
        let snapshot = known.snapshot().map_err(unreadable)?;
        Ok(Self {
            known,
            target,
            snapshot,
            accept_older: settings.accept_ssh_rsa,
        })
    }

    pub(crate) fn target(&self) -> &Target {
        &self.target
    }

    /// The files, to write to.
    pub(crate) fn known(&self) -> &KnownHosts {
        &self.known
    }

    pub(crate) fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// The kinds of plain key and of certificate that the server is asked for, in order. No certificate
    /// unless an authority is trusted for this host: nobody could check it.
    pub(crate) fn algorithms(&self) -> (Vec<String>, Vec<String>) {
        let named: Vec<String> = ALGORITHMS
            .iter()
            .copied()
            .chain(self.accept_older.then_some(OLDER))
            .map(str::to_owned)
            .collect();
        let plain = self
            .snapshot
            .order_host_key_algorithms(&self.target, &named);
        let certificates = if self.has_authority() {
            plain
                .iter()
                .filter(|name| *name != OLDER)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        (plain, certificates)
    }

    /// Whether an authority is trusted for this host. The order says it: with one, every kind of
    /// certificate comes before what is not known, also of a kind that no host has.
    fn has_authority(&self) -> bool {
        const CERTIFICATE: &str = "sk-ssh-ed25519-cert-v01@openssh.com";
        let probe = ["unknown".to_owned(), CERTIFICATE.to_owned()];
        self.snapshot
            .order_host_key_algorithms(&self.target, &probe)
            .first()
            .is_some_and(|first| first == CERTIFICATE)
    }

    /// Decides about what the server showed.
    pub(crate) fn check(
        &self,
        presented: &[u8],
        once: &[TrustedOnce],
        now: SystemTime,
        mut log: impl FnMut(LogLine),
    ) -> Checked {
        let Ok(presented) = HostKey::from_wire(presented) else {
            return Checked::Stop(HostKeyProblem::NotAKey);
        };
        let key = presented.public_key().clone();
        log(LogLine::HostKey(key.clone()));
        if key.algorithm() == OLDER && key.bits() < MIN_RSA_BITS {
            return Checked::Stop(HostKeyProblem::NotAKey);
        }
        let check = self.snapshot.check(&self.target, &presented, now);
        for file in &check.unread {
            log(LogLine::KnownHostsUnread(file.path.clone()));
        }
        if !check.skipped.is_empty() {
            log(LogLine::KnownHostsSkipped(check.skipped.len()));
        }
        let certificate = check
            .certificate
            .filter(|outcome| *outcome != CertificateOutcome::Accepted);
        if let Some(outcome) = &certificate {
            log(LogLine::CertificateNotCounted(outcome.clone()));
        }
        match check.verdict {
            Verdict::Known(by) => {
                let (by, ours) = match by {
                    TrustedBy::CertificateAuthority(_) => (TrustedBecause::Authority, false),
                    TrustedBy::Key(entry) if entry.source == Source::AsyaConnect => {
                        (TrustedBecause::Saved, true)
                    }
                    TrustedBy::Key(_) => (TrustedBecause::KnownHosts, false),
                };
                Checked::Trusted {
                    key,
                    by,
                    ours,
                    certificate,
                }
            }
            Verdict::Unknown if once.contains(&TrustedOnce::new(&self.target, &key)) => {
                Checked::Trusted {
                    key,
                    by: TrustedBecause::Once,
                    ours: false,
                    certificate,
                }
            }
            Verdict::Unknown => Checked::New { key, certificate },
            Verdict::Changed { saved } => Checked::Changed {
                key,
                certificate,
                saved,
                certified: presented.certificate().is_some(),
            },
            Verdict::Revoked { what, entry } => Checked::Stop(HostKeyProblem::Revoked {
                what,
                file: entry.path,
            }),
            Verdict::OwnFileDamaged { lines, .. } => {
                Checked::Stop(HostKeyProblem::OwnFileDamaged { lines })
            }
        }
    }
}

fn unreadable(error: KnownHostsError) -> HostKeyProblem {
    let error = Arc::new(error);
    match *error {
        KnownHostsError::RevokedKeysFile { .. } => HostKeyProblem::RevocationUnreadable(error),
        _ => HostKeyProblem::Unreadable(error),
    }
}

/// Whether `typed` names the host of `target`, as the question wants it typed before a saved key is replaced:
/// the connection's name, or its host. Case and the spaces around it do not count.
pub(crate) fn names_host(typed: &str, name: &str, hop: &ResolvedHop) -> bool {
    let typed = typed.trim();
    let same = |other: &str| typed.to_lowercase() == other.trim().to_lowercase();
    !typed.is_empty() && (same(name) || same(&hop.target.host().to_string()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use asya_connect_model::HostKeyAlias;
    use ssh_key::PrivateKey;
    use ssh_key::certificate::{Builder, CertType};

    use super::*;
    use crate::ssh::testing::{hop, host_key, known_hosts_files};

    fn line(name: &str, key: &PrivateKey) -> String {
        format!(
            "{name} {}\n",
            key.public_key().to_openssh().expect("it is written")
        )
    }

    fn wire(key: &PrivateKey) -> Vec<u8> {
        key.public_key().to_bytes().expect("it is written")
    }

    fn check(check: &HostCheck, presented: &[u8], once: &[TrustedOnce]) -> Checked {
        check.check(presented, once, SystemTime::now(), |_| {})
    }

    #[test]
    fn each_verdict_has_its_way() {
        let folder = tempfile::tempdir().expect("a folder");
        let files = known_hosts_files(folder.path());
        let hop = hop("web-01");
        let host = hop.target.host().to_string();
        let (saved, other) = (host_key(1), host_key(2));

        let empty = HostCheck::open(&files, None, &hop).expect("it opens");
        let Checked::New { key, .. } = check(&empty, &wire(&other), &[]) else {
            panic!("a new key is asked about");
        };
        let once = [TrustedOnce::new(empty.target(), &key)];
        assert!(matches!(
            check(&empty, &wire(&other), &once),
            Checked::Trusted {
                by: TrustedBecause::Once,
                ours: false,
                ..
            }
        ));
        // Trusted is that key, and not the host.
        assert!(matches!(
            check(&empty, &wire(&saved), &once),
            Checked::New { .. }
        ));
        assert!(matches!(
            check(&empty, b"no key", &[]),
            Checked::Stop(HostKeyProblem::NotAKey)
        ));

        fs::write(&files.own, line(&host, &saved)).expect("it is written");
        private(&files.own);
        let known = HostCheck::open(&files, None, &hop).expect("it opens");
        assert!(matches!(
            check(&known, &wire(&saved), &[]),
            Checked::Trusted {
                by: TrustedBecause::Saved,
                ours: true,
                ..
            }
        ));
        // Trusting a key once does not get around the saved one.
        assert!(matches!(
            check(&known, &wire(&other), &once),
            Checked::Changed {
                certified: false,
                ..
            }
        ));

        fs::write(&files.own, format!("@revoked {}", line(&host, &saved))).expect("it is written");
        private(&files.own);
        let revoked = HostCheck::open(&files, None, &hop).expect("it opens");
        assert!(matches!(
            check(&revoked, &wire(&saved), &[]),
            Checked::Stop(HostKeyProblem::Revoked { .. })
        ));

        fs::write(&files.own, "what is this?\n").expect("it is written");
        private(&files.own);
        let damaged = HostCheck::open(&files, None, &hop).expect("it opens");
        assert!(matches!(
            check(&damaged, &wire(&saved), &[]),
            Checked::Stop(HostKeyProblem::OwnFileDamaged { .. })
        ));
    }

    /// As our own file is: nobody else may write it.
    fn private(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("the mode is set");
        }
        #[cfg(not(unix))]
        let _ = path;
    }

    #[test]
    fn a_connection_can_name_its_own_files() {
        let folder = tempfile::tempdir().expect("a folder");
        let mut files = known_hosts_files(folder.path());
        let usual = folder.path().join("usual");
        files.user = vec![usual.clone()];
        let mut hop = hop("web-01");
        let key = host_key(1);
        fs::write(&usual, line(&hop.target.host().to_string(), &key)).expect("it is written");
        let trusted = |hop: &ResolvedHop| {
            let known = HostCheck::open(&files, Some(folder.path()), hop).expect("it opens");
            matches!(check(&known, &wire(&key), &[]), Checked::Trusted { .. })
        };
        assert!(trusted(&hop));
        // None at all.
        hop.host_keys.user_known_hosts = Some(Vec::new());
        assert!(!trusted(&hop));
        hop.host_keys.user_known_hosts = None;
        hop.host_keys.alias = Some(HostKeyAlias::new("another").expect("an alias"));
        assert!(!trusted(&hop));

        // A list of withdrawn keys that is not there stops everything.
        hop.host_keys.revoked = vec![HostKeyFile::new("~/gone").expect("a path")];
        assert!(matches!(
            HostCheck::open(&files, Some(folder.path()), &hop),
            Err(HostKeyProblem::RevocationUnreadable(_))
        ));
        assert!(matches!(
            HostCheck::open(&files, None, &hop),
            Err(HostKeyProblem::BadPath)
        ));
    }

    #[test]
    fn older_keys_are_asked_for_last_and_only_where_they_are_accepted() {
        let folder = tempfile::tempdir().expect("a folder");
        let files = known_hosts_files(folder.path());
        let mut hop = hop("web-01");
        let named = |hop: &ResolvedHop| {
            HostCheck::open(&files, None, hop)
                .expect("it opens")
                .algorithms()
        };
        let (plain, certificates) = named(&hop);
        assert_eq!(plain, ALGORITHMS);
        assert!(certificates.is_empty());
        hop.host_keys.accept_ssh_rsa = true;
        let (plain, _) = named(&hop);
        assert_eq!(plain.last().map(String::as_str), Some(OLDER));
    }

    #[test]
    fn certificates_are_asked_for_where_an_authority_is_trusted() {
        let folder = tempfile::tempdir().expect("a folder");
        let mut files = known_hosts_files(folder.path());
        let user = folder.path().join("user");
        files.user = vec![user.clone()];
        let hop = hop("web-01");
        let host = hop.target.host().to_string();
        let (authority, key) = (host_key(1), host_key(2));
        fs::write(&user, format!("@cert-authority {}", line("*", &authority)))
            .expect("it is written");
        let known = HostCheck::open(&files, None, &hop).expect("it opens");
        let (_, certificates) = known.algorithms();
        assert!(!certificates.is_empty());
        assert!(!certificates.iter().any(|name| name == OLDER));

        let certificate = |principal: &str| {
            let mut builder =
                Builder::new([7; 16], key.public_key().key_data().clone(), 0, u64::MAX)
                    .expect("a builder");
            builder.key_id("made-up").expect("an id");
            builder.cert_type(CertType::Host).expect("a kind");
            builder.valid_principal(principal).expect("a name");
            let certificate = builder.sign(&authority).expect("it is signed");
            certificate.to_bytes().expect("it is written")
        };
        assert!(matches!(
            check(&known, &certificate(&host), &[]),
            Checked::Trusted {
                by: TrustedBecause::Authority,
                ours: false,
                certificate: None,
                ..
            }
        ));
        // For another host it does not count, and the key itself is asked about.
        assert!(matches!(
            check(&known, &certificate("another"), &[]),
            Checked::New {
                certificate: Some(CertificateOutcome::Invalid(_)),
                ..
            }
        ));
    }

    #[test]
    fn a_name_is_typed_to_replace_a_key() {
        let hop = hop("web-01");
        assert!(names_host(" WEB-01 ", "web-01", &hop));
        assert!(names_host("web-01.example.internal", "web-01", &hop));
        for no in ["", " ", "web-0", "web-02", "yes"] {
            assert!(!names_host(no, "web-01", &hop), "{no:?}");
        }
    }
}
