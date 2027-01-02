//! How an SSH connection's host key is looked up: the options of OpenSSH that say under which
//! name and in which files (DESIGN "The editor's Advanced page").
//!
//! They belong to the connection, because a server reached through a tunnel, a load balancer or a
//! changing address is known under another name: without its `HostKeyAlias` a connection imported
//! from `~/.ssh/config` would find the key of another host under its address and show "the key
//! changed" where nothing did. A jump host is a connection of its own, so every hop has its own.
//!
//! They are also powers ([`crate::Powers`]): an alias lets another host's saved key vouch for
//! this server, the files decide which keys are trusted and which are revoked, and `accept_ssh_rsa`
//! takes a weaker proof. The files are
//! only read; a key the user trusts goes into Asya Connect's own file, which is always read too.

use crate::error::{Field, FieldError, FieldProblem};
use crate::text::{HostKeyAlias, HostKeyFile};

/// The most files one list names: OpenSSH's own limit (`SSH_MAX_HOSTS_FILES`).
pub const MAX_HOST_KEY_FILES: usize = 32;
/// The longest the paths of all three lists of one connection are together, in characters, so
/// that the largest connection still fits a source's file limit (64 KiB).
pub const MAX_HOST_KEY_FILES_CHARS: usize = 2048;

/// The host-key settings of an SSH connection. The default is OpenSSH's: the host's own name, and
/// its default files.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostKeySettings {
    /// `HostKeyAlias`: the name the key is looked up and saved under instead of the host's.
    pub alias: Option<HostKeyAlias>,
    /// `UserKnownHostsFile`: `None` for OpenSSH's default files, an empty list for none at all
    /// (`none` in an `ssh_config`).
    pub user_known_hosts: Option<Vec<HostKeyFile>>,
    /// `GlobalKnownHostsFile`: as [`Self::user_known_hosts`].
    pub global_known_hosts: Option<Vec<HostKeyFile>>,
    /// `RevokedHostKeys`: revocation files; none by default. One that cannot be read stops the
    /// connection, as in OpenSSH.
    pub revoked: Vec<HostKeyFile>,
    /// Take a server that has only an `ssh-rsa` host key, which it proves with SHA-1 (docs/SSH.md
    /// section 4.3). Off by default. The key is checked as every other is.
    pub accept_ssh_rsa: bool,
}

impl HostKeySettings {
    /// Whether everything is as OpenSSH has it by default.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.alias.is_none()
            && self.user_known_hosts.is_none()
            && self.global_known_hosts.is_none()
            && self.revoked.is_empty()
            && !self.accept_ssh_rsa
    }

    /// The bounds of the three lists: at most [`MAX_HOST_KEY_FILES`] files each and
    /// [`MAX_HOST_KEY_FILES_CHARS`] characters together. Each list that is over, alone or with
    /// the lists before it that are not, is named by one error, so leaving out the lists named
    /// gives settings that hold.
    ///
    /// The revocation files are counted first: leaving out a file of trusted keys only asks about
    /// a key again, leaving out one of these would trust a revoked key. So they are never what
    /// does not fit because of the others.
    #[must_use]
    pub fn check(&self) -> Vec<FieldError> {
        let mut errors = Vec::new();
        let mut used = 0usize;
        for (field, files) in [
            (Field::RevokedHostKeys, self.revoked.as_slice()),
            (
                Field::UserKnownHosts,
                self.user_known_hosts.as_deref().unwrap_or_default(),
            ),
            (
                Field::GlobalKnownHosts,
                self.global_known_hosts.as_deref().unwrap_or_default(),
            ),
        ] {
            if files.len() > MAX_HOST_KEY_FILES {
                let max = MAX_HOST_KEY_FILES;
                errors.push(FieldError::new(field, FieldProblem::TooMany { max }));
                continue;
            }
            // At most 32 paths of at most 1,024 characters: the sums cannot overflow.
            let chars: usize = files.iter().map(|f| f.as_str().chars().count()).sum();
            if used + chars > MAX_HOST_KEY_FILES_CHARS {
                let max = MAX_HOST_KEY_FILES_CHARS;
                errors.push(FieldError::new(field, FieldProblem::PathsTooLong { max }));
                continue;
            }
            used += chars;
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(count: usize, chars: usize) -> Vec<HostKeyFile> {
        vec![HostKeyFile::new(format!("/{}", "x".repeat(chars - 1))).unwrap(); count]
    }

    #[test]
    fn the_default_is_openssh_s_and_an_empty_list_is_not() {
        assert!(HostKeySettings::default().is_default());
        let none = HostKeySettings {
            user_known_hosts: Some(Vec::new()),
            ..HostKeySettings::default()
        };
        assert!(!none.is_default(), "no file at all is a setting");
        assert!(none.check().is_empty());
        let older = HostKeySettings {
            accept_ssh_rsa: true,
            ..HostKeySettings::default()
        };
        assert!(!older.is_default() && older.check().is_empty());
    }

    #[test]
    fn the_lists_are_bounded_each_and_together() {
        let mut settings = HostKeySettings {
            user_known_hosts: Some(files(MAX_HOST_KEY_FILES, 32)),
            global_known_hosts: Some(files(1, 1024)),
            ..HostKeySettings::default()
        };
        assert!(settings.check().is_empty(), "exactly the limits");
        settings.revoked = files(1, 2);
        // What is over is a list of trusted keys, never the revoked ones.
        assert_eq!(
            settings.check(),
            [FieldError::new(
                Field::GlobalKnownHosts,
                FieldProblem::PathsTooLong {
                    max: MAX_HOST_KEY_FILES_CHARS
                }
            )]
        );
        settings.user_known_hosts = Some(files(MAX_HOST_KEY_FILES + 1, 2));
        // The list with too many files is named; without it the others fit.
        assert_eq!(
            settings.check(),
            [FieldError::new(
                Field::UserKnownHosts,
                FieldProblem::TooMany {
                    max: MAX_HOST_KEY_FILES
                }
            )]
        );
        // Revocation files that do not fit by themselves are named, and the others then do.
        settings.user_known_hosts = None;
        settings.revoked = files(3, 1024);
        let errors = settings.check();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, Field::RevokedHostKeys);
    }
}
