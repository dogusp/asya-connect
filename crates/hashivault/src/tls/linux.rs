//! Linux: the distribution's own tools write one file with every authority the system trusts.

/// In the order tried: Fedora, RHEL, CentOS and their kin; Debian, Ubuntu, Arch, Gentoo, NixOS, Void
/// and Alpine; openSUSE and SLES; the older Fedora and RHEL name; Alpine and others' `cert.pem`. The
/// first that exists is read; the directories of single certificates beside them hold the same
/// authorities.
pub(super) const BUNDLES: &[&str] = &[
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

#[cfg(test)]
mod tests {
    use crate::error::TlsError;
    use crate::tls::Trust;
    use crate::tls::tests::generated_ca;

    #[test]
    fn this_system_has_a_bundle() {
        // Every supported distribution ships one of them; CI and the owner's machines do.
        assert!(Trust::system().unwrap().len() > 10);
    }

    #[test]
    fn a_bundle_that_cannot_be_read_stops_the_search() {
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("missing.pem");
        let bundle = folder.path().join("bundle.pem");
        let second = folder.path().join("second.pem");
        std::fs::write(&bundle, generated_ca()).unwrap();
        std::fs::write(&second, generated_ca()).unwrap();
        let mut permissions = std::fs::metadata(&bundle).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o000);
        std::fs::set_permissions(&bundle, permissions).unwrap();
        // Root opens any file whatever its mode (a CI container may run as root), so this part
        // can only be checked as another user; the symbolic-link loop below is checked always.
        if std::fs::File::open(&bundle).is_err() {
            assert_eq!(
                Trust::from_bundles([bundle.as_path(), second.as_path()]).unwrap_err(),
                TlsError::NoSystemRoots
            );
        }
        let looping = folder.path().join("loop.pem");
        std::os::unix::fs::symlink(&looping, &looping).unwrap();
        assert_eq!(
            Trust::from_bundles([missing.as_path(), looping.as_path(), second.as_path()])
                .unwrap_err(),
            TlsError::NoSystemRoots
        );
    }
}
