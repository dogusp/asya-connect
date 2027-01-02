//! Windows: the certificate stores of the user.

use std::collections::BTreeSet;
use std::io;

use schannel::cert_context::{CertContext, ValidUses};
use schannel::cert_store::CertStore;

/// The purpose "identify a server" (RFC 5280 section 4.2.1.12, `id-kp-serverAuth`).
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

/// What is in `ROOT`, valid now and for servers, and not in `Disallowed`. The user's stores show what
/// the computer's and the domain's hold as well. Windows keeps a list of its own of what Microsoft
/// withdrew, which is not among the certificates of `Disallowed` and is not seen here; Windows also
/// takes those out of `ROOT` when it updates it.
pub(super) fn certificates() -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    let roots = CertStore::open_current_user("ROOT")?;
    // If this one cannot be read, whom the user distrusts is not known.
    let refused: BTreeSet<Vec<u8>> = CertStore::open_current_user("Disallowed")?
        .certs()
        .map(|certificate| certificate.to_der().to_vec())
        .collect();
    let trusted = roots
        .certs()
        .filter(counts)
        .map(|certificate| certificate.to_der().to_vec())
        .filter(|certificate| !refused.contains(certificate))
        .collect();
    Ok(Some(trusted))
}

/// One whose dates or purposes cannot be read does not count.
fn counts(certificate: &CertContext) -> bool {
    certificate.is_time_valid().unwrap_or(false)
        && certificate
            .valid_uses()
            .is_ok_and(|uses| is_for_servers(&uses))
}

fn is_for_servers(uses: &ValidUses) -> bool {
    match uses {
        ValidUses::All => true,
        ValidUses::Oids(purposes) => purposes.iter().any(|purpose| purpose == SERVER_AUTH),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_authorities_for_servers_count() {
        const MAIL: &str = "1.3.6.1.5.5.7.3.4";
        let oids = |oids: &[&str]| ValidUses::Oids(oids.iter().map(ToString::to_string).collect());
        assert!(is_for_servers(&ValidUses::All));
        assert!(is_for_servers(&oids(&[MAIL, SERVER_AUTH])));
        assert!(!is_for_servers(&oids(&[MAIL])));
        // The user took every purpose away.
        assert!(!is_for_servers(&oids(&[])));
    }

    #[test]
    fn what_the_user_distrusts_is_not_among_them() {
        let trusted = certificates().unwrap().unwrap();
        let refused = CertStore::open_current_user("Disallowed").unwrap();
        assert!(
            refused
                .certs()
                .all(|certificate| !trusted.contains(certificate.to_der()))
        );
    }
}
