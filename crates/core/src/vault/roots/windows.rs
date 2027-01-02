//! Windows: the certificate stores of the user.

use std::collections::BTreeSet;
use std::io;
use std::ptr;
use std::time::SystemTime;

use schannel::RawPointer;
use schannel::cert_context::{CertContext, ValidUses};
use schannel::cert_store::CertStore;
use windows_sys::Win32::Foundation::CRYPT_E_NOT_FOUND;
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID, CERT_DISALLOWED_FILETIME_PROP_ID,
    CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID, CERT_NOT_BEFORE_FILETIME_PROP_ID,
    CertGetCertificateContextProperty,
};

use super::marks::{Mark, Marks, is_withdrawn, without};

/// The purpose "identify a server" (RFC 5280 section 4.2.1.12, `id-kp-serverAuth`).
const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

/// What is in `ROOT`, valid now and for servers, not withdrawn by Microsoft ([`is_withdrawn`]), and not
/// in `Disallowed`. The user's stores show what the computer's and the domain's hold as well.
///
/// Microsoft withdraws an authority in two ways. Mostly the root stays in `ROOT` and gets a note beside
/// it, which is read here. Besides, Windows keeps a signed list of single certificates that are
/// distrusted everywhere: a list and no certificates, so `Disallowed` does not show what is on it, and
/// neither do we.
pub(super) fn certificates() -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    let roots = CertStore::open_current_user("ROOT")?;
    // If this one cannot be read, whom the user distrusts is not known.
    let refused = CertStore::open_current_user("Disallowed")?
        .certs()
        .map(|certificate| certificate.to_der().to_vec())
        .collect();
    let now = SystemTime::now();
    let trusted = roots
        .certs()
        .filter(|certificate| counts(certificate) && !is_withdrawn(&marks(certificate), now))
        .map(|certificate| certificate.to_der().to_vec())
        .collect();
    Ok(Some(without(trusted, &refused)))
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

fn marks(certificate: &CertContext) -> Marks {
    let mark = |property| mark(certificate, property);
    Marks {
        disallowed_from: mark(CERT_DISALLOWED_FILETIME_PROP_ID),
        disallowed_for: mark(CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID),
        not_before: mark(CERT_NOT_BEFORE_FILETIME_PROP_ID),
        not_before_for: mark(CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID),
    }
}

/// What the store notes about a certificate under the number `property`.
fn mark(certificate: &CertContext, property: u32) -> Mark {
    // SAFETY: the pointer is used only while `certificate`, which owns it, is borrowed.
    let context: *const CERT_CONTEXT = unsafe { certificate.as_ptr() }.cast_const().cast();
    let mut size = 0;
    // SAFETY: the context is alive; without a place for the value the call gives its size only.
    let there = unsafe {
        CertGetCertificateContextProperty(context, property, ptr::null_mut(), &raw mut size)
    };
    if there == 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(CRYPT_E_NOT_FOUND) => Mark::Absent,
            _ => Mark::Unreadable,
        };
    }
    let mut value = vec![0_u8; size as usize];
    // SAFETY: as above, and `value` has room for the `size` bytes that the call is told of.
    let read = unsafe {
        CertGetCertificateContextProperty(
            context,
            property,
            value.as_mut_ptr().cast(),
            &raw mut size,
        )
    };
    if read == 0 {
        return Mark::Unreadable;
    }
    value.truncate(size as usize);
    Mark::Is(value)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Cryptography::CERT_SHA1_HASH_PROP_ID;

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

    /// With a note that every certificate has, and one that none has.
    #[test]
    fn notes_are_read_from_the_store() {
        const NOBODYS: u32 = 0x8123;
        let roots = CertStore::open_current_user("ROOT").unwrap();
        let root = roots.certs().next().unwrap();
        let Mark::Is(hash) = mark(&root, CERT_SHA1_HASH_PROP_ID) else {
            panic!("no hash");
        };
        assert_eq!(hash.len(), 20);
        assert_eq!(mark(&root, NOBODYS), Mark::Absent);
    }

    /// This computer's own, whatever it has: none of them may be in what is passed on.
    #[test]
    fn what_this_computer_distrusts_is_not_among_them() {
        let trusted = certificates().unwrap().unwrap();
        let refused = CertStore::open_current_user("Disallowed").unwrap();
        for certificate in refused.certs() {
            assert!(!trusted.contains(certificate.to_der()));
        }
        let roots = CertStore::open_current_user("ROOT").unwrap();
        for root in roots.certs() {
            if is_withdrawn(&marks(&root), SystemTime::now()) {
                assert!(!trusted.contains(root.to_der()));
            }
        }
    }
}
