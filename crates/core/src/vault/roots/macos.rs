//! macOS: the trust settings, which say for each certificate whether the user, whoever manages the
//! computer, or Apple trusts it, and for what.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ptr;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFType, TCFType};
use security_framework::base::Error;
use security_framework::certificate::SecCertificate;
use security_framework::trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate};
use security_framework_sys::base::errSecSuccess;
use security_framework_sys::trust_settings::SecTrustSettingsCopyTrustSettings;

/// The user's settings come before those of the computer, and those before the system's
/// (`SecTrustSettings.h`).
const DOMAINS: [Domain; 3] = [Domain::User, Domain::Admin, Domain::System];

/// What is trusted as a root for TLS servers.
pub(super) fn certificates() -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    let mut decided: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    for domain in DOMAINS {
        let settings = TrustSettings::new(domain);
        // If one cannot be read, what it distrusts is not known.
        for certificate in settings.iter().map_err(io::Error::other)? {
            if let Some(trusted) = decision(&settings, domain, &certificate) {
                decided.entry(certificate.to_der()).or_insert(trusted);
            }
        }
    }
    let trusted = decided
        .into_iter()
        .filter_map(|(certificate, trusted)| trusted.then_some(certificate))
        .collect();
    Ok(Some(trusted))
}

/// What one domain says about a certificate it lists. What cannot be read counts as distrust.
fn decision(
    settings: &TrustSettings,
    domain: Domain,
    certificate: &SecCertificate,
) -> Option<bool> {
    let (Ok(for_tls), Ok(count)) = (
        settings.tls_trust_settings_for_certificate(certificate),
        count_settings(domain, certificate),
    ) else {
        return Some(false);
    };
    decide(for_tls, count)
}

/// `for_tls` is what the settings for TLS say, `count` how many settings there are for anything.
/// `None` when they say nothing about TLS: the next domain decides.
///
/// A certificate without a single setting is trusted for everything (`SecTrustSettings.h`: "an empty
/// Trust Settings array means always trust this certificate"). One with settings for other purposes
/// only, such as mail, is not. The library gives `None` for both, so the settings are counted.
fn decide(for_tls: Option<TrustSettingsForCertificate>, count: usize) -> Option<bool> {
    use TrustSettingsForCertificate::{Deny, Invalid, TrustAsRoot, TrustRoot, Unspecified};
    match for_tls {
        Some(TrustRoot | TrustAsRoot) => Some(true),
        Some(Deny | Invalid) => Some(false),
        Some(Unspecified) => None,
        None => (count == 0).then_some(true),
    }
}

/// How many settings `domain` has for a certificate it lists.
fn count_settings(domain: Domain, certificate: &SecCertificate) -> Result<usize, Error> {
    let mut settings: CFArrayRef = ptr::null();
    // SAFETY: the certificate is alive for the call, and the place for the answer is valid.
    let status = unsafe {
        SecTrustSettingsCopyTrustSettings(
            certificate.as_concrete_TypeRef(),
            domain.into(),
            &raw mut settings,
        )
    };
    if status != errSecSuccess || settings.is_null() {
        return Err(Error::from_code(status));
    }
    // SAFETY: the call succeeded, so this is an array, and ours to release ("Copy" in its name).
    let settings = unsafe { CFArray::<CFType>::wrap_under_create_rule(settings) };
    Ok(usize::try_from(settings.len()).unwrap_or(usize::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_trusted_for_mail_alone_is_no_authority_for_servers() {
        use TrustSettingsForCertificate::{Deny, Invalid, TrustAsRoot, TrustRoot, Unspecified};
        for (for_tls, count, decided) in [
            (None, 0, Some(true)),
            (None, 1, None),
            (Some(TrustRoot), 1, Some(true)),
            (Some(TrustAsRoot), 3, Some(true)),
            (Some(Deny), 1, Some(false)),
            (Some(Invalid), 1, Some(false)),
            (Some(Unspecified), 1, None),
        ] {
            assert_eq!(decide(for_tls, count), decided, "{for_tls:?} {count}");
        }
    }

    #[test]
    fn apple_s_own_authorities_are_there() {
        assert!(certificates().unwrap().unwrap().len() > 50);
    }
}
