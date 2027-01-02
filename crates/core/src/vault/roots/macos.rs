//! macOS: the trust settings, which say for each certificate whether the user, whoever manages the
//! computer, or Apple trusts it, and for what.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ptr;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use security_framework::base::Error;
use security_framework::certificate::SecCertificate;
use security_framework::trust_settings::{Domain, TrustSettings};
use security_framework_sys::base::errSecSuccess;
use security_framework_sys::trust_settings::SecTrustSettingsCopyTrustSettings;

use super::settings::{Policy, Setting, Verdict, decide};

/// The user's settings come before those of the computer, and those before the system's
/// (`SecTrustSettings.h`).
const DOMAINS: [Domain; 3] = [Domain::User, Domain::Admin, Domain::System];

/// The keys of a setting (`SecTrustSettings.h`; each constant there is the text of its own name).
mod key {
    pub(super) const POLICY: &str = "kSecTrustSettingsPolicy";
    /// In no public header; the system writes it beside [`POLICY`].
    pub(super) const POLICY_NAME: &str = "kSecTrustSettingsPolicyName";
    pub(super) const RESULT: &str = "kSecTrustSettingsResult";
    /// What limits a setting: the host, the program, the use of the key, the error that is forgiven.
    pub(super) const LIMITS: [&str; 4] = [
        "kSecTrustSettingsPolicyString",
        "kSecTrustSettingsApplication",
        "kSecTrustSettingsKeyUsage",
        "kSecTrustSettingsAllowedError",
    ];
}

/// The name of the policy for TLS servers.
const TLS_SERVER: &str = "sslServer";

/// What is trusted as a root for every TLS server.
pub(super) fn certificates() -> io::Result<Option<BTreeSet<Vec<u8>>>> {
    let mut decided: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    for domain in DOMAINS {
        // If one cannot be read, what it distrusts is not known.
        for certificate in TrustSettings::new(domain)
            .iter()
            .map_err(io::Error::other)?
        {
            // Settings that cannot be read count as distrust.
            let decision = match settings(domain, &certificate) {
                Ok(settings) => decide(&settings),
                Err(_) => Some(false),
            };
            if let Some(trusted) = decision {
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

/// The settings that `domain` has for a certificate it lists. We read them ourselves:
/// `security-framework` gives the first that is about TLS, without what limits it and what comes after.
fn settings(domain: Domain, certificate: &SecCertificate) -> Result<Vec<Setting>, Error> {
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
    // SAFETY: the call succeeded, so this is an array, and ours to release ("Copy" in its name). What
    // is in it are objects of Core Foundation, as in every array the system makes.
    let settings = unsafe { CFArray::<CFType>::wrap_under_create_rule(settings) };
    Ok(settings
        .iter()
        .map(|one| {
            one.downcast::<CFDictionary>()
                .map_or(Setting::UNKNOWN, |one| setting(&one))
        })
        .collect())
}

fn setting(entries: &CFDictionary) -> Setting {
    let policy = match value(entries, key::POLICY_NAME) {
        Some(name) => match name.downcast::<CFString>() {
            Some(name) if name == TLS_SERVER => Policy::TlsServer,
            Some(_) => Policy::Other,
            None => Policy::Unknown,
        },
        None if value(entries, key::POLICY).is_some() => Policy::Unknown,
        None => Policy::Any,
    };
    let verdict = match value(entries, key::RESULT) {
        None => Verdict::from_result(None),
        Some(result) => result
            .downcast::<CFNumber>()
            .and_then(|result| result.to_i64())
            .map_or(Verdict::Unknown, |result| {
                Verdict::from_result(Some(result))
            }),
    };
    Setting {
        policy,
        limited: key::LIMITS
            .iter()
            .any(|limit| value(entries, limit).is_some()),
        verdict,
    }
}

fn value(entries: &CFDictionary, key: &str) -> Option<CFType> {
    let key = CFString::new(key);
    let value = entries.find(key.as_CFTypeRef())?;
    if value.is_null() {
        return None;
    }
    // SAFETY: the dictionary holds objects of Core Foundation and is alive, and the value is retained
    // for as long as the result lives.
    let value = unsafe { CFType::wrap_under_get_rule(*value) };
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(entries: &[(&str, CFType)]) -> Setting {
        let entries: Vec<(CFString, CFType)> = entries
            .iter()
            .map(|(key, value)| (CFString::new(key), value.clone()))
            .collect();
        setting(&CFDictionary::from_CFType_pairs(&entries).into_untyped())
    }

    fn text(text: &str) -> CFType {
        CFString::new(text).into_CFType()
    }

    fn number(number: i64) -> CFType {
        CFNumber::from(number).into_CFType()
    }

    #[test]
    fn a_setting_is_read_with_its_limits() {
        let tls = Setting {
            policy: Policy::TlsServer,
            limited: false,
            verdict: Verdict::Trust,
        };
        let name = (key::POLICY_NAME, text(TLS_SERVER));
        assert_eq!(read(&[name.clone()]), tls);
        assert_eq!(read(&[name.clone(), (key::RESULT, number(1))]), tls);
        assert_eq!(
            read(&[]),
            Setting {
                policy: Policy::Any,
                ..tls
            }
        );
        for limit in key::LIMITS {
            let limited = read(&[name.clone(), (limit, text("vault.example"))]);
            assert_eq!(
                limited,
                Setting {
                    limited: true,
                    ..tls
                },
                "{limit}"
            );
        }
        let verdict = |result| read(&[name.clone(), (key::RESULT, result)]).verdict;
        assert_eq!(verdict(number(3)), Verdict::Deny);
        assert_eq!(verdict(number(9)), Verdict::Unknown);
        assert_eq!(verdict(text("1")), Verdict::Unknown);
    }

    #[test]
    fn a_policy_that_is_not_named_is_unknown() {
        let policy = |entries: &[(&str, CFType)]| read(entries).policy;
        assert_eq!(policy(&[(key::POLICY_NAME, text("SMIME"))]), Policy::Other);
        assert_eq!(policy(&[(key::POLICY_NAME, number(1))]), Policy::Unknown);
        assert_eq!(policy(&[(key::POLICY, text("a policy"))]), Policy::Unknown);
    }

    #[test]
    fn apple_s_own_authorities_are_there() {
        assert!(certificates().unwrap().unwrap().len() > 50);
    }
}
