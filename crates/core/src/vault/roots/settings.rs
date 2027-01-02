//! What the trust settings of macOS say about an authority for TLS servers. Nothing here depends on
//! macOS, which reads them ([`super::sys`]), so it is tested everywhere.

/// What a setting is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Policy {
    /// It names no policy: everything.
    Any,
    /// Servers that are reached over TLS.
    TlsServer,
    /// Another one by its name, such as mail.
    Other,
    /// One that cannot be told.
    Unknown,
}

/// What a setting decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Trusted, as a root or like one.
    Trust,
    Deny,
    /// The system decides as if there were no setting.
    Unspecified,
    /// A value that no header knows, or no number.
    Unknown,
}

impl Verdict {
    /// `kSecTrustSettingsResult`; a setting without one means `TrustRoot` (`SecTrustSettings.h`).
    pub(super) fn from_result(result: Option<i64>) -> Self {
        match result {
            None | Some(1 | 2) => Self::Trust,
            Some(3) => Self::Deny,
            Some(4) => Self::Unspecified,
            Some(_) => Self::Unknown,
        }
    }
}

/// One setting of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Setting {
    pub(super) policy: Policy,
    /// It holds for one host, one program, one use of the key or one error only.
    pub(super) limited: bool,
    pub(super) verdict: Verdict,
}

impl Setting {
    /// One of which nothing can be told.
    pub(super) const UNKNOWN: Self = Self {
        policy: Policy::Unknown,
        limited: true,
        verdict: Verdict::Unknown,
    };
}

/// Whether the settings of one domain make the certificate an authority for every server. `None` when
/// they do not say: the next domain decides.
///
/// A certificate without a single setting is trusted for everything (`SecTrustSettings.h`: "an empty
/// Trust Settings array means always trust this certificate"). Otherwise:
///
/// - one setting that denies, or that says something unknown, is enough to distrust, wherever it stands
///   and however limited it is. We cannot apply it to one host or program alone;
/// - only a setting without any limit, for TLS servers or for everything, makes an authority. What was
///   trusted for one host would otherwise vouch for every server;
/// - a setting for another purpose, such as mail, says nothing here.
pub(super) fn decide(settings: &[Setting]) -> Option<bool> {
    if settings.is_empty() {
        return Some(true);
    }
    let for_tls = || settings.iter().filter(|one| one.policy != Policy::Other);
    if for_tls().any(|one| matches!(one.verdict, Verdict::Deny | Verdict::Unknown)) {
        return Some(false);
    }
    for_tls()
        .any(|one| one.verdict == Verdict::Trust && !one.limited && one.policy != Policy::Unknown)
        .then_some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn setting(policy: Policy, limited: bool, verdict: Verdict) -> Setting {
        Setting {
            policy,
            limited,
            verdict,
        }
    }

    const TLS: Setting = setting(Policy::TlsServer, false, Verdict::Trust);
    const ALL: Setting = setting(Policy::Any, false, Verdict::Trust);
    const LIMITED: Setting = setting(Policy::TlsServer, true, Verdict::Trust);
    const DENIED: Setting = setting(Policy::TlsServer, false, Verdict::Deny);
    const MAIL: Setting = setting(Policy::Other, false, Verdict::Trust);

    #[test]
    fn what_holds_for_every_server_makes_an_authority() {
        for settings in [&[][..], &[TLS], &[ALL], &[MAIL, TLS], &[LIMITED, TLS]] {
            assert_eq!(decide(settings), Some(true), "{settings:?}");
        }
    }

    #[test]
    fn what_is_trusted_for_one_host_or_program_is_no_authority() {
        let everything_limited = setting(Policy::Any, true, Verdict::Trust);
        for settings in [
            &[LIMITED][..],
            &[everything_limited],
            &[LIMITED, MAIL, everything_limited],
            &[MAIL],
            &[setting(Policy::Unknown, false, Verdict::Trust)],
            &[setting(Policy::TlsServer, false, Verdict::Unspecified)],
        ] {
            assert_eq!(decide(settings), None, "{settings:?}");
        }
    }

    #[test]
    fn one_that_denies_counts_wherever_it_stands() {
        for denied in [
            DENIED,
            setting(Policy::Any, false, Verdict::Deny),
            setting(Policy::TlsServer, true, Verdict::Deny),
            setting(Policy::Unknown, false, Verdict::Deny),
            setting(Policy::TlsServer, false, Verdict::Unknown),
            Setting::UNKNOWN,
        ] {
            for settings in [
                &[denied][..],
                &[TLS, denied],
                &[denied, ALL],
                &[ALL, MAIL, denied],
            ] {
                assert_eq!(decide(settings), Some(false), "{settings:?}");
            }
        }
        // Mail that is denied is no matter of servers.
        let mail = setting(Policy::Other, false, Verdict::Deny);
        assert_eq!(decide(&[mail, TLS]), Some(true));
        assert_eq!(decide(&[mail]), None);
    }

    #[test]
    fn an_unknown_result_is_no_trust() {
        for (result, verdict) in [
            (None, Verdict::Trust),
            (Some(1), Verdict::Trust),
            (Some(2), Verdict::Trust),
            (Some(3), Verdict::Deny),
            (Some(4), Verdict::Unspecified),
            (Some(0), Verdict::Unknown),
            (Some(5), Verdict::Unknown),
            (Some(-1), Verdict::Unknown),
            (Some(i64::from(u32::MAX) + 2), Verdict::Unknown),
        ] {
            assert_eq!(Verdict::from_result(result), verdict, "{result:?}");
        }
    }
}
