//! The days between which an authority's own certificate is valid. Certificate verification leaves them
//! out: for WebPKI an authority is a name and a key (RFC 5280 section 6.1.1 d), and `rustls-webpki`
//! reads no more of it. So an authority that ran out would be trusted for ever.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use der::asn1::{GeneralizedTime, UtcTime};
use der::{Reader, SliceReader, Tag};

/// Whether `certificate` is valid at `now`, by its own dates. Not when they cannot be read.
pub(super) fn is_valid_at(certificate: &[u8], now: SystemTime) -> bool {
    let Ok(now) = now.duration_since(UNIX_EPOCH) else {
        return false;
    };
    // `notAfter` is the last second of it (RFC 5280 section 4.1.2.5).
    validity(certificate).is_ok_and(|(from, to)| from <= now && now.as_secs() <= to.as_secs())
}

/// `notBefore` and `notAfter`, since 1970. What is not needed is stepped over, and what it holds is for
/// `rustls-webpki` to judge.
fn validity(certificate: &[u8]) -> Result<(Duration, Duration), der::Error> {
    let mut reader = SliceReader::new(certificate)?;
    let dates = reader.sequence::<_, _, der::Error>(in_certificate)?;
    reader.finish()?;
    Ok(dates)
}

fn in_certificate(certificate: &mut SliceReader<'_>) -> Result<(Duration, Duration), der::Error> {
    let dates = certificate.sequence::<_, _, der::Error>(in_body)?;
    step_over_the_rest(certificate)?;
    Ok(dates)
}

fn in_body(body: &mut SliceReader<'_>) -> Result<(Duration, Duration), der::Error> {
    // A certificate of version 1 has no version.
    if matches!(Tag::peek(body)?, Tag::ContextSpecific { .. }) {
        body.tlv_bytes()?;
    }
    // The serial number, the algorithm and the issuer.
    for _ in 0..3 {
        body.tlv_bytes()?;
    }
    let dates = body.sequence::<_, _, der::Error>(in_validity)?;
    step_over_the_rest(body)?;
    Ok(dates)
}

fn in_validity(validity: &mut SliceReader<'_>) -> Result<(Duration, Duration), der::Error> {
    Ok((time(validity)?, time(validity)?))
}

fn step_over_the_rest(reader: &mut SliceReader<'_>) -> Result<(), der::Error> {
    let rest = reader.remaining_len();
    reader.read_slice(rest).map(|_| ())
}

/// RFC 5280 section 4.1.2.5: the short form up to 2049, the long one after that.
fn time(reader: &mut SliceReader<'_>) -> Result<Duration, der::Error> {
    if Tag::peek(reader)? == Tag::UtcTime {
        Ok(reader.decode::<UtcTime>()?.to_unix_duration())
    } else {
        Ok(reader.decode::<GeneralizedTime>()?.to_unix_duration())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::tls::tests::ca_valid;

    /// Midnight of 2000-01-01 and of 2001-01-01, and a day.
    const Y2000: u64 = 946_684_800;
    const Y2001: u64 = 978_307_200;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_certificate_is_valid_from_its_first_to_its_last_second() {
        let ca = ca_valid((2000, 1, 1), (2001, 1, 1));
        for (now, valid) in [
            (Y2000 - 1, false),
            (Y2000, true),
            (Y2001, true),
            (Y2001 + 1, false),
        ] {
            assert_eq!(is_valid_at(ca.der(), at(now)), valid, "{now}");
        }
        assert!(is_valid_at(
            ca.der(),
            at(Y2001) + Duration::from_millis(999)
        ));
        assert!(!is_valid_at(ca.der(), UNIX_EPOCH - Duration::from_secs(1)));
    }

    #[test]
    fn both_forms_of_a_date_are_read() {
        // 2049 in the short form, 2050 in the long one.
        let ca = ca_valid((2049, 1, 1), (2050, 1, 1));
        let (from, to) = validity(ca.der()).unwrap();
        assert_eq!(from.as_secs(), 2_493_072_000);
        assert_eq!(to.as_secs(), 2_524_608_000);
    }

    #[test]
    fn a_certificate_of_version_1_is_read() {
        // An empty serial number, algorithm and issuer, the dates, and a name and key as empty.
        let dates = b"\x30\x1e\x17\x0d000101000000Z\x17\x0d010101000000Z";
        let mut body = b"\x02\x01\x01\x30\x00\x30\x00".to_vec();
        body.extend_from_slice(dates);
        body.extend_from_slice(b"\x30\x00\x30\x00");
        let mut certificate = vec![0x30, u8::try_from(body.len() + 2).unwrap()];
        certificate.push(0x30);
        certificate.push(u8::try_from(body.len()).unwrap());
        certificate.extend_from_slice(&body);
        let (from, to) = validity(&certificate).unwrap();
        assert_eq!((from.as_secs(), to.as_secs()), (Y2000, Y2001));
        // Something after it is no certificate any more.
        certificate.push(0);
        assert!(validity(&certificate).is_err());
    }

    #[test]
    fn a_certificate_cut_short_is_valid_never() {
        let ca = ca_valid((2000, 1, 1), (2001, 1, 1));
        for len in 0..ca.der().len() {
            assert!(!is_valid_at(&ca.der()[..len], at(Y2000)), "{len}");
        }
    }

    proptest! {
        #[test]
        fn bytes_of_any_kind_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = is_valid_at(&bytes, at(Y2000));
        }

        #[test]
        fn a_changed_byte_never_panics(at_byte in any::<prop::sample::Index>(), byte in any::<u8>()) {
            let mut ca = ca_valid((2000, 1, 1), (2001, 1, 1)).der().to_vec();
            let changed = at_byte.index(ca.len());
            ca[changed] = byte;
            let _ = is_valid_at(&ca, at(Y2000));
        }
    }
}
