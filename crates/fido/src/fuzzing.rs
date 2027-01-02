//! What the cargo-fuzz target `fido_answers` calls: everything that reads bytes of a key. Not part of the
//! interface.

use std::time::{Duration, Instant};

use p256::SecretKey;

use crate::cancel::Cancel;
use crate::channel::{Channel, Device, DeviceError, MAX_REPORT, Polled};
use crate::ctap::{self, Info, Retries};
use crate::pin::{Agreement, Protocol};
use crate::request::Application;
use crate::signature::{SkAlgorithm, SshSign};
use crate::{cbor, descriptor};

const APPLICATION: Application<'static> = Application {
    id: "example.org",
    name: "Example",
};

/// Reads `data` as one of a key's answers, after its first byte, which says as which.
///
/// # Panics
/// When something the crate promises does not hold.
pub fn answer(data: &[u8]) {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let protocol = if kind & 0x80 == 0 {
        Protocol::One
    } else {
        Protocol::Two
    };
    match kind & 0x0f {
        0 => _ = cbor::read(data),
        1 => {
            if let Ok(info) = Info::read(data) {
                assert!((4..=63).contains(&info.min_pin_chars));
                assert!(info.max_message >= 1024);
            }
        }
        2 => _ = Retries::read(data),
        3 => _ = ctap::read_key_agreement(protocol, data),
        4 => {
            if let Ok(id) = ctap::read_credential(data, &APPLICATION) {
                assert!((1..=1023).contains(&id.len()));
            }
        }
        5 => {
            if let Some(agreement) = agreement(protocol) {
                let _ = ctap::read_token(&agreement, data);
                let _ = ctap::read_secret(data, &APPLICATION, &[1; 16], &agreement);
            }
        }
        6 => _ = ctap::read_probe(data),
        7 => _ = descriptor::fido_reports(data),
        9 => {
            for algorithm in [SkAlgorithm::Ed25519, SkAlgorithm::EcdsaP256] {
                let request = SshSign {
                    application: APPLICATION.id,
                    key_handle: &[1; 16],
                    message: b"what is signed",
                    verify_user: kind & 0x80 != 0,
                    algorithm,
                };
                if let Ok(signed) = ctap::read_signature(data, &request) {
                    assert!(signed.flags & 1 != 0 && signed.signature.len() <= 72);
                }
            }
        }
        _ => reports(data),
    }
}

/// An agreement with fixed keys.
fn agreement(protocol: Protocol) -> Option<Agreement> {
    let secret = SecretKey::from_slice(&[1; 32]).ok()?;
    Agreement::from_secret(protocol, &secret, &secret.public_key()).ok()
}

/// Reads `data` as reports of 64 bytes, of which the first answers INIT.
fn reports(data: &[u8]) {
    let (chunks, _) = data.as_chunks::<MAX_REPORT>();
    let replay = Replay {
        reports: chunks.to_vec(),
        next: 0,
    };
    let now = Instant::now();
    let Ok(mut channel) = Channel::open(replay, now + Duration::from_secs(1), &Cancel::new())
    else {
        return;
    };
    if channel.start(ctap::get_info()).is_err() {
        return;
    }
    for _ in chunks {
        match channel.poll(Duration::ZERO) {
            Ok(Polled::Answer(answer)) => {
                assert!(answer.len() <= crate::channel::MAX_MESSAGE);
                let _ = Info::read(&answer);
            }
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

/// A key that sends what it was given. Its first report gets the nonce it was sent.
struct Replay {
    reports: Vec<[u8; MAX_REPORT]>,
    next: usize,
}

impl Device for Replay {
    fn lengths(&self) -> (usize, usize) {
        (MAX_REPORT, MAX_REPORT)
    }

    fn write(&mut self, report: &[u8]) -> Result<(), DeviceError> {
        if self.next == 0
            && let Some(first) = self.reports.first_mut()
            && let (Some(to), Some(nonce)) = (first.get_mut(7..15), report.get(7..15))
        {
            to.copy_from_slice(nonce);
        }
        Ok(())
    }

    fn read(
        &mut self,
        report: &mut [u8; MAX_REPORT],
        _wait: Duration,
    ) -> Result<Option<usize>, DeviceError> {
        let next = self.reports.get(self.next).ok_or(DeviceError::Gone)?;
        *report = *next;
        self.next += 1;
        Ok(Some(MAX_REPORT))
    }
}
