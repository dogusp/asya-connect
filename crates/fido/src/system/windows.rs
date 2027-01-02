//! Windows: everything goes through Windows' own service (`raw`), which shows its own windows. Most
//! troubles are told there, to the user, and come back here as a cancel.

use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_NOT_SUPPORTED, ERROR_TIMEOUT, NTE_DEVICE_NOT_FOUND, NTE_EXISTS,
    NTE_NOT_FOUND, NTE_NOT_SUPPORTED, NTE_TOKEN_KEYSET_STORAGE_FULL, NTE_USER_CANCELLED,
    WIN32_ERROR,
};
use windows_sys::core::HRESULT;

use crate::cancel::Cancel;
use crate::error::FidoError;
use crate::raw::{Asserted, FIRST, FIRST_WITH_SECRETS, Service, Signed};
use crate::request::{
    self, Added, Application, Conversation, Credential, Opened, Step, Window, is_credential_id,
    prf_salt,
};
use crate::signature::{SkSignature, SshSign};

pub(crate) fn add(
    application: &Application<'_>,
    existing: &[Credential<'_>],
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Added, FidoError> {
    let service = Service::load(FIRST_WITH_SECRETS).ok_or(FidoError::Unsupported)?;
    let salt = request::random()?;
    // A credential stored on the key takes the place of one with the same user, so each has its own.
    let user_id = request::random()?;
    ask.show(Step::SystemWindow);
    let made = service
        .make(application, existing, &user_id, window, cancel)
        .map_err(|result| error_of(result, cancel))?;
    let (id, stored) = (made.credential_id, made.stored);
    let secret = if !made.confirmed {
        Err(FidoError::NotCapable)
    } else if !is_credential_id(&id) {
        Err(FidoError::Misbehaves("its new credential"))
    } else {
        let credential = Credential {
            id: &id,
            salt: &salt,
        };
        open_with(&service, application, &[credential], window, cancel).map(|opened| opened.secret)
    };
    match secret {
        Ok(secret) => Ok(Added {
            credential_id: id,
            salt,
            secret,
            stored,
        }),
        Err(error) if stored => Err(FidoError::LeftBehind(Box::new(error))),
        Err(error) => Err(error),
    }
}

pub(crate) fn open(
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    let service = Service::load(FIRST_WITH_SECRETS).ok_or(FidoError::Unsupported)?;
    ask.show(Step::SystemWindow);
    open_with(&service, application, credentials, window, cancel)
}

pub(crate) fn sign(
    request: &SshSign<'_>,
    window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<SkSignature, FidoError> {
    let service = Service::load(FIRST).ok_or(FidoError::Unsupported)?;
    if cancel.is_cancelled() {
        return Err(FidoError::Cancelled);
    }
    ask.show(Step::SystemWindow);
    let signed =
        service
            .sign(request, window, cancel)
            .map_err(|result| match error_of(result, cancel) {
                FidoError::NotCapable => FidoError::CannotSign,
                other => other,
            })?;
    signature_of(&signed, request)
}

fn signature_of(signed: &Signed, request: &SshSign<'_>) -> Result<SkSignature, FidoError> {
    if signed.credential_id != request.key_handle {
        return Err(FidoError::NotThisKey);
    }
    request.read(&signed.data, &signed.signature)
}

fn open_with(
    service: &Service,
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    window: Window,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    if cancel.is_cancelled() {
        return Err(FidoError::Cancelled);
    }
    let salts: Vec<_> = credentials
        .iter()
        .map(|credential| prf_salt(credential.salt))
        .collect();
    let asserted = service
        .assert(application, credentials, &salts, window, cancel)
        .map_err(|result| error_of(result, cancel))?;
    opened(asserted, credentials)
}

fn opened(asserted: Asserted, credentials: &[Credential<'_>]) -> Result<Opened, FidoError> {
    if !asserted.user_verified {
        return Err(FidoError::Misbehaves("it did not verify its user"));
    }
    let index = credentials
        .iter()
        .position(|credential| credential.id == asserted.credential_id)
        .ok_or(FidoError::NotThisKey)?;
    let secret = asserted.secret.ok_or(FidoError::NotCapable)?;
    Ok(Opened { index, secret })
}

/// Windows doesn't say which keys are plugged in.
pub(crate) fn key_present() -> bool {
    false
}

/// `HRESULT_FROM_WIN32`.
const fn from_win32(code: WIN32_ERROR) -> HRESULT {
    (0x8007_0000 | code).cast_signed()
}

fn error_of(result: HRESULT, cancel: &Cancel) -> FidoError {
    const CANCELLED: HRESULT = from_win32(ERROR_CANCELLED);
    const TIMEOUT: HRESULT = from_win32(ERROR_TIMEOUT);
    const NOT_SUPPORTED: HRESULT = from_win32(ERROR_NOT_SUPPORTED);
    if cancel.is_cancelled() {
        return FidoError::Cancelled;
    }
    match result {
        NTE_USER_CANCELLED | CANCELLED => FidoError::Cancelled,
        TIMEOUT => FidoError::NotTouched,
        NTE_EXISTS => FidoError::AlreadyAdded(None),
        NTE_NOT_FOUND => FidoError::NotThisKey,
        NTE_DEVICE_NOT_FOUND => FidoError::NoKey,
        NTE_TOKEN_KEYSET_STORAGE_FULL => FidoError::Full,
        NTE_NOT_SUPPORTED | NOT_SUPPORTED => FidoError::NotCapable,
        code => FidoError::System(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::KeySecret;

    #[test]
    fn windows_errors_are_told_apart() {
        let cancel = Cancel::new();
        // The numbers of `winerror.h`.
        for (number, error) in [
            (0x8009_0036_u32, FidoError::Cancelled),
            (0x8007_04c7, FidoError::Cancelled),
            (0x8007_05b4, FidoError::NotTouched),
            (0x8009_000f, FidoError::AlreadyAdded(None)),
            (0x8009_0011, FidoError::NotThisKey),
            (0x8009_0035, FidoError::NoKey),
            (0x8009_0023, FidoError::Full),
            (0x8009_0029, FidoError::NotCapable),
            (0x8007_0032, FidoError::NotCapable),
            (
                0x8009_0027,
                FidoError::System(0x8009_0027_u32.cast_signed()),
            ),
        ] {
            assert_eq!(error_of(number.cast_signed(), &cancel), error, "{number:x}");
        }
        cancel.cancel();
        assert_eq!(error_of(-1, &cancel), FidoError::Cancelled);
    }

    #[test]
    fn what_windows_gives_is_checked() {
        let salt = [0; 32];
        let credentials = [
            Credential {
                id: &[1],
                salt: &salt,
            },
            Credential {
                id: &[2],
                salt: &salt,
            },
        ];
        let asserted = |id: u8, user_verified, secret: bool| Asserted {
            credential_id: vec![id],
            user_verified,
            secret: secret.then(|| KeySecret::from_slice(&[7; 32]).unwrap()),
        };
        let good = opened(asserted(2, true, true), &credentials).unwrap();
        assert_eq!((good.index, good.secret.expose()), (1, &[7; 32]));
        for (given, error) in [
            (asserted(3, true, true), FidoError::NotThisKey),
            (asserted(2, true, false), FidoError::NotCapable),
            (
                asserted(2, false, true),
                FidoError::Misbehaves("it did not verify its user"),
            ),
        ] {
            assert_eq!(opened(given, &credentials).err(), Some(error));
        }
    }

    #[test]
    fn a_signature_is_checked() {
        use sha2::{Digest, Sha256};

        use crate::signature::SkAlgorithm;

        let request = SshSign {
            application: "ssh:",
            key_handle: &[1; 64],
            message: b"what is signed",
            verify_user: false,
            algorithm: SkAlgorithm::Ed25519,
        };
        let mut signed = Signed {
            credential_id: vec![1; 64],
            data: [&Sha256::digest("ssh:")[..], &[1, 0, 0, 0, 9]].concat(),
            signature: vec![7; 64],
        };
        assert_eq!(signature_of(&signed, &request).unwrap().counter, 9);
        signed.credential_id = vec![2; 64];
        assert_eq!(signature_of(&signed, &request), Err(FidoError::NotThisKey));
    }

    /// The structures we give Windows are the ones of the version we claim: this asks for what nobody has
    /// and is cancelled at once, so no window stays.
    #[test]
    #[ignore = "opens a window of Windows for a moment"]
    fn a_cancelled_question_ends() {
        let salt = [0; 32];
        let cancel = Cancel::new();
        let other = cancel.clone();
        let waiting = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            other.cancel();
        });
        let service = Service::load(FIRST_WITH_SECRETS).unwrap();
        let result = open_with(
            &service,
            &Application {
                id: "example.org",
                name: "Example",
            },
            &[Credential {
                id: &[1; 64],
                salt: &salt,
            }],
            Window(None),
            &cancel,
        );
        waiting.join().unwrap();
        assert_eq!(result.err(), Some(FidoError::Cancelled));
    }
}
