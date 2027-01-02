//! Windows: `webauthn.dll`, Windows' own service for security keys. It shows the windows for PIN and touch,
//! and speaks to the key itself; other programs have no access to one.
//!
//! The library is loaded when it is first needed and its functions are looked up, as Chromium and libfido2
//! do: it is not on every Windows, and what it can do is known from its version number. The declarations are
//! Microsoft's (`webauthn.h`), through `windows-sys`.

use std::ffi::{CStr, c_void};
use std::mem::transmute;
use std::ptr;
use std::slice;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HMODULE, HWND};
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_3,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
    WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER, WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS, WEBAUTHN_CRED_PROTECT_EXTENSION_IN,
    WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT, WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIAL_ATTESTATION,
    WEBAUTHN_CREDENTIAL_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CREDENTIALS,
    WEBAUTHN_CTAP_TRANSPORT_HYBRID, WEBAUTHN_EXTENSION, WEBAUTHN_EXTENSIONS,
    WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT, WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
    WEBAUTHN_HASH_ALGORITHM_SHA_256, WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES,
    WEBAUTHN_RP_ENTITY_INFORMATION, WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_ENTITY_INFORMATION, WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR, w};
use zeroize::Zeroize;

use crate::cancel::Cancel;
use crate::request::{Application, CLIENT_DATA, Credential, USER_NAME, Window};
use crate::secret::KeySecret;
use crate::signature::SshSign;

/// The first version that gives a secret: assertions of structure version 3, `pHmacSecret`.
pub(crate) const FIRST_WITH_SECRETS: u32 = 4;
/// The first version of all, which signs.
pub(crate) const FIRST: u32 = 1;
/// The first version with `bEnablePrf`: secrets from credentials that are not stored on the key.
const FIRST_WITH_PRF: u32 = 6;
/// How long Windows' windows stay open. The PIN is typed in this time too.
const TIMEOUT_MS: u32 = 120_000;
/// `userVerificationRequired`: a credential that shows itself only to a user the key has verified.
const PROTECT_LEVEL: u32 = 3;
/// In the authenticator data: the user was verified.
const USER_VERIFIED: u8 = 0x04;
/// How often a cancel is looked for, and then told to Windows again until the operation ends: one that is
/// told before Windows has begun is lost.
const WATCH: Duration = Duration::from_millis(100);

type GetApiVersion = unsafe extern "system" fn() -> u32;
type MakeCredential = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type GetAssertion = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAttestation = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertion = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type GetCancellationId = unsafe extern "system" fn(*mut GUID) -> HRESULT;
type CancelOperation = unsafe extern "system" fn(*const GUID) -> HRESULT;

/// Windows' service for security keys.
pub(crate) struct Service {
    version: u32,
    make_credential: MakeCredential,
    get_assertion: GetAssertion,
    free_attestation: FreeAttestation,
    free_assertion: FreeAssertion,
    get_cancellation_id: GetCancellationId,
    cancel_operation: CancelOperation,
}

/// A credential Windows made.
pub(crate) struct Made {
    pub(crate) credential_id: Vec<u8>,
    /// The key confirmed `hmac-secret` and the protection asked for.
    pub(crate) confirmed: bool,
    /// The key or phone stores it, and it stays there.
    pub(crate) stored: bool,
}

/// A secret Windows got.
pub(crate) struct Asserted {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) user_verified: bool,
    pub(crate) secret: Option<KeySecret>,
}

/// An assertion as it is, for SSH.
pub(crate) struct Signed {
    pub(crate) credential_id: Vec<u8>,
    pub(crate) data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// A count or length for Windows. Everything counted here is far below the limit.
fn count(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(0)
}

/// The window to show Windows' own in front of: the caller's, or the one the user looks at.
fn handle(window: Window) -> HWND {
    match window.0 {
        Some(handle) => handle as HWND,
        // SAFETY: no conditions.
        None => unsafe { GetForegroundWindow() },
    }
}

/// What Windows hashes, whatever it holds.
fn client_data(data: &[u8]) -> WEBAUTHN_CLIENT_DATA {
    WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: count(data.len()),
        // Only read, whatever the declaration says.
        pbClientDataJSON: data.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    }
}

/// The ids of `credentials`, which they borrow.
fn list(credentials: &[Credential<'_>]) -> Vec<WEBAUTHN_CREDENTIAL> {
    credentials
        .iter()
        .map(|credential| WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: count(credential.id.len()),
            pbId: credential.id.as_ptr().cast_mut(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect()
}

/// The bytes Windows gives with a length; none for a null pointer.
///
/// # Safety
/// `bytes` is null or has `length` readable bytes.
unsafe fn copy(bytes: *const u8, length: u32) -> Vec<u8> {
    match usize::try_from(length) {
        // SAFETY: as the caller says.
        Ok(length) if !bytes.is_null() => unsafe { slice::from_raw_parts(bytes, length) }.to_vec(),
        _ => Vec::new(),
    }
}

/// Whether a name of an extension is `name`.
///
/// # Safety
/// Both are null or end in a zero.
unsafe fn is_name(found: PCWSTR, name: PCWSTR) -> bool {
    if found.is_null() || name.is_null() {
        return false;
    }
    let mut at = 0;
    loop {
        // SAFETY: neither has ended before `at`.
        let (a, b) = unsafe { (*found.add(at), *name.add(at)) };
        if a != b {
            return false;
        }
        if a == 0 {
            return true;
        }
        at += 1;
    }
}

/// The number an extension answered with: a BOOL or a DWORD, both of four bytes.
///
/// # Safety
/// `extensions` is as Windows gave it, and not freed yet.
unsafe fn extension(extensions: &WEBAUTHN_EXTENSIONS, name: PCWSTR) -> Option<u32> {
    if extensions.pExtensions.is_null() {
        return None;
    }
    let length = usize::try_from(extensions.cExtensions).ok()?;
    // SAFETY: Windows gives as many as it says.
    let found = unsafe { slice::from_raw_parts(extensions.pExtensions, length) }
        .iter()
        // SAFETY: names end in a zero.
        .find(|extension| unsafe { is_name(extension.pwszExtensionIdentifier, name) })?;
    (found.cbExtension == 4 && !found.pvExtension.is_null())
        // SAFETY: four bytes are there, as just checked; nothing is said of their alignment.
        .then(|| unsafe { found.pvExtension.cast::<u32>().read_unaligned() })
}

impl Service {
    /// Loads it; `None` when this Windows has none, or one older than version `first`.
    pub(crate) fn load(first: u32) -> Option<Self> {
        // SAFETY: the name ends in a zero; only Windows' own folder is searched. The library stays loaded.
        let library = unsafe {
            LoadLibraryExW(
                w!("webauthn.dll"),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if library.is_null() {
            return None;
        }
        // SAFETY: the types are those of `webauthn.h` for these names.
        unsafe {
            let version = transmute::<Function, GetApiVersion>(find(
                library,
                c"WebAuthNGetApiVersionNumber",
            )?)();
            if version < first {
                return None;
            }
            Some(Self {
                version,
                make_credential: transmute::<Function, MakeCredential>(find(
                    library,
                    c"WebAuthNAuthenticatorMakeCredential",
                )?),
                get_assertion: transmute::<Function, GetAssertion>(find(
                    library,
                    c"WebAuthNAuthenticatorGetAssertion",
                )?),
                free_attestation: transmute::<Function, FreeAttestation>(find(
                    library,
                    c"WebAuthNFreeCredentialAttestation",
                )?),
                free_assertion: transmute::<Function, FreeAssertion>(find(
                    library,
                    c"WebAuthNFreeAssertion",
                )?),
                get_cancellation_id: transmute::<Function, GetCancellationId>(find(
                    library,
                    c"WebAuthNGetCancellationId",
                )?),
                cancel_operation: transmute::<Function, CancelOperation>(find(
                    library,
                    c"WebAuthNCancelCurrentOperation",
                )?),
            })
        }
    }

    /// Makes a credential on a key that holds none of `existing`.
    pub(crate) fn make(
        &self,
        application: &Application<'_>,
        existing: &[Credential<'_>],
        user_id: &[u8; 32],
        window: Window,
        cancel: &Cancel,
    ) -> Result<Made, HRESULT> {
        let (id, name, user) = (
            wide(application.id),
            wide(application.name),
            wide(USER_NAME),
        );
        let application = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: id.as_ptr(),
            pwszName: name.as_ptr(),
            pwszIcon: ptr::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: count(user_id.len()),
            pbId: user_id.as_ptr().cast_mut(),
            pwszName: user.as_ptr(),
            pwszIcon: ptr::null(),
            pwszDisplayName: user.as_ptr(),
        };
        let mut algorithm = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
            dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
        };
        let algorithms = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: 1,
            pCredentialParameters: &raw mut algorithm,
        };
        let client_data = client_data(CLIENT_DATA);
        let mut wanted: BOOL = 1;
        let mut protection = WEBAUTHN_CRED_PROTECT_EXTENSION_IN {
            dwCredProtect: PROTECT_LEVEL,
            bRequireCredProtect: 1,
        };
        let mut extensions = [
            WEBAUTHN_EXTENSION {
                pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
                cbExtension: count(size_of::<BOOL>()),
                pvExtension: (&raw mut wanted).cast::<c_void>(),
            },
            WEBAUTHN_EXTENSION {
                pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
                cbExtension: count(size_of::<WEBAUTHN_CRED_PROTECT_EXTENSION_IN>()),
                pvExtension: (&raw mut protection).cast::<c_void>(),
            },
        ];
        let mut excluded = list(existing);
        let with_prf = self.version >= FIRST_WITH_PRF;
        let mut made: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = ptr::null_mut();
        let result = self.cancellable(cancel, |id| {
            let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
                dwVersion: if with_prf {
                    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_6
                } else {
                    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5
                },
                dwTimeoutMilliseconds: TIMEOUT_MS,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: count(excluded.len()),
                    pCredentials: excluded.as_mut_ptr(),
                },
                Extensions: WEBAUTHN_EXTENSIONS {
                    cExtensions: count(extensions.len()),
                    pExtensions: extensions.as_mut_ptr(),
                },
                dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                // Before `bEnablePrf`, Windows passes `hmac-secret` on for stored credentials only.
                bRequireResidentKey: BOOL::from(!with_prf),
                dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
                dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                pCancellationId: id,
                bEnablePrf: BOOL::from(with_prf),
                ..Default::default()
            };
            // SAFETY: every structure and what it points to is alive until the call returns, each has the
            // version this Windows knows, and `made` is ours to be filled.
            unsafe {
                (self.make_credential)(
                    handle(window),
                    &raw const application,
                    &raw const user,
                    &raw const algorithms,
                    &raw const client_data,
                    &raw const options,
                    &raw mut made,
                )
            }
        });
        // SAFETY: null, or what the call gave, which is freed below and not before.
        let Some(attestation) = (unsafe { made.as_ref() }).filter(|_| result >= 0) else {
            return Err(failure(result));
        };
        // SAFETY: the lengths and pointers are Windows', and what they point to lives until it is freed,
        // once, after everything was copied. Every version of the structure has these fields.
        unsafe {
            let hmac_secret = extension(
                &attestation.Extensions,
                WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            );
            let protect = extension(
                &attestation.Extensions,
                WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT,
            );
            let credential_id = copy(attestation.pbCredentialId, attestation.cbCredentialId);
            // The transport is in the structure from its version 3 on, the other from 4. A phone stores
            // every credential, whatever it says.
            let stored = !with_prf
                || (attestation.dwVersion >= 4 && attestation.bResidentKey != 0)
                || (attestation.dwVersion >= 3
                    && attestation.dwUsedTransport & WEBAUTHN_CTAP_TRANSPORT_HYBRID != 0);
            (self.free_attestation)(made);
            Ok(Made {
                stored,
                credential_id,
                confirmed: hmac_secret.is_some_and(|value| value != 0)
                    && protect == Some(PROTECT_LEVEL),
            })
        }
    }

    /// Gets the secret of whichever of `credentials` the user's key holds, each for its own salt as the key
    /// itself takes it.
    pub(crate) fn assert(
        &self,
        application: &Application<'_>,
        credentials: &[Credential<'_>],
        salts: &[[u8; 32]],
        window: Window,
        cancel: &Cancel,
    ) -> Result<Asserted, HRESULT> {
        let id = wide(application.id);
        let client_data = client_data(CLIENT_DATA);
        let mut allowed = list(credentials);
        let mut salts: Vec<_> = salts
            .iter()
            .map(|salt| WEBAUTHN_HMAC_SECRET_SALT {
                cbFirst: count(salt.len()),
                pbFirst: salt.as_ptr().cast_mut(),
                cbSecond: 0,
                pbSecond: ptr::null_mut(),
            })
            .collect();
        let mut by_credential: Vec<_> = credentials
            .iter()
            .zip(&mut salts)
            .map(|(credential, salt)| WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT {
                cbCredID: count(credential.id.len()),
                pbCredID: credential.id.as_ptr().cast_mut(),
                pHmacSecretSalt: ptr::from_mut(salt),
            })
            .collect();
        let mut values = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
            pGlobalHmacSalt: ptr::null_mut(),
            cCredWithHmacSecretSaltList: count(by_credential.len()),
            pCredWithHmacSecretSaltList: by_credential.as_mut_ptr(),
        };
        let mut given: *mut WEBAUTHN_ASSERTION = ptr::null_mut();
        let result = self.cancellable(cancel, |cancellation| {
            let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
                dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
                dwTimeoutMilliseconds: TIMEOUT_MS,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: count(allowed.len()),
                    pCredentials: allowed.as_mut_ptr(),
                },
                dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
                // The salts are as the key takes them: Windows is not to hash them again.
                dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
                pCancellationId: cancellation,
                pHmacSecretSaltValues: &raw mut values,
                ..Default::default()
            };
            // SAFETY: as in `make`.
            unsafe {
                (self.get_assertion)(
                    handle(window),
                    id.as_ptr(),
                    &raw const client_data,
                    &raw const options,
                    &raw mut given,
                )
            }
        });
        // SAFETY: null, or what the call gave, which is freed below and not before.
        let Some(assertion) = (unsafe { given.as_ref() }).filter(|_| result >= 0) else {
            return Err(failure(result));
        };
        // SAFETY: as in `make`. The secret is in the structure from its version 3 on, which a service of
        // version 4 gives; it is Windows' memory, which we may write to until it is freed.
        unsafe {
            let credential_id = copy(assertion.Credential.pbId, assertion.Credential.cbId);
            let data = copy(assertion.pbAuthenticatorData, assertion.cbAuthenticatorData);
            let mut secret = None;
            if assertion.dwVersion >= 3
                && let Some(salt) = assertion.pHmacSecret.as_ref()
                && !salt.pbFirst.is_null()
                && let Ok(length) = usize::try_from(salt.cbFirst)
            {
                let bytes = slice::from_raw_parts_mut(salt.pbFirst, length);
                secret = KeySecret::from_slice(bytes);
                bytes.zeroize();
            }
            (self.free_assertion)(given);
            Ok(Asserted {
                credential_id,
                user_verified: data.get(32).is_some_and(|flags| flags & USER_VERIFIED != 0),
                secret,
            })
        }
    }

    /// Has the key that holds an SSH key sign.
    pub(crate) fn sign(
        &self,
        request: &SshSign<'_>,
        window: Window,
        cancel: &Cancel,
    ) -> Result<Signed, HRESULT> {
        let id = wide(request.application);
        let client_data = client_data(request.message);
        let mut key = WEBAUTHN_CREDENTIAL {
            dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
            cbId: count(request.key_handle.len()),
            pbId: request.key_handle.as_ptr().cast_mut(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        };
        let mut given: *mut WEBAUTHN_ASSERTION = ptr::null_mut();
        let result = self.cancellable(cancel, |cancellation| {
            let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
                // The first with a cancellation, which every service knows.
                dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_3,
                dwTimeoutMilliseconds: TIMEOUT_MS,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: 1,
                    pCredentials: &raw mut key,
                },
                dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                dwUserVerificationRequirement: if request.verify_user {
                    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
                } else {
                    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
                },
                pCancellationId: cancellation,
                ..Default::default()
            };
            // SAFETY: as in `make`.
            unsafe {
                (self.get_assertion)(
                    handle(window),
                    id.as_ptr(),
                    &raw const client_data,
                    &raw const options,
                    &raw mut given,
                )
            }
        });
        // SAFETY: null, or what the call gave, which is freed below and not before.
        let Some(assertion) = (unsafe { given.as_ref() }).filter(|_| result >= 0) else {
            return Err(failure(result));
        };
        // SAFETY: as in `make`.
        unsafe {
            let signed = Signed {
                credential_id: copy(assertion.Credential.pbId, assertion.Credential.cbId),
                data: copy(assertion.pbAuthenticatorData, assertion.cbAuthenticatorData),
                signature: copy(assertion.pbSignature, assertion.cbSignature),
            };
            (self.free_assertion)(given);
            Ok(signed)
        }
    }

    /// Runs `operation`, which gets the id it can be cancelled by, and ends it when `cancel` says so.
    fn cancellable(
        &self,
        cancel: &Cancel,
        operation: impl FnOnce(*mut GUID) -> HRESULT,
    ) -> HRESULT {
        let mut id = GUID::from_u128(0);
        // SAFETY: `id` is ours to be filled.
        let result = unsafe { (self.get_cancellation_id)(&raw mut id) };
        if result < 0 {
            return result;
        }
        let watched = id;
        let cancel_operation = self.cancel_operation;
        let (running, ended) = mpsc::channel::<()>();
        thread::scope(|scope| {
            let watch = move || {
                while ended.recv_timeout(WATCH) == Err(RecvTimeoutError::Timeout) {
                    if cancel.is_cancelled() {
                        // SAFETY: `watched` is this thread's own. It names this operation and no other.
                        unsafe { cancel_operation(&raw const watched) };
                    }
                }
            };
            if thread::Builder::new()
                .name("fido-cancel".to_owned())
                .spawn_scoped(scope, watch)
                .is_err()
            {
                return E_OUTOFMEMORY;
            }
            let result = operation(&raw mut id);
            drop(running);
            result
        })
    }
}

/// No thread could be started.
const E_OUTOFMEMORY: HRESULT = 0x8007_000e_u32.cast_signed();
/// `E_UNEXPECTED`: a success that gave nothing.
const E_UNEXPECTED: HRESULT = 0x8000_ffff_u32.cast_signed();

fn failure(result: HRESULT) -> HRESULT {
    if result < 0 { result } else { E_UNEXPECTED }
}

/// A function of a library before its type is known.
type Function = unsafe extern "system" fn() -> isize;

/// # Safety
/// `library` is loaded.
unsafe fn find(library: HMODULE, name: &CStr) -> Option<Function> {
    // SAFETY: as the caller says; the name ends in a zero.
    unsafe { GetProcAddress(library, name.as_ptr().cast()) }
}
