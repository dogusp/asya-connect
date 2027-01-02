//! Everything that can go wrong with a key, each told apart.

/// Why a security key gave no secret or no signature. None of the texts holds anything a key sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FidoError {
    /// No key was plugged in in the time given.
    #[error("no security key was found")]
    NoKey,
    /// The key holds none of the credentials asked for.
    #[error("this is not one of the security keys asked for")]
    NotThisKey,
    /// The key holds one of the existing credentials: which one, by its place in the list. `None` on
    /// Windows, which doesn't tell.
    #[error("this security key was added already")]
    AlreadyAdded(Option<usize>),
    /// The key lacks `hmac-secret` or `credProtect`, or speaks only U2F.
    #[error("this security key can't give a secret: it lacks hmac-secret or credProtect")]
    NotCapable,
    /// The key can't sign for SSH: it speaks only U2F, or can't verify its user where the SSH key wants that.
    #[error("this security key can't sign for SSH here")]
    CannotSign,
    /// The key has no PIN. One has to be set first.
    #[error("this security key has no PIN")]
    NoPin,
    /// The key wants its PIN changed before it does anything else.
    #[error("the security key's PIN must be changed first")]
    PinMustChange,
    /// Three wrong PINs in a row: the key has to be taken out and put in again.
    #[error("the security key has to be taken out and put in again before the next try")]
    TakeOut,
    /// No tries are left: only a reset opens the key again, which erases it.
    #[error("the security key has locked itself")]
    Locked,
    /// Nobody touched the key in time.
    #[error("nobody touched the security key")]
    NotTouched,
    /// The key was taken out in the middle.
    #[error("the security key was taken out")]
    Removed,
    /// The key asked for its PIN, and nobody gave it in two minutes.
    #[error("nobody gave the security key's PIN")]
    NoPinGiven,
    /// A credential was made that the key or phone stores, and then something failed: why, and that the
    /// credential is still there. It opens nothing.
    #[error("{0}; an entry made for Asya Connect may be left on the security key or phone")]
    LeftBehind(Box<FidoError>),
    /// The system doesn't let this user open the key (on Linux, a missing udev rule).
    #[error("no right to use the security key")]
    NoAccess,
    /// Another program is using the key.
    #[error("another program is using the security key")]
    InUse,
    /// The caller's [`Cancel`](crate::Cancel), a PIN that was not given, or Cancel in Windows' window.
    #[error("cancelled")]
    Cancelled,
    /// The user refused on the key itself.
    #[error("refused on the security key")]
    Refused,
    /// The key has no room for another credential.
    #[error("the security key has no room left")]
    Full,
    /// This system can't do it: a Windows without a WebAuthn service, or for a secret with one older than
    /// version 4.
    #[error("this system can't use a security key for this")]
    Unsupported,
    /// The random number generator of the system failed.
    #[error("the system's random number generator failed")]
    Random,
    /// The caller's values are outside the limits.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    /// The key answered something it may not, or nothing at all.
    #[error("the security key misbehaves: {0}")]
    Misbehaves(&'static str),
    /// The system failed, with its own number (`errno`, `IOReturn` or `HRESULT`).
    #[error("the system failed with {0:#x}")]
    System(i32),
}
