//! macOS: keys through IOKit (`raw`). A program that is not in the App Sandbox needs no entitlement for it;
//! in the sandbox it would be `com.apple.security.device.usb`.

use crate::cancel::Cancel;
use crate::client::{self, Keys, OpenError, Timing};
use crate::error::FidoError;
use crate::raw::{self, HidKey, Plugged};
use crate::request::{Added, Application, Conversation, Credential, Opened, Window, plain_name};
use crate::signature::{SkSignature, SshSign};

pub(crate) fn add(
    application: &Application<'_>,
    existing: &[Credential<'_>],
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Added, FidoError> {
    client::add(IoKit, Timing::USUAL, application, existing, ask, cancel)
}

pub(crate) fn open(
    application: &Application<'_>,
    credentials: &[Credential<'_>],
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<Opened, FidoError> {
    client::open(IoKit, Timing::USUAL, application, credentials, ask, cancel)
}

pub(crate) fn sign(
    request: &SshSign<'_>,
    _window: Window,
    ask: &mut dyn Conversation,
    cancel: &Cancel,
) -> Result<SkSignature, FidoError> {
    client::sign(IoKit, Timing::USUAL, request, ask, cancel)
}

pub(crate) fn key_present() -> bool {
    !raw::plugged().is_empty()
}

struct IoKit;

impl Keys for IoKit {
    type Place = Plugged;
    type Device = HidKey;

    fn list(&mut self) -> Result<Vec<Plugged>, FidoError> {
        Ok(raw::plugged())
    }

    fn name(&self, place: &Plugged) -> Option<String> {
        plain_name(&place.product()?)
    }

    fn open(&mut self, place: &Plugged) -> Result<HidKey, OpenError> {
        HidKey::open(place)
    }
}
