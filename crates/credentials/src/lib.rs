//! Credentials in use: what a connection signs in with, from the name it gives to the secret that is
//! sent. Used by the main process only.
//!
//! - **Where a name leads** (`places`): a connection names a credential and never holds one
//!   (ARCHITECTURE section 3.1), and each user says alone what the name means. [`Places`] answers
//!   with the place to look, or with what is missing first ([`NotReady`]). It reads nothing and holds
//!   no secret. What the user allows is a name with the place it led to then ([`Places::permission`]),
//!   and a place is only given with the answer whether it may be sent from there ([`Places::find`]).
//! - **Using it** (docs/SSH.md section 5.3): fetching the secret, key files, the SSH agent, signing
//!   and certificates are modules of their own beside it, on top of what [`Places`] answers.

mod places;

// The answers about a permission are the model's: it asks for them.
pub use asya_connect_model::{NotReady, Permission};
pub use places::{
    CertificatePlace, Found, IfAllowed, Listed, ListedPlace, Meaning, OwnEntry, OwnNames, Places,
    WantedFor,
};
