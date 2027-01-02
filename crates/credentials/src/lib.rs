//! Credentials in use: what a connection signs in with, from the name it gives to the secret that is
//! sent. Used by the main process only.
//!
//! - **Where a name leads** (`places`): a connection names a credential and never holds one
//!   (ARCHITECTURE section 3.1), and each user says alone what the name means. [`Places`] answers
//!   with the place to look, or with what is missing first ([`NotReady`]). It reads nothing and holds
//!   no secret. What the user allows is a name with the place it led to then ([`Places::permission`]),
//!   and a place is only given with the answer whether it may be sent from there ([`Places::find`]).
//! - **Using it** (docs/SSH.md section 5.3): [`Credentials::resolve`] gets what a connection signs in
//!   with from there, and asks the user for what is missing. A secret is fetched at the moment of use
//!   and never written anywhere.
//! - **Signing** ([`SigningKey::sign`]): private keys never leave this process. A key signs one thing
//!   alone, a request to sign in, and the bytes are put together here. It needs a [`ProvenSession`]: the
//!   host key that the user accepted signed the session.
//! - **The user's agent**: its keys sign in the same way ([`AgentKeys`]). Lent to a server it signs what
//!   that server wants, and [`ForwardedAgent`] says as much about it as the bytes prove ([`Purpose`]).
//!
//! # What is not trusted
//!
//! A key file may be anything and ask for any amount of work to open it; an agent is another program; a
//! worker may be in an attacker's hands, and what a server wants signed comes through it. Everything read
//! of them is bounded in size, memory and time. No error, note or `Debug` text has a secret in it.

mod agent;
mod algorithm;
mod error;
mod file;
mod forward;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod inspect;
mod key;
mod label;
mod offer;
mod places;
mod resolve;
mod session;
mod sign_in;
mod signed_data;
mod signing;
mod stores;
mod wire;

pub use agent::{AgentProblem, UsersAgent};
// The answers about a permission are the model's: it asks for them.
pub use asya_connect_model::{NotReady, Permission};
pub use error::{CredentialError, Note, ToKeep};
pub use file::{CertificateProblem, FileProblem};
pub use forward::{AgentRequest, ForwardedAgent, Shown, ShownKey};
pub use inspect::{InspectError, KeyFacts, inspect_key};
pub use key::{KeyProblem, MAX_FILE_BYTES};
pub use label::{KeyFrom, KeyLabel};
pub use offer::{AgentKeys, Offer};
pub use places::{
    CertificatePlace, Found, IfAllowed, Listed, ListedPlace, Meaning, OwnEntry, OwnNames, Places,
    WantedFor,
};
pub use resolve::{CredentialParts, Credentials};
pub use session::{NotProven, ProvenSession, userauth_bytes};
pub use sign_in::{Forwards, Resolved, SignIn, SignInBy, SignInWith, WhichAgent};
pub use signed_data::{Purpose, purpose};
pub use signing::{SignError, SigningKey, Touch};
pub use stores::{
    AskUser, BoxFuture, Choices, HashiCorpVault, KeepAs, KvAddress, OwnEntries, OwnVault,
    StoreError, Typed, VaultEntry,
};
