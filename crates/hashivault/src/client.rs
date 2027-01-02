//! The client: one connection to one Vault or OpenBao server, and the settings it was made with.

use std::borrow::Cow;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::address::{Namespace, VaultAddress};
use crate::error::{Error, ServerErrorKind};
use crate::json::{self, ErrorBody, ParseError};
use crate::text::ServerText;
use crate::tls::Trust;
use crate::transport::{Answer, Call, Timeouts, Transport};

/// Where and how to reach a server.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The server's address.
    pub address: VaultAddress,
    /// The namespace every request is made in (Vault Enterprise, OpenBao), if any.
    pub namespace: Option<Namespace>,
    /// The authorities the server's certificate must chain to (unused for `http://` addresses,
    /// which only reach this computer).
    pub trust: Trust,
    /// How long to wait.
    pub timeouts: Timeouts,
}

/// One HTTP/1.1 connection to a server, over a stream the caller connected.
///
/// The requests are methods in the modules that define them: KV ([`Client::kv_read`],
/// [`Client::kv_metadata`], [`Client::kv_list`]), SSH signing ([`Client::ssh_sign`],
/// [`Client::ssh_ca_public_key`]), sign-in and tokens ([`Client::sign_in_token`],
/// [`Client::sign_in_userpass`], [`Client::sign_in_ldap`], [`Client::lookup_self`],
/// [`Client::renew_self`], [`Client::revoke_self`]) and OIDC ([`Client::oidc_begin`],
/// [`Client::oidc_complete`]). Requests on one client are made one after another; dropping the
/// client closes the connection.
pub struct Client {
    config: ClientConfig,
    transport: Transport,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("address", &self.config.address)
            .field("namespace", &self.config.namespace)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Starts a client on `stream`, a connection to the server of `config.address` that the
    /// caller made (in Asya Connect, the socket the broker opened). The caller connects to
    /// [`VaultAddress::connect_target`](crate::VaultAddress::connect_target) and nothing else:
    /// in particular it never hands `localhost` to the system resolver, which may ask DNS, and
    /// for a plain `http://` address would send the token to whoever answered. For an `https`
    /// address the TLS handshake runs first, verifying the server's certificate for the
    /// address's host name against `config.trust`.
    ///
    /// # Errors
    /// [`Error::Tls`], [`Error::Timeout`] or [`Error::Connection`].
    pub async fn connect<S>(config: ClientConfig, stream: S) -> Result<Self, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let transport =
            Transport::open(&config.address, &config.trust, config.timeouts, stream).await?;
        Ok(Self { config, transport })
    }

    /// The server's address.
    #[must_use]
    pub fn address(&self) -> &VaultAddress {
        &self.config.address
    }

    pub(crate) async fn send(&mut self, call: Call<'_>) -> Result<Answer, Error> {
        self.transport
            .send(&self.config.address, self.config.namespace.as_ref(), call)
            .await
    }
}

impl ParseError {
    pub(crate) fn into_error(self) -> Error {
        match self {
            Self::TooDeep => Error::TooDeep,
            Self::Malformed(malformed) => Error::Malformed(malformed),
        }
    }
}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Self {
        error.into_error()
    }
}

/// Turns a status that is not a success into [`Error::Server`], with Vault's messages escaped
/// and bounded. A body that is not Vault's error JSON gives no messages, never its content, and
/// a 403 with such a body, or without a message, is not Vault's ([`ServerErrorKind::NotVault`]).
pub(crate) fn check_status(status: u16, body: &[u8]) -> Result<(), Error> {
    check(status, body, false)
}

/// As [`check_status`], for a request about the token itself: a 403 in which Vault says that the
/// token is invalid is [`ServerErrorKind::TokenInvalid`]. Only for those requests, as a sign-in
/// method may use the same words for what the user signs in with.
pub(crate) fn check_token_status(status: u16, body: &[u8]) -> Result<(), Error> {
    check(status, body, true)
}

fn check(status: u16, body: &[u8], about_token: bool) -> Result<(), Error> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let errors = json::parse::<ErrorBody<'_>>(body, "an error")
        .map(|parsed| parsed.errors)
        .unwrap_or_default();
    let kind = match status {
        403 if about_token && says_invalid(&errors) => ServerErrorKind::TokenInvalid,
        403 if !errors.is_empty() => ServerErrorKind::PermissionDenied,
        _ => ServerErrorKind::from_status(status),
    };
    Err(Error::Server {
        kind,
        status,
        messages: ServerText::from_messages(errors.iter().map(AsRef::as_ref)),
    })
}

/// Whether Vault's messages name a token that does not exist (any more). Vault joins two errors,
/// `permission denied` and `invalid token`, in one message with a line for each, both as list
/// items (`* `); a token that is alive but not allowed, or used from a network it is not bound
/// to, gets `permission denied` alone.
fn says_invalid(errors: &[Cow<'_, str>]) -> bool {
    let has = |wanted: &str| {
        errors
            .iter()
            .flat_map(|message| message.lines())
            .any(|line| line.trim().trim_start_matches("* ") == wanted)
    };
    has("permission denied") && has("invalid token")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_bodies_give_bounded_messages_only() {
        let error = check_status(400, br#"{"errors":["invalid \u001b[2J role"]}"#).unwrap_err();
        let Error::Server { messages, kind, .. } = &error else {
            panic!("{error:?}")
        };
        assert_eq!(*kind, ServerErrorKind::BadRequest);
        assert_eq!(messages.messages(), ["invalid \\u{1b}[2J role"]);
        let error = check_status(502, b"<html>proxy said hunter2</html>").unwrap_err();
        assert!(!error.to_string().contains("hunter2"));
        assert!(check_status(204, b"").is_ok());
    }

    fn kind(result: Result<(), Error>) -> ServerErrorKind {
        match result {
            Err(Error::Server { kind, .. }) => kind,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_a_403_with_vault_s_body_is_vault_s_refusal() {
        let denied = br#"{"errors":["permission denied"]}"#.as_slice();
        for check in [check_status, check_token_status] {
            assert_eq!(kind(check(403, denied)), ServerErrorKind::PermissionDenied);
            for body in [
                b"<html><h1>403 Forbidden</h1></html>".as_slice(),
                b"",
                b"{}",
                br#"{"message":"Forbidden"}"#,
                br#"{"errors":[]}"#,
                br#"{"errors":"permission denied"}"#,
                br#"{"errors":[{"code":1020}]}"#,
                br#"["permission denied"]"#,
            ] {
                assert_eq!(kind(check(403, body)), ServerErrorKind::NotVault);
            }
            // Vault has no 401 for a token, whatever the body looks like.
            for body in [denied, b"<html>sign in to the network</html>", b""] {
                assert_eq!(kind(check(401, body)), ServerErrorKind::NotVault);
            }
        }
    }

    #[test]
    fn a_dead_token_is_told_from_a_refused_one_where_vault_says_so() {
        // As `go-multierror` joins the two, in Vault 1.17 and later.
        let dead =
            br#"{"errors":["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]}"#;
        assert_eq!(
            kind(check_token_status(403, dead)),
            ServerErrorKind::TokenInvalid
        );
        // Said of something else, in a request that is not about the token.
        assert_eq!(
            kind(check_status(403, dead)),
            ServerErrorKind::PermissionDenied
        );
        for body in [
            br#"{"errors":["1 error occurred:\n\t* permission denied\n\n"]}"#.as_slice(),
            br#"{"errors":["invalid token"]}"#,
            br#"{"errors":["permission denied: not an invalid token"]}"#,
        ] {
            assert_eq!(
                kind(check_token_status(403, body)),
                ServerErrorKind::PermissionDenied
            );
        }
        assert_eq!(
            kind(check_token_status(500, dead)),
            ServerErrorKind::Internal
        );
    }
}
