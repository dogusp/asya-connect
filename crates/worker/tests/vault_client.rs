//! The vault-client helper, driven by the main process's [`VaultClient`] exactly as Asya Connect
//! drives it: the real `asya-connect-worker` executable against an in-process fake Vault on the
//! loopback address (plain HTTP and TLS, modelled on `asya-connect-hashivault`'s own fake server),
//! and the test worker for helpers that misbehave or try to break out of their confinement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asya_connect_broker::{AttemptFailure, Broker, BrokerConfig, ConnectError, ListenError};
use asya_connect_core::{
    AccountEvent, KeptToken, KeptTokens, OpenLinkFailed, ProcessError, Prompting, RenewalPace,
    Resumed, ServerTrust, TokenOrigin, TokenStore, TokenStoreError, UrlOpener, VAULT_REFUSED_RETRY,
    VAULT_RENEWAL_RETRY, VaultAccount, VaultAccountError, VaultClient, VaultClientConfig,
    VaultClientError, VaultServer, VaultTimeouts, WorkerExit,
};
use asya_connect_hashivault::oidc::{CallbackHost, RedirectUri};
use asya_connect_hashivault::{
    KvEntry, MountPath, Name, Namespace, SecretPath, SecretText, SecretValue, SignRequest,
    Timeouts, TokenType, VaultAddress, VaultToken,
};
use asya_connect_hostkeys::PublicKey;
use asya_connect_ipc::vault::{
    CertificateInfo, KvField, PasswordMethod, ServerProblem, TlsProblem, VaultAnswer, VaultFailure,
    VersionInfo,
};
use asya_connect_ipc::{BoundedString, BoundedVec, FatalKind, WipedText};
use asya_connect_platform::secrets::SecretStoreError;
use asya_connect_platform::values::WebLink;
use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ssh_key::PrivateKey;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------------------------
// The fake server

/// One request the fake server saw.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// The fake's answer: status, body.
type Reply = (u16, Vec<u8>);
type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

fn json(status: u16, body: serde_json::Value) -> Reply {
    (status, serde_json::to_vec(&body).unwrap())
}

/// A fake Vault listening on `127.0.0.1`, with TLS when `tls` is given.
struct FakeVault {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
    /// How many of them are over.
    closed: Arc<AtomicUsize>,
}

impl FakeVault {
    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn fake_vault(handler: Handler, tls: Option<tokio_rustls::TlsAcceptor>) -> FakeVault {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let (log, count, over) = (
        Arc::clone(&seen),
        Arc::clone(&connections),
        Arc::clone(&closed),
    );
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            let (handler, log, tls) = (Arc::clone(&handler), Arc::clone(&log), tls.clone());
            let over = Arc::clone(&over);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    let log = Arc::clone(&log);
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await.unwrap().to_bytes().to_vec();
                        let request = Seen {
                            method: parts.method.to_string(),
                            target: parts.uri.to_string(),
                            headers: parts.headers,
                            body,
                        };
                        let (status, body) = handler(&request);
                        log.lock().unwrap().push(request);
                        let mut response = Response::new(Full::new(Bytes::from(body)));
                        *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                match tls {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), service)
                                .await;
                        }
                    }
                    None => {
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    }
                }
                over.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    FakeVault {
        addr,
        seen,
        connections,
        closed,
    }
}

/// A server that answers nothing in particular: for helpers that never talk to it.
async fn idle_vault() -> FakeVault {
    fake_vault(Arc::new(|_| json(500, serde_json::json!({}))), None).await
}

// ---------------------------------------------------------------------------------------------
// The client

fn timeouts() -> VaultTimeouts {
    VaultTimeouts {
        start: Duration::from_secs(10),
        server: Timeouts {
            handshake: Duration::from_secs(5),
            request: Duration::from_secs(5),
        },
        shutdown_grace: Duration::from_secs(2),
    }
}

fn client_for(program: &Path, timeouts: VaultTimeouts) -> VaultClient {
    let manager = common::manager(common::fast_timeouts());
    let broker = Broker::new(BrokerConfig::default(), manager.resolver())
        .expect("a valid broker configuration");
    let program =
        asya_connect_sandbox::WorkerProgram::open(program).expect("the worker program opens");
    VaultClient::new(
        program,
        broker,
        VaultClientConfig {
            timeouts,
            ..VaultClientConfig::default()
        },
    )
    .expect("a valid configuration")
}

/// The client Asya Connect ships: the real helper.
fn client() -> VaultClient {
    client_for(&common::worker_program(), timeouts())
}

/// A client whose helper misbehaves as `behaviour` (and answers with `answer`, if given).
fn misbehaving(behaviour: &str, answer: Option<&[u8]>) -> (tempfile::TempDir, VaultClient) {
    let (folder, program) = common::test_worker(behaviour);
    if let Some(answer) = answer {
        common::give(&folder, answer);
    }
    let client = client_for(&program, timeouts());
    (folder, client)
}

fn server(address: &str) -> VaultServer {
    VaultServer {
        address: VaultAddress::parse(address).unwrap(),
        namespace: None,
        trust: ServerTrust::System,
    }
}

fn http_server(fake: &FakeVault) -> VaultServer {
    server(&format!("http://{}", fake.addr))
}

fn token(text: &str) -> VaultToken {
    VaultToken::new(SecretText::copy_from(text)).unwrap()
}

fn mount(text: &str) -> MountPath {
    MountPath::parse(text).unwrap()
}

fn path(text: &str) -> SecretPath {
    SecretPath::parse(text).unwrap()
}

fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    seen.headers.get(name).and_then(|v| v.to_str().ok())
}

/// The text of a helper's protocol break, or a panic naming what came instead.
fn protocol_break<T: std::fmt::Debug>(result: Result<T, VaultClientError>) -> String {
    match result {
        Err(VaultClientError::Protocol { what }) => what,
        other => panic!("expected a protocol break, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// KV

fn kv_answer() -> Reply {
    json(
        200,
        serde_json::json!({"data": {
            "data": {"password": "pa55-word", "config": {"port": 5432}, "note\u{1b}[31m": "x"},
            "metadata": {"version": 4, "created_time": "2026-12-22T10:00:00Z", "deletion_time": "",
                         "destroyed": false, "custom_metadata": {"owner": "dba\u{202e}"}}
        }}),
    )
}

#[tokio::test]
async fn a_kv_read_goes_through_the_helper_with_the_token_in_its_header_only() {
    let fake = fake_vault(Arc::new(|_| kv_answer()), None).await;
    let mut server = http_server(&fake);
    server.namespace = Some(Namespace::parse("team/prod").unwrap());
    let secret = client()
        .kv_read(
            &server,
            &token("hvs.reader"),
            &mount("kv"),
            &path("db/admin"),
            Some(4),
        )
        .await
        .unwrap();

    let requests = fake.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "GET");
    assert_eq!(request.target, "/v1/kv/data/db/admin?version=4");
    assert_eq!(header(request, "x-vault-token"), Some("hvs.reader"));
    // Vault's own client sends a namespace with its trailing slash.
    assert_eq!(header(request, "x-vault-namespace"), Some("team/prod/"));
    assert_eq!(header(request, "x-vault-request"), Some("true"));

    match secret.fields.get("password") {
        Some(SecretValue::Text(text)) => assert_eq!(text.expose_secret(), "pa55-word"),
        other => panic!("{other:?}"),
    }
    match secret.fields.get("config") {
        Some(SecretValue::Json(text)) => assert_eq!(text.expose_secret(), r#"{"port":5432}"#),
        other => panic!("{other:?}"),
    }
    assert_eq!(secret.version.version, 4);
    // Names and metadata from the server arrive as plain text: nothing a terminal or the
    // interface would interpret.
    for name in secret.fields.keys() {
        assert!(!name.contains('\u{1b}'), "{name:?}");
    }
    let owner = secret.version.custom_metadata.get("owner").unwrap();
    assert!(!owner.contains('\u{202e}'), "{owner:?}");
}

#[tokio::test]
async fn metadata_and_listing() {
    let fake = fake_vault(
        Arc::new(|seen| {
            if seen.target.ends_with("?list=true") {
                json(200, serde_json::json!({"data": {"keys": ["db/", "web"]}}))
            } else {
                json(
                    200,
                    serde_json::json!({"data": {
                        "current_version": 2, "oldest_version": 1, "max_versions": 0,
                        "created_time": "2026-12-01T00:00:00Z", "updated_time": "2026-12-22T00:00:00Z",
                        "custom_metadata": null,
                        "versions": {
                            "1": {"created_time": "2026-12-01T00:00:00Z", "deletion_time": "", "destroyed": true},
                            "2": {"created_time": "2026-12-22T00:00:00Z", "deletion_time": "", "destroyed": false}
                        }
                    }}),
                )
            }
        }),
        None,
    )
    .await;
    let (client, server, reader) = (client(), http_server(&fake), token("hvs.reader"));
    let entries = client
        .kv_list(&server, &reader, &mount("secret"), &path("team"))
        .await
        .unwrap();
    assert_eq!(
        entries,
        vec![KvEntry::Folder("db".into()), KvEntry::Secret("web".into())]
    );
    let metadata = client
        .kv_metadata(&server, &reader, &mount("secret"), &path("team/web"))
        .await
        .unwrap();
    assert_eq!(metadata.current_version, 2);
    assert!(metadata.versions[&1].destroyed);
    assert!(!metadata.versions[&2].destroyed);
}

#[tokio::test]
async fn server_errors_are_typed_and_their_text_plain() {
    let fake = fake_vault(
        Arc::new(|_| {
            json(
                403,
                serde_json::json!({"errors": ["permission denied\u{1b}]0;owned\u{7}"]}),
            )
        }),
        None,
    )
    .await;
    let error = client()
        .kv_read(
            &http_server(&fake),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap_err();
    match &error {
        VaultClientError::Vault(VaultFailure::Server { kind, status, .. }) => {
            assert_eq!(*kind, ServerProblem::PermissionDenied);
            assert_eq!(*status, 403);
        }
        other => panic!("{other:?}"),
    }
    let shown = error.to_string();
    assert!(shown.starts_with("permission denied (HTTP 403)"), "{shown}");
    assert!(
        !shown.contains('\u{1b}') && !shown.contains('\u{7}'),
        "{shown}"
    );
}

#[tokio::test]
async fn a_server_that_is_not_there_is_a_connect_error() {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let error = client()
        .kv_read(
            &server(&format!("http://127.0.0.1:{port}")),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap_err();
    match error {
        VaultClientError::Connect(ConnectError::Unreachable(unreachable)) => {
            let failures: Vec<_> = unreachable.tried().map(|a| a.failure).collect();
            assert_eq!(failures, [AttemptFailure::Refused]);
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tokens

#[tokio::test]
async fn a_password_sign_in_then_lookup_renew_and_revoke() {
    let fake = fake_vault(
        Arc::new(|seen| match (seen.method.as_str(), seen.target.as_str()) {
            ("POST", "/v1/auth/userpass/login/alice") => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 3600,
                                            "renewable": true, "token_type": "service"}}),
            ),
            ("GET", "/v1/auth/token/lookup-self") => json(
                200,
                serde_json::json!({"data": {"ttl": 3500, "renewable": true, "type": "service",
                                            "display_name": "userpass-alice\u{1b}[1m"}}),
            ),
            ("POST", "/v1/auth/token/renew-self") => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 600,
                                            "renewable": true}}),
            ),
            ("POST", "/v1/auth/token/revoke-self") => (204, Vec::new()),
            _ => json(404, serde_json::json!({"errors": []})),
        }),
        None,
    )
    .await;
    let (client, server) = (client(), http_server(&fake));
    let password = SecretText::copy_from("correct horse");
    let signed_in = client
        .sign_in_password(
            &server,
            PasswordMethod::Userpass,
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &password,
        )
        .await
        .unwrap();
    assert_eq!(signed_in.token.expose_secret(), "hvs.alice");
    assert_eq!(signed_in.lease.ttl(), Duration::from_secs(3600));
    assert_eq!(signed_in.token_type, TokenType::Service);

    let status = client.lookup_self(&server, &signed_in.token).await.unwrap();
    assert_eq!(status.lease.ttl(), Duration::from_secs(3500));
    assert!(!status.display_name.contains('\u{1b}'));
    assert!(status.display_name.starts_with("userpass-alice"));

    let renewed = client
        .renew_self(&server, &signed_in.token, Some(Duration::from_secs(3600)))
        .await
        .unwrap();
    assert!(renewed.capped, "600 s of the 3600 asked");
    client.revoke_self(&server, &signed_in.token).await.unwrap();

    let requests = fake.requests();
    // The password only in the sign-in's body, the token only in the headers of the others.
    let login = &requests[0];
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&login.body).unwrap()["password"],
        "correct horse"
    );
    assert_eq!(header(login, "x-vault-token"), None);
    for request in &requests[1..] {
        assert_eq!(header(request, "x-vault-token"), Some("hvs.alice"));
        assert!(!String::from_utf8_lossy(&request.body).contains("correct horse"));
    }
    let renew: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(renew["increment"], "3600s");
    // A connection per request, as each runs in its own helper.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 4);
}

// ---------------------------------------------------------------------------------------------
// SSH certificates

fn ssh_key(seed: u8) -> PrivateKey {
    PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[seed; 32])),
        "",
    )
    .unwrap()
}

fn public(private: &PrivateKey) -> PublicKey {
    PublicKey::from_wire(&private.public_key().to_bytes().unwrap()).unwrap()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const SERIAL: u64 = 0xc73f_26d2_3402_76aa;

/// A user certificate for `user` signed by `ca`, valid around now.
fn certificate(user: &PrivateKey, ca: &PrivateKey, principals: &[&str]) -> ssh_key::Certificate {
    let now = unix_now();
    let mut builder = Builder::new(
        [7u8; 16],
        user.public_key().key_data().clone(),
        now - 30,
        now + 600,
    )
    .unwrap();
    builder.serial(SERIAL).unwrap();
    builder.key_id("vault-userpass-alice").unwrap();
    builder.cert_type(CertType::User).unwrap();
    for principal in principals {
        builder.valid_principal(*principal).unwrap();
    }
    builder.extension("permit-pty", "").unwrap();
    builder.sign(ca).unwrap()
}

#[tokio::test]
async fn a_signed_certificate_is_checked_in_the_helper_and_again_in_the_main_process() {
    let (user, ca) = (ssh_key(1), ssh_key(2));
    let line = certificate(&user, &ca, &["alice"]).to_openssh().unwrap();
    let ca_line = ca.public_key().to_openssh().unwrap();
    let fake = fake_vault(
        Arc::new(move |seen| {
            if seen.target == "/v1/ssh-client-signer/public_key" {
                (200, format!("{ca_line}\n").into_bytes())
            } else {
                json(
                    200,
                    serde_json::json!({"data": {"serial_number": "c7:3f:26:d2:34:02:76:aa",
                                                "signed_key": format!("{line}\n")}}),
                )
            }
        }),
        None,
    )
    .await;
    let (client, server) = (client(), http_server(&fake));
    let signer = mount("ssh-client-signer");
    let ca_key = client.ssh_ca_public_key(&server, &signer).await.unwrap();
    assert_eq!(ca_key, public(&ca));

    let request = SignRequest::new(public(&user), vec!["alice".into()]);
    let role = Name::parse("asya-connect").unwrap();
    let signed = client
        .ssh_sign(
            &server,
            &token("hvs.signer"),
            &signer,
            &role,
            &request,
            Some(&ca_key),
        )
        .await
        .unwrap();
    assert_eq!(signed.serial(), SERIAL);
    assert_eq!(signed.principals(), ["alice"]);
    let body: serde_json::Value = serde_json::from_slice(&fake.requests()[1].body).unwrap();
    assert_eq!(body["valid_principals"], "alice");
    assert_eq!(body["cert_type"], "user");

    // Another CA than the one expected: refused (by the helper, before the main process).
    let error = client
        .ssh_sign(
            &server,
            &token("hvs.signer"),
            &signer,
            &role,
            &request,
            Some(&public(&user)),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::Vault(VaultFailure::Certificate(_))),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// TLS

struct TestCa {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

fn test_ca(name: &str) -> TestCa {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let certificate = params.self_signed(&key).unwrap();
    TestCa {
        pem: certificate.pem(),
        issuer: rcgen::Issuer::new(params, key),
    }
}

fn acceptor(ca: &TestCa, names: &[&str]) -> tokio_rustls::TlsAcceptor {
    let key = rcgen::KeyPair::generate().unwrap();
    let params =
        rcgen::CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .unwrap();
    let certificate = params.signed_by(&key, &ca.issuer).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn lookup_answer() -> Handler {
    Arc::new(|_| {
        json(
            200,
            serde_json::json!({"data": {"ttl": 0, "renewable": false, "type": "service"}}),
        )
    })
}

#[tokio::test]
async fn tls_is_verified_against_the_users_ca_by_name_and_by_address() {
    let ca = test_ca("Asya Connect test CA");
    let fake = fake_vault(
        lookup_answer(),
        Some(acceptor(&ca, &["localhost", "127.0.0.1"])),
    )
    .await;
    let client = client();
    let port = fake.addr.port();
    for address in [
        format!("https://localhost:{port}"),
        format!("https://127.0.0.1:{port}"),
    ] {
        let mut server = server(&address);
        server.trust = ServerTrust::CaFile(ca.pem.clone().into_bytes());
        let status = client.lookup_self(&server, &token("hvs.root")).await;
        assert!(status.is_ok(), "{address}: {status:?}");
    }

    // The system's store does not know the test CA; another CA is not this one.
    let error = client
        .lookup_self(
            &server(&format!("https://localhost:{port}")),
            &token("hvs.root"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::UnknownIssuer))
        ),
        "{error:?}"
    );
    let mut other = server(&format!("https://localhost:{port}"));
    other.trust = ServerTrust::CaFile(test_ca("another test CA").pem.into_bytes());
    let error = client
        .lookup_self(&other, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::UnknownIssuer))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_ca_file_above_its_bound_is_refused_before_any_connection() {
    let fake = idle_vault().await;
    let mut server = server(&format!("https://127.0.0.1:{}", fake.addr.port()));
    server.trust = ServerTrust::CaFile(vec![b'A'; asya_connect_ipc::vault::MAX_CA_FILE_BYTES + 1]);
    let error = client()
        .lookup_self(&server, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::OutOfBounds { what: "CA file" }),
        "{error:?}"
    );
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let ca = test_ca("Asya Connect test CA");
    let fake = fake_vault(lookup_answer(), Some(acceptor(&ca, &["vault.example"]))).await;
    let mut server = server(&format!("https://127.0.0.1:{}", fake.addr.port()));
    server.trust = ServerTrust::CaFile(ca.pem.into_bytes());
    let error = client()
        .lookup_self(&server, &token("hvs.root"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            VaultClientError::Vault(VaultFailure::Tls(TlsProblem::WrongName))
        ),
        "{error:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// OIDC

/// A fake Vault's OIDC role `dev` on mount `oidc`, for `redirect`.
fn oidc_vault(redirect: String) -> Handler {
    let nonce = Arc::new(Mutex::new(String::new()));
    Arc::new(move |request| {
        if request.target == "/v1/auth/oidc/oidc/auth_url" {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["redirect_uri"], redirect.as_str());
            *nonce.lock().unwrap() = body["client_nonce"].as_str().unwrap().to_owned();
            let auth_url = format!(
                "https://idp.example/auth?client_id=vault&state=st-42&nonce=n&redirect_uri={}",
                redirect.replace(':', "%3A").replace('/', "%2F")
            );
            return json(200, serde_json::json!({"data": {"auth_url": auth_url}}));
        }
        let expected = format!(
            "/v1/auth/oidc/oidc/callback?state=st-42&code=the-code&client_nonce={}",
            nonce.lock().unwrap()
        );
        if request.target == expected {
            json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.oidc", "lease_duration": 3600,
                                            "renewable": true}}),
            )
        } else {
            json(400, serde_json::json!({"errors": ["invalid client_nonce"]}))
        }
    })
}

/// A browser that records what it was asked to open and comes back to the callback, as the
/// identity provider would send it, unless `stay_away`.
struct Browser {
    opened: Arc<Mutex<Vec<String>>>,
    callback: Option<(u16, String)>,
}

impl UrlOpener for Browser {
    fn open(
        &self,
        link: WebLink,
    ) -> Pin<Box<dyn Future<Output = Result<(), OpenLinkFailed>> + Send + '_>> {
        self.opened.lock().unwrap().push(link.as_str().to_owned());
        if let Some((port, host)) = self.callback.clone() {
            tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let request = format!(
                    "GET /oidc/callback?state=st-42&code=the-code HTTP/1.1\r\nHost: {host}\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.unwrap();
                assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");
            });
        }
        Box::pin(async { Ok(()) })
    }
}

/// A port nobody listens on right now.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn an_oidc_sign_in_through_the_helper_from_start_to_end() {
    for host in [CallbackHost::Ipv4Loopback, CallbackHost::Localhost] {
        let port = free_port();
        let redirect = RedirectUri::new(host, port).unwrap();
        let fake = fake_vault(oidc_vault(redirect.as_string()), None).await;
        let opened = Arc::new(Mutex::new(Vec::new()));
        let host_header = match host {
            CallbackHost::Ipv4Loopback => format!("127.0.0.1:{port}"),
            CallbackHost::Localhost => format!("localhost:{port}"),
        };
        let browser = Browser {
            opened: Arc::clone(&opened),
            callback: Some((port, host_header)),
        };
        let signed_in = client()
            .sign_in_oidc(
                &http_server(&fake),
                &mount("oidc"),
                Some(&Name::parse("dev").unwrap()),
                redirect,
                Duration::from_secs(30),
                &browser,
            )
            .await
            .unwrap();
        assert_eq!(signed_in.token.expose_secret(), "hvs.oidc");
        let opened = opened.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert!(opened[0].starts_with("https://idp.example/auth?"));
        // Begun on the first connection, completed on a second the broker made.
        assert_eq!(fake.connections.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn a_sign_in_whose_port_is_taken_fails_before_any_helper() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let fake = idle_vault().await;
    let browser = Browser {
        opened: Arc::default(),
        callback: None,
    };
    let error = client()
        .sign_in_oidc(
            &http_server(&fake),
            &mount("oidc"),
            None,
            RedirectUri::new(CallbackHost::Ipv4Loopback, port).unwrap(),
            Duration::from_secs(5),
            &browser,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::Listen(ListenError::InUse { .. })),
        "{error:?}"
    );
    assert!(browser.opened.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// The account

/// What one item of a keyring holds: its text, which may not be a token, and where it is from.
type Item = (String, TokenOrigin);

/// Items kept in memory, as the Secret Service keeps them: the first is the default keyring's.
#[derive(Default, Clone)]
struct MemoryStore(Arc<Mutex<Vec<Item>>>, Arc<Keyring>);

impl MemoryStore {
    /// A store that holds `items`.
    fn with(items: &[(&str, TokenOrigin)]) -> Self {
        let items = items
            .iter()
            .map(|(text, origin)| ((*text).to_owned(), *origin));
        Self(Arc::new(Mutex::new(items.collect())), Arc::default())
    }
}

/// How storing a token goes wrong: without an answer.
#[derive(Debug, Clone, Copy)]
struct StoreFault {
    /// It never returns; otherwise it returns that the time is over.
    hangs: bool,
    /// The token is stored all the same.
    stores: bool,
    /// The keyring says nothing in the background from then on.
    silences: bool,
}

/// What can be wrong with the keyring, and what it saw.
#[derive(Default)]
struct Keyring {
    /// Locked: in the background an error, otherwise a prompt that the user dismisses.
    locked: AtomicBool,
    /// Nothing can be deleted.
    stuck: AtomicBool,
    /// Loads in the background time out.
    silent: AtomicBool,
    /// Loads in the background never answer.
    hanging: AtomicBool,
    /// A load is hanging now.
    hangs_now: AtomicBool,
    /// Whether one was when each token was stored.
    hung_at_store: Mutex<Vec<bool>>,
    /// What goes wrong with each token stored.
    fault: Mutex<Option<StoreFault>>,
    /// A load that may ask waits for the user, who does not answer.
    asking: AtomicBool,
    /// One is waiting, or was when it was cancelled.
    asks_now: AtomicBool,
    /// A store is hanging, or was when it was cancelled.
    store_hangs: AtomicBool,
    /// Tokens in another keyring, whose prompt the user dismisses.
    elsewhere: AtomicUsize,
    /// The items lock between the search and the read, and can be deleted right after.
    relocks: AtomicBool,
    /// Every call, with what it was allowed to ask.
    calls: Mutex<Vec<(&'static str, Prompting)>>,
}

impl Keyring {
    fn set(flag: &AtomicBool, value: bool) {
        flag.store(value, Ordering::SeqCst);
    }

    fn call(&self, name: &'static str, prompting: Prompting) -> Result<(), TokenStoreError> {
        self.calls.lock().unwrap().push((name, prompting));
        if prompting == Prompting::Never && self.silent.load(Ordering::SeqCst) {
            return Err(SecretStoreError::TimedOut.into());
        }
        if !self.locked.load(Ordering::SeqCst) {
            return Ok(());
        }
        Err(Self::refusal(prompting))
    }

    /// What a locked keyring answers.
    fn refusal(prompting: Prompting) -> TokenStoreError {
        match prompting {
            Prompting::Never => SecretStoreError::Locked,
            Prompting::Allowed => SecretStoreError::Dismissed,
        }
        .into()
    }
}

/// Says that a hanging load is over when it is dropped.
struct Hanging<'a>(&'a AtomicBool);

impl Drop for Hanging<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// An item read as a token.
fn read((text, origin): &Item) -> Result<KeptToken, TokenStoreError> {
    let token =
        VaultToken::new(SecretText::copy_from(text)).map_err(|_| TokenStoreError::NotAToken)?;
    Ok(KeptToken {
        token,
        origin: *origin,
    })
}

impl TokenStore for MemoryStore {
    async fn load(
        &self,
        _server: &VaultServer,
        prompting: Prompting,
    ) -> Result<Option<KeptToken>, TokenStoreError> {
        self.1.call("load", prompting)?;
        if prompting == Prompting::Never && self.1.hanging.load(Ordering::SeqCst) {
            self.1.hangs_now.store(true, Ordering::SeqCst);
            let _hanging = Hanging(&self.1.hangs_now);
            std::future::pending::<()>().await;
        }
        if prompting == Prompting::Allowed && self.1.asking.load(Ordering::SeqCst) {
            Keyring::set(&self.1.asks_now, true);
            std::future::pending::<()>().await;
        }
        let items = self.0.lock().unwrap();
        if items.is_empty() && self.1.elsewhere.load(Ordering::SeqCst) > 0 {
            return Err(Keyring::refusal(prompting));
        }
        items.first().map(read).transpose()
    }
    async fn load_all(
        &self,
        _server: &VaultServer,
        prompting: Prompting,
    ) -> Result<KeptTokens, TokenStoreError> {
        self.1.call("load_all", prompting)?;
        let mut all = KeptTokens {
            locked: self.1.elsewhere.load(Ordering::SeqCst),
            ..KeptTokens::default()
        };
        for item in self.0.lock().unwrap().iter() {
            if self.1.relocks.load(Ordering::SeqCst) {
                all.locked += 1;
                continue;
            }
            match read(item) {
                Ok(token) => all.tokens.push(token),
                Err(error) => all.unreadable = Some(error),
            }
        }
        Ok(all)
    }
    async fn store(
        &self,
        _server: &VaultServer,
        token: &VaultToken,
        origin: TokenOrigin,
    ) -> Result<(), TokenStoreError> {
        let hung = self.1.hangs_now.load(Ordering::SeqCst);
        self.1.hung_at_store.lock().unwrap().push(hung);
        self.1.call("store", Prompting::Allowed)?;
        let fault = *self.1.fault.lock().unwrap();
        if fault.is_none_or(|fault| fault.stores) {
            *self.0.lock().unwrap() = vec![(token.expose_secret().to_owned(), origin)];
        }
        let Some(fault) = fault else {
            return Ok(());
        };
        if fault.silences {
            Keyring::set(&self.1.silent, true);
        }
        if fault.hangs {
            Keyring::set(&self.1.store_hangs, true);
            std::future::pending::<()>().await;
        }
        Err(SecretStoreError::TimedOut.into())
    }
    async fn unlock(&self) -> Result<(), TokenStoreError> {
        self.1.call("unlock", Prompting::Allowed)
    }
    async fn delete(
        &self,
        _server: &VaultServer,
        tokens: &[&VaultToken],
        unreadable: bool,
        prompting: Prompting,
    ) -> Result<(), TokenStoreError> {
        self.1.call("delete", prompting)?;
        if self.1.stuck.load(Ordering::SeqCst) {
            return Err(SecretStoreError::InvalidAnswer.into());
        }
        self.0.lock().unwrap().retain(|item| match read(item) {
            Ok(kept) => !tokens.iter().any(|token| token.is_same(&kept.token)),
            Err(_) => !unreadable,
        });
        if self.1.elsewhere.load(Ordering::SeqCst) > 0 {
            return Err(SecretStoreError::Locked.into());
        }
        Ok(())
    }
}

/// The pace of these tests, whose tokens live for seconds.
fn quick() -> RenewalPace {
    RenewalPace {
        floor: Duration::from_millis(100),
        retry: VAULT_RENEWAL_RETRY,
        refused: VAULT_REFUSED_RETRY,
    }
}

/// The same, for a store that is read back often.
fn settling() -> RenewalPace {
    RenewalPace {
        retry: Duration::from_millis(500),
        ..quick()
    }
}

fn account(
    fake: &FakeVault,
    store: &MemoryStore,
    pace: RenewalPace,
) -> (
    VaultAccount<MemoryStore>,
    tokio::sync::mpsc::Receiver<AccountEvent>,
) {
    VaultAccount::with_pace(Arc::new(client()), http_server(fake), store.clone(), pace)
}

const LOOKUP: &str = "/v1/auth/token/lookup-self";
const RENEW: &str = "/v1/auth/token/renew-self";
const REVOKE: &str = "/v1/auth/token/revoke-self";

/// A fake Vault that gives the nth request to each path its nth answer, and the last one to
/// those after it.
async fn token_vault(lookup: Vec<Reply>, renew: Vec<Reply>, revoke: Vec<Reply>) -> FakeVault {
    let counts = [const { AtomicUsize::new(0) }; 3];
    fake_vault(
        Arc::new(move |seen| {
            let (replies, count) = match seen.target.as_str() {
                LOOKUP => (&lookup, &counts[0]),
                RENEW => (&renew, &counts[1]),
                REVOKE => (&revoke, &counts[2]),
                _ => return json(404, serde_json::json!({"errors": []})),
            };
            let nth = count.fetch_add(1, Ordering::SeqCst);
            replies.get(nth).or(replies.last()).unwrap().clone()
        }),
        None,
    )
    .await
}

/// How often `target` was asked for.
fn count(fake: &FakeVault, target: &str) -> usize {
    let requests = fake.requests();
    requests.iter().filter(|seen| seen.target == target).count()
}

fn alive(ttl: u64) -> Reply {
    json(
        200,
        serde_json::json!({"data": {"ttl": ttl, "renewable": true, "type": "service"}}),
    )
}

fn renewed(ttl: u64) -> Reply {
    json(
        200,
        serde_json::json!({"auth": {"client_token": "hvs.given", "lease_duration": ttl,
                                    "renewable": true}}),
    )
}

fn denied() -> Reply {
    json(403, serde_json::json!({"errors": ["permission denied"]}))
}

/// What Vault 1.17 and later say of a token that is revoked, expired or unknown.
fn invalid() -> Reply {
    let message = "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n";
    json(403, serde_json::json!({"errors": [message]}))
}

/// Refusals that Vault did not write: a firewall's page, a proxy that wants a sign-in.
fn not_vaults() -> [Reply; 2] {
    [
        (403, b"<html><h1>403 Forbidden</h1></html>".to_vec()),
        (401, b"<html>Sign in to the network</html>".to_vec()),
    ]
}

fn sealed() -> Reply {
    json(503, serde_json::json!({"errors": ["Vault is sealed"]}))
}

/// The first token kept.
fn kept(store: &MemoryStore) -> Option<String> {
    let items = store.0.lock().unwrap();
    items.first().map(|(text, _)| text.clone())
}

/// The tokens the server was asked to revoke.
fn revoked(fake: &FakeVault) -> Vec<String> {
    fake.requests()
        .iter()
        .filter(|seen| seen.target == REVOKE)
        .map(|seen| header(seen, "x-vault-token").unwrap().to_owned())
        .collect()
}

/// Waits until `done`.
async fn until(done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("in time");
}

/// Time in which anything still at work in the background would have reached the server.
async fn a_while() {
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// A Vault where alice signs in and gets a token for ten minutes, `hvs.new` the first time and
/// then `hvs.new2`, `hvs.new3`…, every token is alive, and every one can be revoked.
async fn login_vault() -> FakeVault {
    let sign_ins = AtomicUsize::new(0);
    fake_vault(
        Arc::new(move |seen| match seen.target.as_str() {
            "/v1/auth/userpass/login/alice" => {
                let token = match sign_ins.fetch_add(1, Ordering::SeqCst) {
                    0 => "hvs.new".to_owned(),
                    before => format!("hvs.new{}", before + 1),
                };
                json(
                    200,
                    serde_json::json!({"auth": {"client_token": token, "lease_duration": 600,
                                                "renewable": true}}),
                )
            }
            LOOKUP => alive(60),
            RENEW => renewed(600),
            REVOKE => (204, Vec::new()),
            _ => json(404, serde_json::json!({"errors": []})),
        }),
        None,
    )
    .await
}

async fn sign_in_alice(account: &VaultAccount<MemoryStore>) -> Result<(), VaultAccountError> {
    let signed_in = account
        .sign_in_password(
            PasswordMethod::Userpass,
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &SecretText::copy_from("correct horse"),
        )
        .await;
    signed_in.map(|_| ())
}

/// The HTTP status of a server's refusal.
fn status(error: &VaultClientError) -> Option<u16> {
    match error {
        VaultClientError::Vault(VaultFailure::Server { status, .. }) => Some(*status),
        _ => None,
    }
}

async fn next_event(events: &mut tokio::sync::mpsc::Receiver<AccountEvent>) -> AccountEvent {
    tokio::time::timeout(Duration::from_secs(20), events.recv())
        .await
        .expect("an event in time")
        .expect("the account is alive")
}

#[tokio::test]
async fn an_account_keeps_its_token_renews_it_while_used_and_revokes_it_at_sign_out() {
    let renewals = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&renewals);
    let fake = fake_vault(
        Arc::new(move |seen| match seen.target.as_str() {
            "/v1/auth/userpass/login/alice" => json(
                200,
                serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": 3,
                                            "renewable": true}}),
            ),
            "/v1/auth/token/renew-self" => {
                // The first renewal gets all it asked; the second is capped by the maximum.
                let ttl = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    3
                } else {
                    2
                };
                json(
                    200,
                    serde_json::json!({"auth": {"client_token": "hvs.alice", "lease_duration": ttl,
                                                "renewable": true}}),
                )
            }
            "/v1/kv/data/app" => kv_answer(),
            "/v1/auth/token/revoke-self" => (204, Vec::new()),
            _ => json(404, serde_json::json!({"errors": []})),
        }),
        None,
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    assert!(matches!(
        account
            .with_token(Prompting::Allowed, async |client, server, token| {
                client
                    .kv_read(server, token, &mount("kv"), &path("app"), None)
                    .await
            })
            .await,
        Err(VaultAccountError::NotSignedIn)
    ));
    let lease = account
        .sign_in_password(
            PasswordMethod::Userpass,
            &mount("userpass"),
            &Name::parse("alice").unwrap(),
            &SecretText::copy_from("correct horse"),
        )
        .await
        .unwrap();
    assert_eq!(lease.ttl(), Duration::from_secs(3));
    assert_eq!(kept(&store).as_deref(), Some("hvs.alice"));

    // Read from the store at the moment of use.
    let secret = account
        .with_token(Prompting::Allowed, async |client, server, token| {
            client
                .kv_read(server, token, &mount("kv"), &path("app"), None)
                .await
        })
        .await
        .unwrap();
    assert!(secret.fields.contains_key("password"));

    // Renewed at two thirds of its life, asking for the first lease again.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    match next_event(&mut events).await {
        AccountEvent::Renewed { lease } => assert_eq!(lease.ttl(), Duration::from_secs(2)),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::RenewalCapped { .. }
    ));
    let renew = fake
        .requests()
        .into_iter()
        .find(|seen| seen.target == "/v1/auth/token/renew-self")
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&renew.body).unwrap()["increment"],
        "3s"
    );

    account.sign_out().await.unwrap();
    assert_eq!(kept(&store).as_deref(), None);
    assert!(account.lease().is_none());
    let revoke = fake
        .requests()
        .into_iter()
        .find(|seen| seen.target == "/v1/auth/token/revoke-self")
        .unwrap();
    assert_eq!(header(&revoke, "x-vault-token"), Some("hvs.alice"));
}

#[tokio::test]
async fn a_token_revoked_elsewhere_ends_the_sign_in() {
    // Known at the sign-in; then Vault says that it is invalid, which needs no second question.
    let fake = token_vault(vec![alive(3)], vec![invalid()], vec![denied()]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert_eq!(kept(&store).as_deref(), None);
    assert!(account.lease().is_none());
    // The timer asked the keyring for nothing that the user would have had to answer.
    assert_eq!(
        *store.1.calls.lock().unwrap(),
        [
            ("store", Prompting::Allowed),
            ("load", Prompting::Never),
            ("delete", Prompting::Never),
        ]
    );
    assert_eq!(count(&fake, LOOKUP), 1);
    // Signing out after that has nothing left to revoke.
    account.sign_out().await.unwrap();
    assert_eq!(count(&fake, REVOKE), 0);
}

#[tokio::test]
async fn a_token_that_may_not_renew_itself_is_kept_until_it_expires() {
    let fake = token_vault(vec![alive(3), alive(2), denied()], vec![denied()], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    match next_event(&mut events).await {
        AccountEvent::RenewalNotPermitted { expires_at } => assert!(expires_at.is_some()),
        other => panic!("{other:?}"),
    }
    // Still signed in, with the time Vault says is left.
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
    let lease = account.lease().unwrap();
    assert_eq!(lease.ttl(), Duration::from_secs(2));
    assert!(!lease.renewable());
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert!(account.lease().is_none());
    // Asked once: another try would be refused as well.
    assert_eq!(count(&fake, RENEW), 1);
    // The last lookup is the one at its end, after which it is forgotten.
    assert_eq!(count(&fake, LOOKUP), 3);
    assert_eq!(kept(&store), None);
}

#[tokio::test]
async fn a_refused_renewal_that_cannot_be_looked_up_is_tried_again() {
    let fake = token_vault(
        vec![alive(6), sealed()],
        vec![denied(), renewed(600)],
        vec![],
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    match next_event(&mut events).await {
        AccountEvent::RenewalFailed {
            error: VaultAccountError::Client(error),
        } => assert_eq!(status(&error), Some(503)),
        other => panic!("{other:?}"),
    }
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
}

#[tokio::test]
async fn a_renewal_without_any_time_left_is_the_end_of_the_token() {
    let fake = token_vault(vec![alive(2)], vec![renewed(0)], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    // Not a token that never expires, as 0 means in a lookup.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert!(account.lease().is_none());
    assert_eq!(kept(&store), None);
}

#[tokio::test]
async fn renewals_keep_their_distance() {
    // Each renewal gives one second; without a floor the next would follow after 0.7 s, for ever.
    let fake = token_vault(vec![alive(3), denied()], vec![renewed(1)], vec![]).await;
    let store = MemoryStore::default();
    let pace = RenewalPace {
        floor: Duration::from_millis(1500),
        ..quick()
    };
    let (account, mut events) = account(&fake, &store, pace);
    account.sign_in_token(token("hvs.given")).await.unwrap();
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::RenewalCapped { .. }
    ));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert_eq!(count(&fake, RENEW), 1);
}

#[tokio::test]
async fn a_locked_keyring_is_not_opened_for_a_renewal() {
    let fake = token_vault(vec![alive(6)], vec![renewed(600)], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    Keyring::set(&store.1.locked, true);
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::RenewalFailed {
            error: VaultAccountError::Store(TokenStoreError::Store(SecretStoreError::Locked)),
        }
    ));
    assert!(account.lease().is_some());
    assert_eq!(count(&fake, RENEW), 0);
    // The user unlocks it for something else: the next try goes through.
    Keyring::set(&store.1.locked, false);
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    let calls = store.1.calls.lock().unwrap();
    assert_eq!(calls[0], ("store", Prompting::Allowed));
    assert!(calls.len() >= 3);
    assert!(
        calls[1..]
            .iter()
            .all(|call| *call == ("load", Prompting::Never)),
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_new_sign_in_ends_the_old_renewal_before_it_stores() {
    let fake = token_vault(vec![alive(2), alive(600)], vec![renewed(600)], vec![]).await;
    let store = MemoryStore::default();
    let (account, _events) = account(&fake, &store, quick());
    Keyring::set(&store.1.hanging, true);
    account.sign_in_token(token("hvs.old")).await.unwrap();
    // The old token's renewal is at work when the new sign-in comes.
    tokio::time::timeout(Duration::from_secs(20), async {
        while !store.1.hangs_now.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    account.sign_in_token(token("hvs.new")).await.unwrap();
    assert_eq!(*store.1.hung_at_store.lock().unwrap(), [false, false]);
    assert_eq!(kept(&store).as_deref(), Some("hvs.new"));
    assert_eq!(account.lease().unwrap().ttl(), Duration::from_secs(600));
    assert_eq!(count(&fake, RENEW), 0);
}

#[tokio::test]
async fn a_sign_in_that_cannot_be_kept_leaves_the_old_one_as_it_was() {
    let fake = token_vault(vec![alive(6), alive(600)], vec![renewed(500)], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.old")).await.unwrap();
    Keyring::set(&store.1.locked, true);
    let error = account.sign_in_token(token("hvs.new")).await.unwrap_err();
    assert!(
        matches!(
            error,
            VaultAccountError::Store(TokenStoreError::Store(SecretStoreError::Dismissed))
        ),
        "{error:?}"
    );
    Keyring::set(&store.1.locked, false);
    assert_eq!(account.lease().unwrap().ttl(), Duration::from_secs(6));
    assert_eq!(kept(&store).as_deref(), Some("hvs.old"));
    // And it is still renewed.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    let renewal = fake
        .requests()
        .into_iter()
        .find(|seen| seen.target == RENEW)
        .unwrap();
    assert_eq!(header(&renewal, "x-vault-token"), Some("hvs.old"));
}

#[tokio::test]
async fn a_refused_revocation_is_settled_by_a_lookup() {
    for (looked_up, what) in [
        (alive(600), "not revoked"),
        (sealed(), "not revoked"),
        (denied(), "unconfirmed"),
        (invalid(), "revoked"),
    ] {
        let fake = token_vault(vec![alive(600), looked_up], vec![], vec![denied()]).await;
        let store = MemoryStore::default();
        let (account, _events) = account(&fake, &store, quick());
        account.sign_in_token(token("hvs.given")).await.unwrap();
        match account.sign_out().await {
            Ok(()) => assert_eq!(what, "revoked"),
            Err(VaultAccountError::NotRevoked { source }) => {
                assert_eq!(what, "not revoked");
                // Why the revocation failed, not what the lookup said.
                assert_eq!(status(&source), Some(403));
            }
            Err(error @ VaultAccountError::RevocationUnconfirmed { .. }) => {
                assert_eq!(what, "unconfirmed");
                let shown = error.to_string();
                assert!(shown.contains("could not be confirmed"), "{shown}");
            }
            Err(other) => panic!("{other:?}"),
        }
        // Forgotten here either way.
        assert_eq!(kept(&store), None);
        assert!(account.lease().is_none());
        assert_eq!(count(&fake, LOOKUP), 2);
    }
    // Vault says at once that the token is invalid: nothing is left to ask.
    let fake = token_vault(vec![alive(600)], vec![], vec![invalid()]).await;
    let store = MemoryStore::with(&[("hvs.given", TokenOrigin::Given)]);
    let (account, _events) = account(&fake, &store, quick());
    account.sign_out().await.unwrap();
    assert_eq!(count(&fake, LOOKUP), 0);
}

#[tokio::test]
async fn a_revoked_token_that_stays_in_the_keyring_is_reported() {
    let fake = token_vault(vec![alive(600)], vec![], vec![(204, Vec::new())]).await;
    let store = MemoryStore::default();
    let (account, _events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    Keyring::set(&store.1.stuck, true);
    let error = account.sign_out().await.unwrap_err();
    assert!(
        matches!(error, VaultAccountError::NotForgotten { .. }),
        "{error:?}"
    );
    assert!(account.lease().is_none());
}

#[tokio::test]
async fn a_sign_out_that_did_nothing_says_both_reasons_and_stays_signed_in() {
    let fake = token_vault(
        vec![alive(6)],
        vec![renewed(600)],
        vec![sealed(), (204, Vec::new())],
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();

    // The keyring is not even read: nothing was tried at the server.
    Keyring::set(&store.1.locked, true);
    assert!(matches!(
        account.sign_out().await,
        Err(VaultAccountError::Store(_))
    ));
    Keyring::set(&store.1.locked, false);
    assert_eq!(count(&fake, REVOKE), 0);
    assert!(account.lease().is_some());

    // Neither revoked nor forgotten.
    Keyring::set(&store.1.stuck, true);
    let error = account.sign_out().await.unwrap_err();
    match &error {
        VaultAccountError::SignOutFailed { revoke, forget } => {
            assert_eq!(status(revoke), Some(503));
            let shown = error.to_string();
            assert!(shown.contains(&revoke.to_string()), "{shown}");
            assert!(shown.contains(&forget.to_string()), "{shown}");
            assert!(!shown.contains("hvs.given"), "{shown}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
    assert!(account.lease().is_some());
    // The token is in use, so it is renewed.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));

    // The next try works.
    Keyring::set(&store.1.stuck, false);
    account.sign_out().await.unwrap();
    assert_eq!(kept(&store), None);
    assert!(account.lease().is_none());
}

#[tokio::test]
async fn renewals_that_fail_are_tried_again_until_the_token_expires() {
    let fake = token_vault(vec![alive(4), sealed()], vec![sealed()], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    let mut failures = 0;
    loop {
        match next_event(&mut events).await {
            AccountEvent::RenewalFailed { error } => {
                assert!(
                    matches!(
                        error,
                        VaultAccountError::Client(VaultClientError::Vault(VaultFailure::Server {
                            status: 503,
                            ..
                        }))
                    ),
                    "{error:?}"
                );
                failures += 1;
            }
            AccountEvent::Expired => break,
            other => panic!("{other:?}"),
        }
    }
    assert!(failures >= 1);
    assert!(account.lease().is_none());
    // A server that failed is not one that refused: the token stays kept.
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
}

#[tokio::test]
async fn at_start_a_kept_token_is_taken_up_if_vault_still_takes_it() {
    let ours = TokenOrigin::SignIn;
    // Nothing kept: nothing asked.
    let fake = token_vault(vec![alive(600)], vec![], vec![]).await;
    let store = MemoryStore::default();
    let (empty, _events) = account(&fake, &store, quick());
    assert!(matches!(empty.resume().await, Ok(Resumed::Nothing)));
    assert_eq!(count(&fake, LOOKUP), 0);

    // One that never expires is taken up.
    let store = MemoryStore::with(&[("hvs.kept", ours)]);
    let fake = token_vault(vec![alive(0)], vec![], vec![]).await;
    let (valid, _events) = account(&fake, &store, quick());
    match valid.resume().await.unwrap() {
        Resumed::SignedIn { lease, status } => {
            assert_eq!(lease.expires_at(), None);
            assert!(status.is_some());
        }
        other => panic!("{other:?}"),
    }
    assert!(valid.lease().is_some());
    assert_eq!(kept(&store).as_deref(), Some("hvs.kept"));

    // One that is invalid is forgotten, without a renewal.
    let fake = token_vault(vec![invalid()], vec![renewed(600)], vec![]).await;
    let (dead, _events) = account(&fake, &store, quick());
    assert!(matches!(dead.resume().await, Ok(Resumed::Expired)));
    assert!(dead.lease().is_none());
    assert_eq!(kept(&store), None);
    assert_eq!(count(&fake, RENEW), 0);
}

#[tokio::test]
async fn a_token_that_may_not_be_looked_up_is_taken_up_by_its_renewal() {
    for (renewal, what, left) in [
        (renewed(600), "signed in", Some("hvs.kept")),
        // Refused both, without a reason: it may be bound to another network.
        (denied(), "refused", Some("hvs.kept")),
        (sealed(), "no answer", Some("hvs.kept")),
        (invalid(), "expired", None),
        (renewed(0), "expired", None),
    ] {
        let fake = token_vault(vec![denied()], vec![renewal], vec![]).await;
        let store = MemoryStore::with(&[("hvs.kept", TokenOrigin::SignIn)]);
        let (account, _events) = account(&fake, &store, quick());
        match account.resume().await {
            Ok(Resumed::SignedIn { lease, status }) => {
                assert_eq!(what, "signed in");
                assert_eq!(lease.ttl(), Duration::from_secs(600));
                assert!(status.is_none());
            }
            Ok(Resumed::Refused { error }) => {
                assert_eq!(what, "refused");
                assert_eq!(status(&error), Some(403));
            }
            Ok(Resumed::Expired) => assert_eq!(what, "expired"),
            Err(VaultAccountError::Client(error)) => {
                assert_eq!(what, "no answer");
                assert_eq!(status(&error), Some(503));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(account.lease().is_some(), what == "signed in");
        assert_eq!(kept(&store).as_deref(), left, "{what}");
        assert_eq!(count(&fake, RENEW), 1);
    }
}

#[tokio::test]
async fn a_refusal_that_is_not_vaults_own_says_nothing_about_the_token() {
    for refusal in not_vaults() {
        let code = Some(refusal.0);
        // At start, for the lookup and for the renewal that follows a refused lookup.
        for lookup in [refusal.clone(), denied()] {
            let fake = token_vault(vec![lookup], vec![refusal.clone()], vec![]).await;
            let store = MemoryStore::with(&[("hvs.kept", TokenOrigin::SignIn)]);
            let (account, _events) = account(&fake, &store, quick());
            match account.resume().await {
                Err(VaultAccountError::Client(error)) => assert_eq!(status(&error), code),
                other => panic!("{other:?}"),
            }
            assert_eq!(kept(&store).as_deref(), Some("hvs.kept"));
        }

        // For the timer: it tries again, and the token goes on.
        let fake = token_vault(
            vec![alive(6), invalid()],
            vec![refusal.clone(), renewed(600)],
            vec![refusal.clone()],
        )
        .await;
        let store = MemoryStore::default();
        let (account, mut events) = account(&fake, &store, quick());
        account.sign_in_token(token("hvs.given")).await.unwrap();
        match next_event(&mut events).await {
            AccountEvent::RenewalFailed {
                error: VaultAccountError::Client(error),
            } => assert_eq!(status(&error), code),
            other => panic!("{other:?}"),
        }
        assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
        assert!(matches!(
            next_event(&mut events).await,
            AccountEvent::Renewed { .. }
        ));
        assert_eq!(count(&fake, LOOKUP), 1);

        // At a sign-out: the token is not revoked, and that is said.
        match account.sign_out().await {
            Err(VaultAccountError::NotRevoked { source }) => assert_eq!(status(&source), code),
            other => panic!("{other:?}"),
        }
        assert_eq!(kept(&store), None);
        assert_eq!(count(&fake, LOOKUP), 1);
    }
}

#[tokio::test]
async fn a_token_refused_everything_is_kept_and_works_again() {
    // As one bound to the office's network, used from outside for a while.
    let fake = token_vault(
        vec![alive(6), denied()],
        vec![denied(), renewed(600)],
        vec![],
    )
    .await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    match next_event(&mut events).await {
        AccountEvent::TokenRefused { error } => assert_eq!(status(&error), Some(403)),
        other => panic!("{other:?}"),
    }
    assert_eq!(kept(&store).as_deref(), Some("hvs.given"));
    assert!(account.lease().is_some());
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
}

#[tokio::test]
async fn a_token_refused_everything_until_its_lease_ends_is_forgotten() {
    let fake = token_vault(vec![alive(9), denied()], vec![denied()], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    // Said once, however often it is tried.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::TokenRefused { .. }
    ));
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Expired
    ));
    assert!(count(&fake, RENEW) >= 2);
    assert_eq!(kept(&store), None);
    assert!(account.lease().is_none());
    // Nobody was asked to unlock anything for it.
    let calls = store.1.calls.lock().unwrap();
    assert!(
        calls[1..]
            .iter()
            .all(|(_, prompting)| *prompting == Prompting::Never),
        "{calls:?}"
    );
}

#[tokio::test]
async fn at_its_end_a_token_that_another_instance_replaced_is_taken_up() {
    let fake = token_vault(vec![alive(2), alive(600)], vec![sealed()], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.given")).await.unwrap();
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::RenewalFailed { .. }
    ));
    store.0.lock().unwrap()[0].0 = "hvs.other".to_owned();
    match next_event(&mut events).await {
        AccountEvent::Renewed { lease } => assert_eq!(lease.ttl(), Duration::from_secs(600)),
        other => panic!("{other:?}"),
    }
    assert!(account.lease().is_some());
    assert_eq!(kept(&store).as_deref(), Some("hvs.other"));
    let last = fake
        .requests()
        .into_iter()
        .rfind(|seen| seen.target == LOOKUP)
        .unwrap();
    assert_eq!(header(&last, "x-vault-token"), Some("hvs.other"));
}

#[tokio::test]
async fn a_token_stored_by_another_instance_meanwhile_is_not_deleted_with_the_dead_one() {
    let store = MemoryStore::with(&[("hvs.dead", TokenOrigin::SignIn)]);
    let items = Arc::clone(&store.0);
    let fake = fake_vault(
        Arc::new(move |_| {
            // The other instance signs in while this one asks about the old token.
            *items.lock().unwrap() = vec![("hvs.other".to_owned(), TokenOrigin::SignIn)];
            invalid()
        }),
        None,
    )
    .await;
    let (account, _events) = account(&fake, &store, quick());
    assert!(matches!(account.resume().await, Ok(Resumed::Expired)));
    assert_eq!(kept(&store).as_deref(), Some("hvs.other"));
}

#[tokio::test]
async fn a_sign_in_revokes_the_tokens_of_the_sign_ins_it_replaces() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[
        ("hvs.old", TokenOrigin::SignIn),
        ("hvs.older", TokenOrigin::SignIn),
        ("hvs.pasted", TokenOrigin::Given),
    ]);
    let (account, _events) = account(&fake, &store, quick());
    sign_in_alice(&account).await.unwrap();
    assert_eq!(
        *store.0.lock().unwrap(),
        [("hvs.new".to_owned(), TokenOrigin::SignIn)]
    );
    until(|| revoked(&fake).len() == 2).await;
    a_while().await;
    // Not the user's own, and not the new one.
    assert_eq!(revoked(&fake), ["hvs.old", "hvs.older"]);

    // A token the user gives may be a child of the one it replaces, and would be revoked with it.
    account.sign_in_token(token("hvs.pasted")).await.unwrap();
    a_while().await;
    assert_eq!(revoked(&fake).len(), 2);
    assert_eq!(
        *store.0.lock().unwrap(),
        [("hvs.pasted".to_owned(), TokenOrigin::Given)]
    );
}

#[tokio::test]
async fn a_sign_ins_token_that_cannot_be_kept_is_revoked() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
    let (account, _events) = account(&fake, &store, quick());
    account.resume().await.unwrap();
    // The user dismisses the prompt: shown once, not again to store.
    Keyring::set(&store.1.locked, true);
    store.1.calls.lock().unwrap().clear();
    assert!(matches!(
        sign_in_alice(&account).await,
        Err(VaultAccountError::Store(TokenStoreError::Store(
            SecretStoreError::Dismissed
        )))
    ));
    assert_eq!(
        *store.1.calls.lock().unwrap(),
        [("unlock", Prompting::Allowed)]
    );
    Keyring::set(&store.1.locked, false);
    until(|| !revoked(&fake).is_empty()).await;
    assert_eq!(revoked(&fake), ["hvs.new"]);
    assert_eq!(kept(&store).as_deref(), Some("hvs.old"));
    assert_eq!(account.lease().unwrap().ttl(), Duration::from_secs(60));

    // One the user gave is theirs, kept or not.
    Keyring::set(&store.1.locked, true);
    account
        .sign_in_token(token("hvs.pasted"))
        .await
        .unwrap_err();
    a_while().await;
    assert_eq!(revoked(&fake), ["hvs.new"]);
}

#[tokio::test]
async fn a_store_without_an_answer_is_read_back() {
    for stores in [true, false] {
        let fake = login_vault().await;
        let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
        let (account, _events) = account(&fake, &store, settling());
        account.resume().await.unwrap();
        *store.1.fault.lock().unwrap() = Some(StoreFault {
            hangs: false,
            stores,
            silences: false,
        });
        let signed_in = sign_in_alice(&account).await;
        until(|| !revoked(&fake).is_empty()).await;
        let ttl = account.lease().unwrap().ttl();
        if stores {
            signed_in.unwrap();
            assert_eq!(ttl, Duration::from_secs(600));
            assert_eq!(kept(&store).as_deref(), Some("hvs.new"));
            assert_eq!(revoked(&fake), ["hvs.old"]);
        } else {
            assert!(matches!(
                signed_in,
                Err(VaultAccountError::Store(TokenStoreError::Store(
                    SecretStoreError::TimedOut
                )))
            ));
            // The old sign-in goes on, on its own lease.
            assert_eq!(ttl, Duration::from_secs(60));
            assert_eq!(kept(&store).as_deref(), Some("hvs.old"));
            assert_eq!(revoked(&fake), ["hvs.new"]);
        }
    }
}

#[tokio::test]
async fn a_store_that_says_nothing_is_asked_again_until_it_does() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
    let (account, mut events) = account(&fake, &store, settling());
    *store.1.fault.lock().unwrap() = Some(StoreFault {
        hangs: false,
        stores: true,
        silences: true,
    });
    sign_in_alice(&account).await.unwrap_err();
    // Nothing is known, so nothing is revoked and nobody is signed in.
    assert!(account.lease().is_none());
    assert!(revoked(&fake).is_empty());
    Keyring::set(&store.1.silent, false);
    match next_event(&mut events).await {
        AccountEvent::SignedIn { lease } => assert_eq!(lease.ttl(), Duration::from_secs(600)),
        other => panic!("{other:?}"),
    }
    assert!(account.lease().is_some());
    until(|| !revoked(&fake).is_empty()).await;
    assert_eq!(revoked(&fake), ["hvs.old"]);
}

#[tokio::test]
async fn a_sign_in_cancelled_before_it_stores_revokes_the_token_it_got() {
    let fake = login_vault().await;
    let store = MemoryStore::default();
    let (account, _events) = account(&fake, &store, settling());
    // The keyring asks for its password for the start, which has its turn, so the sign-in can only wait
    // once it has its token.
    Keyring::set(&store.1.asking, true);
    let token_is_there = async {
        until(|| store.1.asks_now.load(Ordering::SeqCst)).await;
        // The helper hangs up when it has the answer, and passes it on.
        until(|| fake.closed.load(Ordering::SeqCst) == 1).await;
        a_while().await;
    };
    tokio::select! {
        resumed = account.resume() => panic!("{resumed:?}"),
        signed_in = sign_in_alice(&account) => panic!("{signed_in:?}"),
        () = token_is_there => {}
    }
    until(|| !revoked(&fake).is_empty()).await;
    assert_eq!(revoked(&fake), ["hvs.new"]);
    assert!(account.lease().is_none());
    assert_eq!(kept(&store), None);
    // It never got as far as the keyring.
    let calls = store.1.calls.lock().unwrap().clone();
    assert_eq!(calls, [("load", Prompting::Allowed)]);
}

#[tokio::test]
async fn a_sign_in_cancelled_while_it_stores_is_settled() {
    for stores in [true, false] {
        let fake = login_vault().await;
        let store = MemoryStore::default();
        let (account, mut events) = account(&fake, &store, settling());
        *store.1.fault.lock().unwrap() = Some(StoreFault {
            hangs: true,
            stores,
            silences: false,
        });
        // The user closes the dialog while the keyring is at work.
        tokio::select! {
            signed_in = sign_in_alice(&account) => panic!("{signed_in:?}"),
            () = until(|| store.1.store_hangs.load(Ordering::SeqCst)) => {}
        }
        if stores {
            assert!(matches!(
                next_event(&mut events).await,
                AccountEvent::SignedIn { .. }
            ));
            assert!(account.lease().is_some());
            a_while().await;
            assert!(revoked(&fake).is_empty());
        } else {
            until(|| !revoked(&fake).is_empty()).await;
            assert_eq!(revoked(&fake), ["hvs.new"]);
            assert!(account.lease().is_none());
            assert_eq!(kept(&store), None);
        }
    }
}

/// A store that times out without having stored.
const LOST: StoreFault = StoreFault {
    hangs: false,
    stores: false,
    silences: false,
};

#[tokio::test]
async fn a_token_that_is_stored_after_all_is_taken_up_and_not_revoked() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
    let (account, mut events) = account(&fake, &store, settling());
    account.resume().await.unwrap();
    *store.1.fault.lock().unwrap() = Some(LOST);
    sign_in_alice(&account).await.unwrap_err();
    // Read back once by now, and not found. The keyring is slow, not idle.
    assert!(revoked(&fake).is_empty());
    *store.0.lock().unwrap() = vec![("hvs.new".to_owned(), TokenOrigin::SignIn)];
    match next_event(&mut events).await {
        AccountEvent::SignedIn { lease } => assert_eq!(lease.ttl(), Duration::from_secs(600)),
        other => panic!("{other:?}"),
    }
    until(|| !revoked(&fake).is_empty()).await;
    a_while().await;
    assert_eq!(revoked(&fake), ["hvs.old"]);
}

#[tokio::test]
async fn a_sign_in_that_interrupts_an_unsettled_one_revokes_its_token() {
    for silences in [false, true] {
        let fake = login_vault().await;
        let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
        // At the usual pace: nothing is settled by the timer during this test.
        let (account, _events) = account(&fake, &store, quick());
        *store.1.fault.lock().unwrap() = Some(StoreFault { silences, ..LOST });
        sign_in_alice(&account).await.unwrap_err();
        assert!(revoked(&fake).is_empty());
        // The user tries again at once, and that works. A keyring that is still silent in the
        // background does not say what was replaced; the first try knew.
        *store.1.fault.lock().unwrap() = None;
        sign_in_alice(&account).await.unwrap();
        until(|| revoked(&fake).len() >= 2).await;
        a_while().await;
        let mut gone = revoked(&fake);
        gone.sort();
        assert_eq!(gone, ["hvs.new", "hvs.old"]);
        assert_eq!(kept(&store).as_deref(), Some("hvs.new2"));
        assert!(account.lease().is_some());
    }
}

#[tokio::test]
async fn a_sign_out_revokes_the_token_of_an_unsettled_sign_in() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.old", TokenOrigin::SignIn)]);
    let (account, _events) = account(&fake, &store, quick());
    *store.1.fault.lock().unwrap() = Some(LOST);
    sign_in_alice(&account).await.unwrap_err();
    account.sign_out().await.unwrap();
    assert_eq!(revoked(&fake), ["hvs.old", "hvs.new"]);
    assert_eq!(kept(&store), None);
    // Settled: a second sign-out has nothing to do.
    account.sign_out().await.unwrap();
    assert_eq!(revoked(&fake).len(), 2);
}

#[tokio::test]
async fn the_held_token_is_renewed_while_another_is_unsettled() {
    let fake = token_vault(vec![alive(3), alive(600)], vec![renewed(600)], vec![]).await;
    let store = MemoryStore::default();
    let (account, mut events) = account(&fake, &store, quick());
    account.sign_in_token(token("hvs.old")).await.unwrap();
    *store.1.fault.lock().unwrap() = Some(LOST);
    account
        .sign_in_token(token("hvs.pasted"))
        .await
        .unwrap_err();
    // Long before the store is read back for the last time.
    assert!(matches!(
        next_event(&mut events).await,
        AccountEvent::Renewed { .. }
    ));
    assert_eq!(kept(&store).as_deref(), Some("hvs.old"));
}

#[tokio::test]
async fn a_sign_in_does_not_ask_for_a_former_keyring() {
    let fake = login_vault().await;
    let store = MemoryStore::default();
    // The only old token is in a keyring that is no longer the default one, and is locked.
    store.1.elsewhere.store(1, Ordering::SeqCst);
    let (account, _events) = account(&fake, &store, quick());
    sign_in_alice(&account).await.unwrap();
    assert_eq!(kept(&store).as_deref(), Some("hvs.new"));
    assert_eq!(
        *store.1.calls.lock().unwrap(),
        [
            ("unlock", Prompting::Allowed),
            ("load_all", Prompting::Never),
            ("store", Prompting::Allowed),
        ]
    );
}

#[tokio::test]
async fn a_token_that_locks_before_it_is_read_is_not_deleted_unrevoked() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.kept", TokenOrigin::SignIn)]);
    Keyring::set(&store.1.relocks, true);
    let (account, _events) = account(&fake, &store, quick());
    assert!(matches!(
        account.sign_out().await,
        Err(VaultAccountError::LeftInLockedKeyring)
    ));
    // What the user is told is true: it is still there, and still valid.
    assert_eq!(kept(&store).as_deref(), Some("hvs.kept"));
    assert!(revoked(&fake).is_empty());
    // The next sign-out reads it.
    Keyring::set(&store.1.relocks, false);
    account.sign_out().await.unwrap();
    assert_eq!(revoked(&fake), ["hvs.kept"]);
    assert_eq!(kept(&store), None);
}

#[tokio::test]
async fn only_the_dead_token_is_forgotten() {
    let fake = token_vault(vec![invalid()], vec![], vec![]).await;
    let store = MemoryStore::with(&[
        ("hvs.dead", TokenOrigin::SignIn),
        ("hvs.other", TokenOrigin::Given),
    ]);
    let (account, _events) = account(&fake, &store, quick());
    assert!(matches!(account.resume().await, Ok(Resumed::Expired)));
    assert_eq!(kept(&store).as_deref(), Some("hvs.other"));
}

#[tokio::test]
async fn what_is_kept_and_is_no_token_blocks_nothing() {
    let fake = login_vault().await;
    let junk = [("not a token", TokenOrigin::Given)];
    let store = MemoryStore::with(&junk);
    let (account, _events) = account(&fake, &store, quick());
    assert!(matches!(
        account.resume().await,
        Ok(Resumed::Unreadable {
            error: TokenStoreError::NotAToken
        })
    ));
    assert_eq!(kept(&store).as_deref(), Some("not a token"));

    // A sign-out that cannot delete it changes nothing; one that can says what was there.
    Keyring::set(&store.1.stuck, true);
    assert!(matches!(
        account.sign_out().await,
        Err(VaultAccountError::Store(_))
    ));
    Keyring::set(&store.1.stuck, false);
    let error = account.sign_out().await.unwrap_err();
    assert!(
        matches!(
            error,
            VaultAccountError::UnreadableRemoved { revoked: false, .. }
        ),
        "{error:?}"
    );
    assert_eq!(kept(&store), None);
    account.sign_out().await.unwrap();
    assert!(fake.requests().is_empty());

    // A sign-in replaces it.
    *store.0.lock().unwrap() = vec![("not a token".to_owned(), TokenOrigin::Given)];
    sign_in_alice(&account).await.unwrap();
    assert_eq!(kept(&store).as_deref(), Some("hvs.new"));
}

#[tokio::test]
async fn a_sign_out_revokes_every_token_kept_for_the_server() {
    let two = [
        ("hvs.new", TokenOrigin::SignIn),
        ("hvs.old", TokenOrigin::Given),
    ];
    let fake = login_vault().await;
    let store = MemoryStore::with(&two);
    let (both, _events) = account(&fake, &store, quick());
    both.sign_out().await.unwrap();
    assert_eq!(revoked(&fake), ["hvs.new", "hvs.old"]);
    assert_eq!(kept(&store), None);

    // One that is not revoked does not keep the next from it, and is what is reported, before
    // the item that is not a token.
    let fake = token_vault(vec![], vec![], vec![sealed(), (204, Vec::new())]).await;
    let store = MemoryStore::with(&[two[0], two[1], ("not a token", TokenOrigin::Given)]);
    let (first_fails, _events) = account(&fake, &store, quick());
    assert!(matches!(
        first_fails.sign_out().await,
        Err(VaultAccountError::NotRevoked { .. })
    ));
    assert_eq!(revoked(&fake), ["hvs.new", "hvs.old"]);
    assert_eq!(kept(&store), None);

    // When all tokens are revoked, both facts are told.
    let fake = login_vault().await;
    let store = MemoryStore::with(&[two[0], ("not a token", TokenOrigin::Given)]);
    let (mixed, _events) = account(&fake, &store, quick());
    let error = mixed.sign_out().await.unwrap_err();
    assert!(
        matches!(
            error,
            VaultAccountError::UnreadableRemoved { revoked: true, .. }
        ),
        "{error:?}"
    );
    let shown = error.to_string();
    assert!(shown.contains("the token is revoked"), "{shown}");
    assert!(shown.contains("without being revoked"), "{shown}");
    assert_eq!(revoked(&fake), ["hvs.new"]);
    assert_eq!(kept(&store), None);

    // One in a keyring that the user did not unlock stays, is reported, and is asked for once.
    let fake = login_vault().await;
    let store = MemoryStore::with(&two[..1]);
    store.1.elsewhere.store(1, Ordering::SeqCst);
    let (locked, _events) = account(&fake, &store, quick());
    assert!(matches!(
        locked.sign_out().await,
        Err(VaultAccountError::LeftInLockedKeyring)
    ));
    assert_eq!(revoked(&fake), ["hvs.new"]);
    assert_eq!(
        *store.1.calls.lock().unwrap(),
        [
            ("load_all", Prompting::Allowed),
            ("delete", Prompting::Never),
        ]
    );
}

#[tokio::test]
async fn a_token_used_in_the_background_opens_no_prompt() {
    let fake = login_vault().await;
    let store = MemoryStore::with(&[("hvs.kept", TokenOrigin::SignIn)]);
    Keyring::set(&store.1.locked, true);
    let (account, _events) = account(&fake, &store, quick());
    let used = account
        .with_token(Prompting::Never, async |client, server, token| {
            client.lookup_self(server, token).await
        })
        .await;
    assert!(
        matches!(
            used,
            Err(VaultAccountError::Store(TokenStoreError::Store(
                SecretStoreError::Locked
            )))
        ),
        "{used:?}"
    );
    assert!(fake.requests().is_empty());
}

#[tokio::test]
async fn a_sign_out_that_cannot_reach_the_server_still_forgets_the_token() {
    let port = free_port();
    let store = MemoryStore::with(&[("hvs.kept", TokenOrigin::SignIn)]);
    let (account, _events) = VaultAccount::new(
        Arc::new(client()),
        server(&format!("http://127.0.0.1:{port}")),
        store.clone(),
    );
    let error = account.sign_out().await.unwrap_err();
    assert!(
        matches!(error, VaultAccountError::NotRevoked { .. }),
        "{error:?}"
    );
    assert_eq!(kept(&store).as_deref(), None);
}

// ---------------------------------------------------------------------------------------------
// Confinement

/// What a request to a helper that misbehaves as `behaviour` ends with.
async fn ends_with(behaviour: &str, fake: &FakeVault) -> VaultClientError {
    let (_folder, client) = misbehaving(behaviour, None);
    client
        .lookup_self(&http_server(fake), &token("hvs.x"))
        .await
        .unwrap_err()
}

#[tokio::test]
async fn a_helper_that_claims_confinement_without_it_is_caught() {
    let fake = idle_vault().await;
    let error = ends_with("vault-claims-full", &fake).await;
    assert!(
        matches!(
            error,
            VaultClientError::Process(ProcessError::NotConfined(_))
        ),
        "{error:?}"
    );
    // It was looked at before it could get anything.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_helper_that_cannot_be_locked_in_gives_up() {
    let fake = idle_vault().await;
    let error = ends_with("vault-cannot-lock", &fake).await;
    let VaultClientError::HelperFailed { report, exit } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(report.kind, FatalKind::SandboxSetup);
    assert_eq!(*exit, WorkerExit::Failed { status: 70 });
    assert_eq!(fake.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_helper_that_crashes_at_any_step_ends_the_request() {
    let fake = idle_vault().await;
    for behaviour in [
        "vault-abort-before-lock",
        "vault-abort-after-ready",
        "vault-abort-with-request",
    ] {
        match ends_with(behaviour, &fake).await {
            VaultClientError::HelperEnded { exit } => assert_eq!(
                exit,
                WorkerExit::Crashed {
                    code: common::ABORTED
                },
                "{behaviour}"
            ),
            // Just after its report it may be gone before it was looked at.
            VaultClientError::Process(ProcessError::NotConfined(_))
                if behaviour == "vault-abort-after-ready" => {}
            other => panic!("{behaviour}: {other:?}"),
        }
    }
}

/// On Linux its sandbox ends it for trying; elsewhere it is refused. Nobody came either way.
#[tokio::test]
async fn a_helper_cannot_connect_anywhere_by_itself() {
    let fake = idle_vault().await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let (_folder, client) = misbehaving("vault-connects", Some(address.as_bytes()));
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    let expected = if cfg!(target_os = "linux") {
        WorkerExit::StoppedBySandbox
    } else {
        WorkerExit::Failed { status: 42 }
    };
    match error {
        VaultClientError::HelperEnded { exit } => assert_eq!(exit, expected),
        other => panic!("{other:?}"),
    }
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn the_confined_helper_can_open_no_file() {
    let fake = idle_vault().await;
    let (_folder, client) = misbehaving("vault-opens-files", None);
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    match error {
        // 42: every open, and a creation, was refused by the lock (43: one opened, 44: another
        // error).
        VaultClientError::HelperEnded { exit } => {
            assert_eq!(exit, WorkerExit::Failed { status: 42 });
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Hostile helpers

#[tokio::test]
async fn garbage_and_a_second_ready_are_protocol_breaks() {
    let fake = idle_vault().await;
    for behaviour in ["vault-garbage", "vault-ready-twice"] {
        let (_folder, client) = misbehaving(behaviour, None);
        let what = protocol_break(
            client
                .lookup_self(&http_server(&fake), &token("hvs.x"))
                .await,
        );
        assert!(!what.is_empty(), "{behaviour}");
    }
}

#[tokio::test]
async fn a_helper_that_never_answers_is_killed_at_the_deadline() {
    let fake = idle_vault().await;
    let (_folder, program) = common::test_worker("vault-silent");
    let mut short = timeouts();
    short.server = Timeouts {
        handshake: Duration::from_secs(1),
        request: Duration::from_secs(1),
    };
    let client = client_for(&program, short);
    let started = std::time::Instant::now();
    let error = client
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, VaultClientError::TimedOut { .. }),
        "{error:?}"
    );
    // The deadline: the two timeouts and ten seconds for the helper's start and exit.
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[tokio::test]
async fn answers_in_the_wrong_form_are_refused() {
    let fake = idle_vault().await;
    let (_unwritten_folder, unwritten) = misbehaving("vault-unwritten-answer", None);
    let what = protocol_break(
        unwritten
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("the answer"), "{what}");

    // Longer than the room for it: no length the protocol has.
    let (_oversized_folder, oversized) = misbehaving("vault-oversized-answer", None);
    let what = protocol_break(
        oversized
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(!what.is_empty());

    let (_garbage_folder, garbage) = misbehaving("vault-answer-file", Some(&[0xff; 64]));
    let what = protocol_break(
        garbage
            .revoke_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("the answer"), "{what}");

    // A well-formed answer to another operation.
    let revoked = VaultAnswer::Revoked.encode().unwrap();
    let (_wrong_folder, wrong) = misbehaving("vault-answer-file", Some(&revoked));
    let what = protocol_break(
        wrong
            .kv_read(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("kv"),
                &path("a"),
                None,
            )
            .await,
    );
    assert!(what.contains("Revoked"), "{what}");
}

fn kv_secret_answer(names: &[&str]) -> Vec<u8> {
    let fields = names
        .iter()
        .map(|name| KvField {
            name: BoundedString::truncating(name),
            value: WipedText::copy_from("v").unwrap(),
            json: false,
        })
        .collect();
    VaultAnswer::KvSecret {
        fields: BoundedVec::new(fields).unwrap(),
        version: VersionInfo {
            version: 1,
            created_time: BoundedString::truncating("2026\u{1b}[31m"),
            deletion_time: BoundedString::truncating(""),
            destroyed: false,
            custom_metadata: BoundedVec::default(),
        },
    }
    .encode()
    .unwrap()
    .to_vec()
}

#[tokio::test]
async fn text_from_a_helper_is_made_plain_and_duplicates_are_refused() {
    let fake = idle_vault().await;
    let answer = kv_secret_answer(&["user\u{1b}]0;x\u{7}", "pass\u{202e}"]);
    let (_folder, client) = misbehaving("vault-answer-file", Some(&answer));
    let secret = client
        .kv_read(
            &http_server(&fake),
            &token("hvs.x"),
            &mount("kv"),
            &path("a"),
            None,
        )
        .await
        .unwrap();
    for name in secret.fields.keys() {
        assert!(
            name.chars().all(|c| !c.is_control() && c != '\u{202e}'),
            "{name:?}"
        );
    }
    assert!(!secret.version.created_time.contains('\u{1b}'));

    let answer = kv_secret_answer(&["same", "same"]);
    let (_twice_folder, twice) = misbehaving("vault-answer-file", Some(&answer));
    let what = protocol_break(
        twice
            .kv_read(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("kv"),
                &path("a"),
                None,
            )
            .await,
    );
    assert!(what.contains("twice"), "{what}");

    let (_failure_folder, failing) = misbehaving("vault-hostile-failure", None);
    let error = failing
        .lookup_self(&http_server(&fake), &token("hvs.x"))
        .await
        .unwrap_err();
    let shown = error.to_string();
    assert!(matches!(
        error,
        VaultClientError::Vault(VaultFailure::Server { .. })
    ));
    assert!(
        shown.chars().all(|c| !c.is_control() && c != '\u{202e}'),
        "{shown:?}"
    );
}

fn certificate_answer(certificate: &ssh_key::Certificate, serial: u64) -> Vec<u8> {
    let principals = certificate
        .valid_principals()
        .iter()
        .map(|p| BoundedString::truncating(p))
        .collect();
    let extensions = certificate
        .extensions()
        .iter()
        .map(|(k, v)| (BoundedString::truncating(k), BoundedString::truncating(v)))
        .collect();
    VaultAnswer::Certificate(CertificateInfo {
        wire: BoundedVec::new(certificate.to_bytes().unwrap()).unwrap(),
        serial,
        key_id: BoundedString::truncating(certificate.key_id()),
        principals: BoundedVec::new(principals).unwrap(),
        valid_after: certificate.valid_after(),
        valid_before: certificate.valid_before(),
        extensions: BoundedVec::new(extensions).unwrap(),
        critical_options: BoundedVec::default(),
    })
    .encode()
    .unwrap()
    .to_vec()
}

#[tokio::test]
async fn a_certificate_from_the_helper_must_be_true_and_pass_every_check() {
    let fake = idle_vault().await;
    let (user, ca, stranger) = (ssh_key(1), ssh_key(2), ssh_key(3));
    let request = SignRequest::new(public(&user), vec!["alice".into()]);
    let sign = async |answer: Vec<u8>| {
        let (_folder, client) = misbehaving("vault-answer-file", Some(&answer));
        client
            .ssh_sign(
                &http_server(&fake),
                &token("hvs.x"),
                &mount("ssh"),
                &Name::parse("asya-connect").unwrap(),
                &request,
                Some(&public(&ca)),
            )
            .await
    };

    // The truth passes.
    let good = certificate(&user, &ca, &["alice"]);
    let signed = sign(certificate_answer(&good, SERIAL)).await.unwrap();
    assert_eq!(signed.serial(), SERIAL);

    // A field misstated.
    let what = protocol_break(sign(certificate_answer(&good, SERIAL + 1)).await);
    assert!(what.contains("misstated"), "{what}");
    // A certificate for another key, by another CA, for another user.
    for bad in [
        certificate(&stranger, &ca, &["alice"]),
        certificate(&user, &stranger, &["alice"]),
        certificate(&user, &ca, &["root"]),
    ] {
        let what = protocol_break(sign(certificate_answer(&bad, SERIAL)).await);
        assert!(what.contains("fails a check"), "{what}");
    }
}

#[tokio::test]
async fn a_helper_cannot_make_the_main_process_open_a_page_or_connect() {
    let fake = idle_vault().await;
    // Outside a sign-in.
    let (_unasked_folder, unasked) = misbehaving("vault-open-url-unasked", None);
    let what = protocol_break(
        unasked
            .lookup_self(&http_server(&fake), &token("hvs.x"))
            .await,
    );
    assert!(what.contains("OpenUrl"), "{what}");

    // During a sign-in: a page that is not the sign-in's, and a connection before the page.
    for behaviour in ["vault-open-url-foreign", "vault-need-stream-early"] {
        let (_folder, client) = misbehaving(behaviour, None);
        let browser = Browser {
            opened: Arc::default(),
            callback: None,
        };
        let what = protocol_break(
            client
                .sign_in_oidc(
                    &http_server(&fake),
                    &mount("oidc"),
                    None,
                    RedirectUri::new(CallbackHost::Ipv4Loopback, free_port()).unwrap(),
                    Duration::from_secs(5),
                    &browser,
                )
                .await,
        );
        assert!(!what.is_empty(), "{behaviour}");
        assert!(browser.opened.lock().unwrap().is_empty(), "{behaviour}");
    }
    // One connection per request: the broker made no second one.
    assert_eq!(fake.connections.load(Ordering::SeqCst), 3);
}
