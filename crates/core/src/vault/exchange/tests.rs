//! The conversation with a helper that is a task of the test, over the real channel, with real
//! connections. The helper follows the protocol as far as a test wants it to, and then does not.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use asya_connect_broker::{Limits, LoopbackHost, listen_loopback};
use asya_connect_hashivault::oidc::CallbackHost;
use asya_connect_ipc::vault::{
    CallbackHostKind, CallbackPort, Lease, MAX_ANSWER_BYTES, OidcSignIn, OidcWait, Operation,
    PROTOCOL_VERSION, RequestSecrets, RequestTimeouts, SecretLen, ToVaultClient, TokenKind,
    TrustSource,
};
use asya_connect_ipc::{
    AsyncHelperEndpoint, BoundedString, FatalKind, HelperEndpoint, LandlockStatus, NamespaceStatus,
    PeerProcess, SecretMemory, ServerStream, StreamHandles, WipedText,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use super::*;

const SOON: Duration = Duration::from_secs(10);

/// With the answer as it is.
async fn exchange(
    client: AsyncVaultClient,
    question: Question<'_>,
    carried: &mut Carried,
) -> Result<VaultAnswer, Ended> {
    super::exchange(client, question, carried, Ok).await
}

/// A report of this system. What it says is not looked at here.
fn report() -> SandboxReport {
    if cfg!(windows) {
        SandboxReport::Windows {
            container: true,
            capabilities: 0,
            restricted: true,
            job: true,
            mitigations: 0,
            tried: 0,
        }
    } else if cfg!(target_os = "macos") {
        SandboxReport::Macos {
            profile: true,
            tried: 0,
        }
    } else {
        SandboxReport::Linux {
            landlock: LandlockStatus::Enforced { abi: 6 },
            seccomp: true,
            namespaces: NamespaceStatus::Full,
        }
    }
}

fn fatal() -> FatalReport {
    FatalReport {
        kind: FatalKind::Internal,
        detail: BoundedString::truncating("it broke"),
    }
}

/// The helper's side.
struct Helper(AsyncHelperEndpoint<ToVaultClient, FromVaultClient>);

impl Helper {
    async fn says(&self, message: FromVaultClient) {
        self.0.send(&message).await.unwrap();
    }

    async fn asked(&self) -> (VaultRequest, RequestSecrets) {
        let (message, handles) = self.0.recv_with_handles().await.unwrap();
        let ToVaultClient::Request(request) = message else {
            panic!("{message:?}");
        };
        let secrets = request.receive_secrets(handles).unwrap();
        (*request, secrets)
    }

    /// Takes the next connection, which must be for `purpose`.
    async fn takes(&self, purpose: StreamPurpose) -> (SocketId, ServerStream) {
        loop {
            let (message, handles) = self.0.recv_with_handles().await.unwrap();
            match message {
                ToVaultClient::Stream { id, purpose: given } => {
                    assert_eq!(given, purpose);
                    let stream = StreamHandles::from_received(handles)
                        .unwrap()
                        .into_stream()
                        .unwrap();
                    self.says(FromVaultClient::Took { id }).await;
                    return (id, stream);
                }
                // Windows: one before it has ended.
                ToVaultClient::StreamEnded { .. } => {}
                ToVaultClient::Request(_) => panic!("a second request"),
            }
        }
    }

    async fn answers(&self, secrets: RequestSecrets, answer: &VaultAnswer) {
        let len = secrets.answer.fill(&answer.encode().unwrap()).unwrap();
        self.says(FromVaultClient::Done {
            len: SecretLen::new(len).unwrap(),
        })
        .await;
    }
}

/// Both sides after the handshake and the helper's report.
async fn talking() -> (AsyncVaultClient, Helper) {
    let (mut ours, theirs) = Channel::pair().unwrap();
    ours.bind_peer(PeerProcess::current().unwrap()).unwrap();
    let helper = tokio::task::spawn_blocking(move || {
        HelperEndpoint::handshake(theirs.into_channel().unwrap(), PROTOCOL_VERSION).unwrap()
    });
    let helper = async {
        let helper = Helper(helper.await.unwrap().into_async().unwrap());
        helper
            .says(FromVaultClient::Ready { sandbox: report() })
            .await;
        helper
    };
    let (ready, helper) = tokio::join!(ready(ours, SOON), helper);
    let (client, _report) = ready.unwrap();
    (client, helper)
}

/// Listeners on a port nobody uses.
fn listeners() -> (LoopbackListeners, u16) {
    let limits = Limits {
        at_once: MAX_BROWSER_STREAMS,
        in_all: Some(MAX_BROWSER_STREAMS_TOTAL),
    };
    // Another test may take the port in between.
    for _ in 0..20 {
        let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        if let Ok(listeners) = listen_loopback(LoopbackHost::Ipv4, port, limits) {
            return (listeners, port);
        }
    }
    panic!("no free port");
}

/// A connection as the broker makes one, and the server's end of it.
async fn connected() -> (BrokeredSocket, TcpStream) {
    let (mut listeners, port) = listeners();
    let (accepted, server) = tokio::join!(listeners.accept(), browse(port));
    (accepted.unwrap().socket, server)
}

async fn browse(port: u16) -> TcpStream {
    TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap()
}

/// Whether the other side has closed it.
async fn is_closed(stream: &mut TcpStream) -> bool {
    let read = tokio::time::timeout(SOON, stream.read(&mut [0; 16])).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

/// A browser that is opened, or not, as the test wants.
struct Browser {
    opened: Mutex<Vec<String>>,
    /// `None`: it does not answer.
    result: Option<Result<(), OpenLinkFailed>>,
    asked: Notify,
}

impl Browser {
    fn new(result: Option<Result<(), OpenLinkFailed>>) -> Arc<Self> {
        Arc::new(Self {
            opened: Mutex::default(),
            result,
            asked: Notify::new(),
        })
    }

    /// Waits until the page is opened: who connects before that is not the browser.
    async fn was_asked(&self) {
        tokio::time::timeout(SOON, self.asked.notified())
            .await
            .unwrap();
    }
}

impl UrlOpener for Browser {
    fn open(&self, link: WebLink) -> Step<'_, Result<(), OpenLinkFailed>> {
        self.opened.lock().unwrap().push(link.as_str().to_owned());
        self.asked.notify_one();
        let result = self.result.clone();
        Box::pin(async move {
            match result {
                Some(result) => result,
                None => std::future::pending().await,
            }
        })
    }
}

fn asking(
    operation: Operation,
    credential: Option<&[u8]>,
    ca_file: Option<&[u8]>,
) -> (VaultRequest, Vec<OutgoingSecret>) {
    let request = VaultRequest {
        address: BoundedString::truncating("https://vault.example"),
        namespace: None,
        trust: match ca_file {
            Some(file) => TrustSource::CaFile {
                len: SecretLen::new(file.len()).unwrap(),
            },
            None => TrustSource::System,
        },
        timeouts: RequestTimeouts::new(SOON, SOON).unwrap(),
        operation,
        credential: credential.map(|secret| SecretLen::new(secret.len()).unwrap()),
    };
    let secrets = [credential, ca_file].into_iter().flatten();
    let secrets = secrets.map(|secret| SecretMemory::holding(secret).unwrap());
    (request, secrets.collect())
}

/// Revokes a token: the smallest question with a secret.
async fn revoke() -> (Question<'static>, TcpStream) {
    let (request, secrets) = asking(Operation::RevokeSelf, Some(b"hvs.token"), Some(b"a CA"));
    let (server, peer) = connected().await;
    let question = Question {
        request,
        secrets,
        room: SecretMemory::empty(MAX_ANSWER_BYTES).unwrap(),
        server,
        sign_in: None,
    };
    (question, peer)
}

/// A sign-in in `browser`, on a port of its own. The second connection to the server is one the test
/// has the other end of.
struct Scene {
    browser: Arc<Browser>,
    port: u16,
    listeners: Option<LoopbackListeners>,
    last_chance: Duration,
    asked_again: Arc<AtomicUsize>,
}

impl Scene {
    fn new(browser: Arc<Browser>) -> Self {
        let (listeners, port) = listeners();
        Self {
            browser,
            port,
            listeners: Some(listeners),
            last_chance: SOON,
            asked_again: Arc::default(),
        }
    }

    fn redirect(&self) -> RedirectUri {
        RedirectUri::new(CallbackHost::Ipv4Loopback, self.port).unwrap()
    }

    /// The page the provider shows for this sign-in.
    fn page(&self) -> String {
        let port = self.port;
        format!(
            "https://idp.example/auth?state=s&redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Foidc%2Fcallback"
        )
    }

    fn url(&self) -> FromVaultClient {
        FromVaultClient::OpenUrl {
            url: BoundedString::truncating(&self.page()),
        }
    }

    async fn question(&mut self) -> (Question<'_>, TcpStream) {
        let redirect = self.redirect();
        let operation = Operation::SignInOidc(OidcSignIn {
            mount: BoundedString::truncating("oidc"),
            role: None,
            callback_host: CallbackHostKind::Ipv4Loopback,
            callback_port: CallbackPort::new(self.port).unwrap(),
            wait_secs: OidcWait::new(60).unwrap(),
        });
        let (request, secrets) = asking(operation, None, Some(b"a CA"));
        let (server, peer) = connected().await;
        let asked_again = Arc::clone(&self.asked_again);
        let question = Question {
            request,
            secrets,
            room: SecretMemory::empty(MAX_ANSWER_BYTES).unwrap(),
            server,
            sign_in: Some(SignIn {
                redirect,
                opener: &*self.browser,
                listeners: self.listeners.take().unwrap(),
                again: Box::pin(async move {
                    asked_again.fetch_add(1, Ordering::Relaxed);
                    Ok(connected().await.0)
                }),
                last_chance: self.last_chance,
            }),
        };
        (question, peer)
    }
}

fn signed_in() -> VaultAnswer {
    VaultAnswer::SignedIn {
        token: WipedText::copy_from("hvs.token").unwrap(),
        lease: Lease::new(60, true),
        token_type: TokenKind::Service,
    }
}

fn what(ended: Result<VaultAnswer, Ended>) -> String {
    match ended {
        Err(Ended::Error(VaultClientError::Protocol { what })) => what,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_question_goes_with_its_secrets_and_gets_its_answer() {
    let (client, helper) = talking().await;
    let (question, mut server) = revoke().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let answered = async {
        let (request, mut secrets) = helper.asked().await;
        assert_eq!(request.operation, Operation::RevokeSelf);
        let credential = secrets.credential.take().unwrap().read_and_wipe().unwrap();
        assert_eq!(credential.as_slice(), b"hvs.token");
        let file = secrets.ca_file.take().unwrap().read_and_wipe().unwrap();
        assert_eq!(file.as_slice(), b"a CA");
        let (_, mut stream) = helper.takes(StreamPurpose::Server).await;
        stream.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        helper.answers(secrets, &VaultAnswer::Revoked).await;
    };
    let (answer, ()) = tokio::join!(asked, answered);
    assert!(matches!(answer, Ok(VaultAnswer::Revoked)));
}

#[tokio::test]
async fn a_secret_is_gone_once_nobody_waits_for_the_helper() {
    let (client, helper) = talking().await;
    let (question, _server) = revoke().await;
    let mut carried = Carried::default();
    let (stopped, secrets) = tokio::join!(
        tokio::time::timeout(
            Duration::from_millis(500),
            exchange(client, question, &mut carried)
        ),
        // It has them, and does not read them.
        async { helper.asked().await.1 }
    );
    assert!(stopped.is_err());
    let credential = secrets.credential.unwrap().read_and_wipe().unwrap();
    assert_eq!(credential.as_slice(), [0; 9]);
}

#[tokio::test]
async fn what_an_answer_became_goes_with_whoever_waited_for_it() {
    struct Made(std::sync::mpsc::Sender<()>);
    impl Drop for Made {
        fn drop(&mut self) {
            let _ = self.0.send(());
        }
    }
    let (client, helper) = talking().await;
    let (question, _server) = revoke().await;
    let (begun, has_begun) = tokio::sync::oneshot::channel();
    let (go_on, may_go_on) = std::sync::mpsc::channel();
    let (dropped, was_dropped) = std::sync::mpsc::channel();
    let then = move |_answer: VaultAnswer| {
        begun.send(()).unwrap();
        may_go_on.recv().unwrap();
        Ok(Made(dropped))
    };
    let mut carried = Carried::default();
    let helping = async {
        let (_, secrets) = helper.asked().await;
        helper.answers(secrets, &VaultAnswer::Revoked).await;
        has_begun.await.unwrap();
    };
    // Cancelled while the answer is being decoded.
    tokio::select! {
        _ = super::exchange(client, question, &mut carried, then) => panic!("it has not gone on"),
        () = helping => {}
    }
    go_on.send(()).unwrap();
    was_dropped.recv_timeout(SOON).unwrap();
}

#[tokio::test]
async fn a_sign_in_goes_from_the_page_to_the_token() {
    let (client, helper) = talking().await;
    let mut scene = Scene::new(Browser::new(Some(Ok(()))));
    let (port, url, page) = (scene.port, scene.url(), scene.page());
    let asked_again = Arc::clone(&scene.asked_again);
    let opened = Arc::clone(&scene.browser);
    let (question, _server) = scene.question().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let browsing = async {
        let (_, mut secrets) = helper.asked().await;
        let file = secrets.ca_file.take().unwrap().read_and_wipe().unwrap();
        assert_eq!(file.as_slice(), b"a CA");
        helper.takes(StreamPurpose::Server).await;
        // Nobody was told to come yet, so this is not the browser.
        let mut early = browse(port).await;
        assert!(is_closed(&mut early).await);
        helper.says(url).await;
        opened.was_asked().await;
        let mut browser = browse(port).await;
        browser.write_all(b"the code").await.unwrap();
        let (id, mut stream) = helper.takes(StreamPurpose::Browser).await;
        let mut got = [0; 8];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"the code");
        stream.write_all(b"the page").await.unwrap();
        drop(stream);
        browser.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"the page");
        helper.says(FromVaultClient::StreamDone { id }).await;
        assert_eq!(asked_again.load(Ordering::Relaxed), 0);
        helper.says(FromVaultClient::NeedStream).await;
        helper.takes(StreamPurpose::Server).await;
        // The port stays ours until the end, and nobody is let in.
        assert!(std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err());
        helper.answers(secrets, &signed_in()).await;
    };
    let (answer, ()) = tokio::join!(asked, browsing);
    assert!(matches!(answer, Ok(VaultAnswer::SignedIn { .. })));
    assert_eq!(asked_again.load(Ordering::Relaxed), 1);
    assert_eq!(*scene.browser.opened.lock().unwrap(), [page]);
}

#[tokio::test]
async fn a_seventeenth_connection_waits_for_a_place() {
    let (client, helper) = talking().await;
    let mut scene = Scene::new(Browser::new(Some(Ok(()))));
    let (port, url) = (scene.port, scene.url());
    let page = Arc::clone(&scene.browser);
    let (question, _server) = scene.question().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let browsing = async {
        let (_, secrets) = helper.asked().await;
        helper.takes(StreamPurpose::Server).await;
        helper.says(url).await;
        page.was_asked().await;
        let mut silent = Vec::new();
        for _ in 0..MAX_BROWSER_STREAMS {
            let browser = browse(port).await;
            silent.push((browser, helper.takes(StreamPurpose::Browser).await));
        }
        let _last = browse(port).await;
        let waits = tokio::time::timeout(
            Duration::from_millis(300),
            helper.takes(StreamPurpose::Browser),
        );
        assert!(waits.await.is_err());
        let (browser, (id, stream)) = silent.pop().unwrap();
        drop((browser, stream));
        // Over, but not yet said so: still one of the sixteen, and no reason to end the sign-in.
        let waits = tokio::time::timeout(
            Duration::from_millis(300),
            helper.takes(StreamPurpose::Browser),
        );
        assert!(waits.await.is_err());
        helper.says(FromVaultClient::StreamDone { id }).await;
        helper.takes(StreamPurpose::Browser).await;
        helper.answers(secrets, &signed_in()).await;
    };
    let (answer, ()) = tokio::join!(asked, browsing);
    assert!(answer.is_ok(), "{answer:?}");
}

#[tokio::test]
async fn a_page_that_connects_hundreds_of_times_ends_the_sign_in() {
    let (client, helper) = talking().await;
    let mut scene = Scene::new(Browser::new(Some(Ok(()))));
    scene.last_chance = Duration::from_millis(500);
    let (port, url) = (scene.port, scene.url());
    let page = Arc::clone(&scene.browser);
    let (question, _server) = scene.question().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let flooding = async {
        let (_, _secrets) = helper.asked().await;
        helper.takes(StreamPurpose::Server).await;
        helper.says(url).await;
        page.was_asked().await;
        let mut served = 0;
        for _ in 0..MAX_BROWSER_STREAMS_TOTAL {
            let _page = browse(port).await;
            let (id, stream) = helper.takes(StreamPurpose::Browser).await;
            drop(stream);
            helper.says(FromVaultClient::StreamDone { id }).await;
            served += 1;
        }
        // One more is not let in.
        let _one_more = browse(port).await;
        let refused = tokio::time::timeout(
            Duration::from_millis(200),
            helper.takes(StreamPurpose::Browser),
        );
        assert!(refused.await.is_err());
        served
    };
    let (ended, served) = tokio::join!(asked, flooding);
    assert_eq!(served, MAX_BROWSER_STREAMS_TOTAL);
    let Err(Ended::Error(error @ VaultClientError::PortFlooded { .. })) = ended else {
        panic!("{ended:?}");
    };
    assert!(error.to_string().contains(&format!("port {port}")));
}

#[tokio::test]
async fn the_last_connection_can_still_be_the_browser() {
    let (client, helper) = talking().await;
    let mut scene = Scene::new(Browser::new(Some(Ok(()))));
    scene.last_chance = Duration::from_millis(300);
    let (port, url) = (scene.port, scene.url());
    let page = Arc::clone(&scene.browser);
    let (question, _server) = scene.question().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let flooding = async {
        let (_, secrets) = helper.asked().await;
        helper.takes(StreamPurpose::Server).await;
        // All of them but one before the page was opened.
        for _ in 1..MAX_BROWSER_STREAMS_TOTAL {
            assert!(is_closed(&mut browse(port).await).await);
        }
        helper.says(url).await;
        page.was_asked().await;
        let _browser = browse(port).await;
        helper.takes(StreamPurpose::Browser).await;
        helper.says(FromVaultClient::NeedStream).await;
        helper.takes(StreamPurpose::Server).await;
        // Longer than the last chance: it counts no more once the browser came back.
        tokio::time::sleep(Duration::from_millis(600)).await;
        helper.answers(secrets, &signed_in()).await;
    };
    let (answer, ()) = tokio::join!(asked, flooding);
    assert!(answer.is_ok(), "{answer:?}");
}

#[tokio::test]
async fn a_browser_that_does_not_open_ends_the_sign_in_and_one_that_hangs_does_not() {
    for result in [Some(Err(OpenLinkFailed)), None] {
        let hangs = result.is_none();
        let (client, helper) = talking().await;
        let mut scene = Scene::new(Browser::new(result));
        let url = scene.url();
        let (question, _server) = scene.question().await;
        let mut carried = Carried::default();
        let asked = exchange(client, question, &mut carried);
        let helping = async {
            let (_, secrets) = helper.asked().await;
            helper.takes(StreamPurpose::Server).await;
            helper.says(url).await;
            if hangs {
                helper.answers(secrets, &signed_in()).await;
            }
        };
        let (ended, ()) = tokio::join!(asked, helping);
        if hangs {
            assert!(ended.is_ok(), "{ended:?}");
        } else {
            assert!(
                matches!(ended, Err(Ended::Error(VaultClientError::BrowserNotOpened))),
                "{ended:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_helper_opens_no_other_page_than_the_sign_in_s() {
    let scene = Scene::new(Browser::new(Some(Ok(()))));
    let page = scene.page();
    for url in [
        "https://evil.example/".to_owned(),
        "file:///etc/passwd".to_owned(),
        // Another port than this sign-in's.
        page.replace(&format!("%3A{}%2F", scene.port), "%3A1%2F"),
        // What would end the argument of a command line.
        format!("{page}&x=\"--switch"),
        page.replace("https", "http"),
    ] {
        let (client, helper) = talking().await;
        let mut scene = Scene {
            listeners: Some(listeners().0),
            browser: Browser::new(Some(Ok(()))),
            last_chance: SOON,
            asked_again: Arc::default(),
            port: scene.port,
        };
        let (question, _server) = scene.question().await;
        let mut carried = Carried::default();
        let asked = exchange(client, question, &mut carried);
        let helping = async {
            helper.asked().await;
            helper.takes(StreamPurpose::Server).await;
            let url = BoundedString::truncating(&url);
            helper.says(FromVaultClient::OpenUrl { url }).await;
        };
        let (ended, ()) = tokio::join!(asked, helping);
        assert_eq!(what(ended), "a sign-in URL that is not one", "{url}");
        assert!(scene.browser.opened.lock().unwrap().is_empty(), "{url}");
    }
}

#[tokio::test]
async fn a_helper_that_breaks_the_protocol_gets_no_further() {
    let ready = FromVaultClient::Ready { sandbox: report() };
    let url = FromVaultClient::OpenUrl {
        url: BoundedString::truncating("https://idp.example/auth"),
    };
    let none = SocketId(99);
    for message in [
        ready,
        // This is no sign-in.
        url,
        FromVaultClient::NeedStream,
        FromVaultClient::Took { id: none },
        FromVaultClient::StreamDone { id: none },
        // Nothing was written there.
        FromVaultClient::Done {
            len: SecretLen::new(MAX_ANSWER_BYTES).unwrap(),
        },
    ] {
        let name = message.name();
        let (client, helper) = talking().await;
        let (question, _server) = revoke().await;
        let mut carried = Carried::default();
        let asked = exchange(client, question, &mut carried);
        let (ended, _secrets) = tokio::join!(asked, async {
            let (_, secrets) = helper.asked().await;
            helper.says(message).await;
            secrets
        });
        assert!(!what(ended).is_empty(), "{name}");
    }
}

#[tokio::test]
async fn an_answer_to_another_question_is_refused() {
    let (client, helper) = talking().await;
    let (question, _server) = revoke().await;
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let (ended, ()) = tokio::join!(asked, async {
        let (_, secrets) = helper.asked().await;
        helper.answers(secrets, &signed_in()).await;
    });
    assert_eq!(what(ended), "SignedIn answering RevokeSelf");
}

/// How far a helper goes before it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Until {
    Ready,
    Asked,
    Took,
    Page,
    Browser,
    CameBack,
}

#[tokio::test]
async fn a_helper_that_ends_at_any_step_ends_the_question() {
    for until in [
        Until::Ready,
        Until::Asked,
        Until::Took,
        Until::Page,
        Until::Browser,
        Until::CameBack,
    ] {
        // Without a word, and with one.
        for last_words in [None, Some(fatal())] {
            let (client, helper) = talking().await;
            let mut scene = Scene::new(Browser::new(None));
            let (port, url) = (scene.port, scene.url());
            let page = Arc::clone(&scene.browser);
            let (question, _server) = scene.question().await;
            let mut carried = Carried::default();
            let asked = exchange(client, question, &mut carried);
            let dying = async {
                let mut held = Vec::new();
                let mut browser = None;
                if until >= Until::Asked {
                    helper.asked().await;
                }
                if until >= Until::Took {
                    held.push(helper.takes(StreamPurpose::Server).await);
                }
                if until >= Until::Page {
                    helper.says(url).await;
                }
                if until >= Until::Browser {
                    page.was_asked().await;
                    browser = Some(browse(port).await);
                    held.push(helper.takes(StreamPurpose::Browser).await);
                }
                if until >= Until::CameBack {
                    helper.says(FromVaultClient::NeedStream).await;
                }
                if let Some(report) = last_words.clone() {
                    helper.says(FromVaultClient::Fatal { report }).await;
                }
                drop((helper, held));
                browser
            };
            let both = async { tokio::join!(asked, dying) };
            let (ended, _browser) = tokio::time::timeout(SOON, both).await.unwrap();
            match (&ended, &last_words) {
                (Err(Ended::Closed), None) => {}
                (Err(Ended::Fatal(said)), Some(report)) => assert_eq!(said, report),
                _ => panic!("{until:?}: {ended:?}"),
            }
            carried.end(Duration::from_millis(100)).await;
        }
    }
}

#[tokio::test]
async fn a_second_connection_that_fails_says_why() {
    let (client, helper) = talking().await;
    let mut scene = Scene::new(Browser::new(Some(Ok(()))));
    let url = scene.url();
    let (mut question, _server) = scene.question().await;
    if let Some(sign_in) = &mut question.sign_in {
        sign_in.again = Box::pin(async { Err(VaultClientError::Interrupted) });
    }
    let mut carried = Carried::default();
    let asked = exchange(client, question, &mut carried);
    let (ended, _secrets) = tokio::join!(asked, async {
        let (_, secrets) = helper.asked().await;
        helper.takes(StreamPurpose::Server).await;
        helper.says(url).await;
        helper.says(FromVaultClient::NeedStream).await;
        secrets
    });
    assert!(
        matches!(ended, Err(Ended::Error(VaultClientError::Interrupted))),
        "{ended:?}"
    );
}

#[tokio::test]
async fn a_helper_that_does_not_start_as_it_must_is_told_apart() {
    // It closes its end without a word.
    let (ours, theirs) = Channel::pair().unwrap();
    drop(theirs);
    assert!(matches!(ready(ours, SOON).await, Err(Ended::Closed)));

    // It says nothing.
    let (ours, _theirs) = Channel::pair().unwrap();
    assert!(matches!(
        ready(ours, Duration::from_millis(200)).await,
        Err(Ended::Error(VaultClientError::StartTimeout))
    ));

    // It is of another version, cannot lock itself in, or begins with something else.
    for (version, first) in [
        (PROTOCOL_VERSION + 1, None),
        (
            PROTOCOL_VERSION,
            Some(FromVaultClient::Fatal { report: fatal() }),
        ),
        (PROTOCOL_VERSION, Some(FromVaultClient::NeedStream)),
    ] {
        let (ours, theirs) = Channel::pair().unwrap();
        let sent = first.clone();
        let helper = tokio::task::spawn_blocking(move || {
            let channel = theirs.into_channel().unwrap();
            let helper: Result<HelperEndpoint<ToVaultClient, FromVaultClient>, _> =
                HelperEndpoint::handshake(channel, version);
            let helper = helper.ok();
            if let (Some(helper), Some(sent)) = (&helper, &sent) {
                helper.send(sent).unwrap();
            }
            helper
        });
        let (started, _helper) = tokio::join!(ready(ours, SOON), helper);
        let Err(ended) = started else {
            panic!("{first:?} was accepted");
        };
        match first {
            None => assert!(
                matches!(ended, Ended::Error(VaultClientError::VersionMismatch)),
                "{ended:?}"
            ),
            Some(FromVaultClient::Fatal { .. }) => {
                assert!(matches!(ended, Ended::Fatal(_)), "{ended:?}");
            }
            Some(_) => assert!(
                matches!(ended, Ended::Error(VaultClientError::Protocol { .. })),
                "{ended:?}"
            ),
        }
    }
}
