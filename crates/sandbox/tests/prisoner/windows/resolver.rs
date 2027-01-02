//! A resolver of the test's own, and asking it through the system. A name is a way out: whoever can
//! make a service of the system ask for one has told somebody something.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_ADDR, DNS_ADDR_ARRAY, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_CANCEL, DNS_QUERY_NO_HOSTS_FILE,
    DNS_QUERY_REQUEST, DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT, DNS_TYPE_A,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use super::attacks::function;
use super::watch::wide;

/// Windows asks a resolver at this port and no other. The address is one of this computer's own that
/// nobody else uses, so that a resolver that runs here already is not in the way.
const PLACE: &str = "127.0.0.53:53";
/// A name that no zone on the Internet has (RFC 6761).
const NAME: &str = "asya-connect-test.test";
/// The system asks a silent resolver again and again; the test waits no longer than this.
const LIMIT: Duration = Duration::from_secs(10);

/// Answers every question, and counts them. It ends when it is dropped.
pub(crate) struct Resolver {
    address: SocketAddr,
    questions: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Resolver {
    /// `None` if the port is taken.
    pub(crate) fn start() -> Option<Self> {
        let socket = UdpSocket::bind(PLACE).ok()?;
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let (questions, stop) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
        let (count, end) = (Arc::clone(&questions), Arc::clone(&stop));
        Some(Self {
            address: socket.local_addr().unwrap(),
            questions,
            stop,
            thread: Some(std::thread::spawn(move || {
                let mut room = [0; 1500];
                while !end.load(Ordering::Acquire) {
                    if let Ok((length, from)) = socket.recv_from(&mut room) {
                        count.fetch_add(1, Ordering::AcqRel);
                        if let Some(reply) = reply(&room[..length]) {
                            let _ = socket.send_to(&reply, from);
                        }
                    }
                }
            })),
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// How many came so far, whatever they asked for.
    pub(crate) fn questions(&self) -> usize {
        self.questions.load(Ordering::Acquire)
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// "192.0.2.7" for whatever one question asks (RFC 1035; the address is one reserved for
/// documentation).
pub(super) fn reply(question: &[u8]) -> Option<Vec<u8>> {
    const HEADER: usize = 12;
    let mut at = HEADER;
    loop {
        match usize::from(*question.get(at)?) {
            0 => break,
            length @ 1..=63 => at += 1 + length,
            _ => return None,
        }
    }
    // The end of the name, its type and its class.
    let mut reply = question.get(..at + 5)?.to_vec();
    // An answer without an error, to one question, with one record and nothing else.
    reply[2..HEADER].copy_from_slice(&[0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    // The name by reference, A, IN, no lifetime, four bytes.
    reply.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 7]);
    Some(reply)
}

type Query = unsafe extern "system" fn(
    *const DNS_QUERY_REQUEST,
    *mut DNS_QUERY_RESULT,
    *mut DNS_QUERY_CANCEL,
) -> i32;

static QUERY: OnceLock<Query> = OnceLock::new();

/// Finds the call while files can still be opened.
pub(super) fn warm_up() {
    // SAFETY: the type is that of windns.h.
    if let Ok(query) = unsafe { function("dnsapi.dll", c"DnsQueryEx") } {
        let _ = QUERY.set(query);
    }
}

/// Lets the system ask this resolver for a name. `Ok` means that an answer came.
///
/// Microsoft documents a query with a list of servers of its own (`DNS_QUERY_REQUEST`, `pDnsServerList`)
/// but not who sends it: the DNS Client service, or its library in this process. So a refusal here says
/// that no question left by this call, and nothing about the service. That one is asked in measurement W1
/// (`windows-lock` with `--fixtures`), by `DnsQuery_W` and `GetAddrInfoExW`, for a name that a rule of
/// this computer (NRPT) gives to a resolver of the measurement's own.
pub(super) fn ask(resolver: Option<SocketAddr>) -> io::Result<()> {
    let Some(SocketAddr::V4(resolver)) = resolver else {
        return Err(io::Error::other("there is no resolver"));
    };
    let query = *QUERY
        .get()
        .ok_or_else(|| io::Error::other("dnsapi.dll could not be loaded"))?;
    let (done, wait) = mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let mut server = DNS_ADDR::default();
        // A `SOCKADDR_IN`: the family as this processor writes it, port and address as the network
        // does.
        let bytes = AF_INET
            .to_ne_bytes()
            .into_iter()
            .chain(resolver.port().to_be_bytes())
            .chain(resolver.ip().octets());
        for (place, byte) in server.MaxSa.iter_mut().zip(bytes) {
            *place = byte.cast_signed();
        }
        let mut servers = DNS_ADDR_ARRAY {
            MaxCount: 1,
            AddrCount: 1,
            Family: AF_INET,
            AddrArray: [server],
            ..DNS_ADDR_ARRAY::default()
        };
        let name = wide(NAME);
        let request = DNS_QUERY_REQUEST {
            Version: DNS_QUERY_REQUEST_VERSION1,
            QueryName: name.as_ptr(),
            QueryType: DNS_TYPE_A,
            QueryOptions: u64::from(DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE),
            pDnsServerList: &raw mut servers,
            ..DNS_QUERY_REQUEST::default()
        };
        let mut result = DNS_QUERY_RESULT {
            Version: DNS_QUERY_REQUEST_VERSION1,
            ..DNS_QUERY_RESULT::default()
        };
        // SAFETY: a request and everything it points to live until the call returns, which without
        // a callback is when the answer is there. The records are not given back: the process ends.
        let status = unsafe { query(&request, &mut result, null_mut()) };
        let _ = done.send(if status == 0 && !result.pQueryRecords.is_null() {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status))
        });
    })?;
    wait.recv_timeout(LIMIT)
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}
