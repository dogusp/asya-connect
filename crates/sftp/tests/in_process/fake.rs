//! A file server in memory that speaks version 3 as OpenSSH's `sftp-server` does: the same numbers for
//! the same failures, the lowest free number for the next handle, one thing after the other.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use asya_connect_sftp::{Client, ClientLimits, Files, ServerInfo, SftpError};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf, duplex, split};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;

pub const OPEN: u8 = 3;
pub const CLOSE: u8 = 4;
pub const READ: u8 = 5;
pub const WRITE: u8 = 6;
pub const LSTAT: u8 = 7;
pub const FSTAT: u8 = 8;
pub const SETSTAT: u8 = 9;
pub const FSETSTAT: u8 = 10;
pub const OPENDIR: u8 = 11;
pub const READDIR: u8 = 12;
pub const REMOVE: u8 = 13;
pub const MKDIR: u8 = 14;
pub const RMDIR: u8 = 15;
pub const REALPATH: u8 = 16;
pub const STAT: u8 = 17;
pub const RENAME: u8 = 18;
pub const READLINK: u8 = 19;
pub const EXTENDED: u8 = 200;

pub const STATUS: u8 = 101;
pub const HANDLE: u8 = 102;
pub const DATA: u8 = 103;
pub const NAME: u8 = 104;
pub const ATTRS: u8 = 105;
pub const EXTENDED_REPLY: u8 = 201;

pub const LSETSTAT: &str = "lsetstat@openssh.com";
/// When everything here is that was written just now.
pub const NOW: u32 = 1_800_000_000;

pub const HOME: &[u8] = b"/home/deploy";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    File {
        data: Vec<u8>,
        mode: u32,
        modified: u32,
    },
    Folder {
        mode: u32,
    },
    Link(Vec<u8>),
    Pipe,
}

pub fn file(data: &[u8]) -> Node {
    Node::File {
        data: data.to_vec(),
        mode: 0o644,
        modified: 1_700_000_000,
    }
}

/// An open file or folder.
#[derive(Debug)]
struct Open {
    path: Vec<u8>,
    /// What a folder still has to tell.
    left: Option<VecDeque<Vec<u8>>>,
}

/// A request, as far as the tests look at it.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    pub id: u32,
    pub kind: u8,
    /// The name of an extended request.
    pub name: Vec<u8>,
    pub path: Vec<u8>,
    pub to: Vec<u8>,
    pub handle: u32,
    pub offset: u64,
    /// How much is asked for, or comes.
    pub length: usize,
    /// How it is opened.
    pub flags: u32,
    data: Vec<u8>,
    size: Option<u64>,
    mode: Option<u32>,
    times: Option<(u32, u32)>,
}

/// Everything the server has and everything it saw.
#[derive(Debug, Default)]
pub struct Disk {
    pub nodes: BTreeMap<Vec<u8>, Node>,
    open: BTreeMap<u32, Open>,
    pub seen: Vec<Seen>,
    /// The most answers that were held back together: how many requests were under way.
    pub most_waiting: usize,
    /// Requests with a handle that is not open.
    pub bogus: usize,
    /// Free bytes; none: enough.
    pub room: Option<u64>,
}

impl Disk {
    pub fn new(nodes: impl IntoIterator<Item = (&'static str, Node)>) -> Self {
        let mut disk = Disk::default();
        for folder in ["/", "/home", "/home/deploy", "/srv"] {
            disk.nodes
                .insert(folder.into(), Node::Folder { mode: 0o755 });
        }
        for (path, node) in nodes {
            disk.nodes.insert(path.into(), node);
        }
        disk
    }

    pub fn open_handles(&self) -> usize {
        self.open.len()
    }

    pub fn count(&self, kind: u8) -> usize {
        self.seen.iter().filter(|seen| seen.kind == kind).count()
    }

    /// How many requests came for an extension.
    pub fn asked(&self, name: &str) -> usize {
        let name = name.as_bytes();
        self.seen.iter().filter(|seen| seen.name == name).count()
    }

    pub fn modified(&self, path: &str) -> u32 {
        match self.nodes.get(path.as_bytes()) {
            Some(Node::File { modified, .. }) => *modified,
            other => panic!("{path} is {other:?}"),
        }
    }

    pub fn data(&self, path: &str) -> &[u8] {
        match self.nodes.get(path.as_bytes()) {
            Some(Node::File { data, .. }) => data,
            other => panic!("{path} is {other:?}"),
        }
    }

    pub fn mode(&self, path: &str) -> u32 {
        match self.nodes.get(path.as_bytes()) {
            Some(Node::File { mode, .. } | Node::Folder { mode }) => *mode,
            other => panic!("{path} is {other:?}"),
        }
    }

    pub fn has(&self, path: &str) -> bool {
        self.nodes.contains_key(path.as_bytes())
    }
}

/// What the server does with one request in place of what it should.
pub enum Act {
    AsItShould,
    /// This number, and nothing is done.
    Refuse(u32),
    /// It is done, and nothing is said of it.
    Silence,
    /// Nothing is done, and these bytes are sent.
    Say(Vec<u8>),
    /// It is done and answered, and then the connection ends.
    LastOne,
}

pub enum Order {
    /// Each answer before the next request is looked at.
    AsAsked,
    /// All that wait at a time, in an order that comes from this number.
    Shuffled(u64),
}

type Fault = Box<dyn FnMut(&Seen, &mut Disk) -> Act + Send>;

/// How a server behaves.
pub struct Manner {
    pub extensions: Vec<(&'static str, &'static str)>,
    pub limits: [u64; 4],
    pub order: Order,
    /// So long it takes for each request.
    pub pause: Duration,
    /// It reads no more than this at once, whatever is asked.
    pub most_read: usize,
    pub fault: Fault,
}

impl Default for Manner {
    fn default() -> Self {
        Manner {
            extensions: vec![
                ("posix-rename@openssh.com", "1"),
                ("fstatvfs@openssh.com", "2"),
                ("fsync@openssh.com", "1"),
                ("limits@openssh.com", "1"),
                (LSETSTAT, "1"),
            ],
            limits: [262_144, 261_120, 261_120, 1019],
            order: Order::AsAsked,
            pause: Duration::ZERO,
            most_read: usize::MAX,
            fault: Box::new(|_, _| Act::AsItShould),
        }
    }
}

impl Manner {
    /// A server without any extension, so with reads and writes of 32 KiB.
    pub fn plain() -> Self {
        Manner {
            extensions: Vec::new(),
            ..Manner::default()
        }
    }

    pub fn with_fault(fault: impl FnMut(&Seen, &mut Disk) -> Act + Send + 'static) -> Self {
        Manner {
            fault: Box::new(fault),
            ..Manner::default()
        }
    }
}

/// A client that runs, and its server.
pub struct Session {
    pub files: Files,
    pub info: ServerInfo,
    pub end: JoinHandle<SftpError>,
    disk: Arc<Mutex<Disk>>,
}

impl Session {
    pub fn disk(&self) -> MutexGuard<'_, Disk> {
        self.disk.lock().unwrap()
    }

    /// Gives both sides the time to finish what nobody waits for.
    pub async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    /// No handle is open and none was used that was not.
    pub async fn is_clean(&self) {
        self.settle().await;
        let disk = self.disk();
        assert_eq!((disk.open_handles(), disk.bogus), (0, 0));
    }
}

pub async fn connect(disk: Disk, manner: Manner) -> Session {
    connect_with(disk, manner, ClientLimits::default()).await
}

pub async fn connect_with(disk: Disk, manner: Manner, limits: ClientLimits) -> Session {
    let (ours, theirs) = duplex(64 * 1024);
    let disk = Arc::new(Mutex::new(disk));
    tokio::spawn(serve(theirs, Arc::clone(&disk), manner));
    let (client, info) = Client::start(ours, limits).await.unwrap();
    let (files, requests) = client.files();
    Session {
        files,
        info,
        end: tokio::spawn(client.run(requests)),
        disk,
    }
}

async fn serve(stream: DuplexStream, disk: Arc<Mutex<Disk>>, manner: Manner) {
    let (mut from, mut to) = split(stream);
    let (tell, requests) = mpsc::unbounded_channel();
    // A task of its own, so that looking whether more comes never cuts a packet.
    tokio::spawn(async move {
        while let Some(packet) = read_packet(&mut from).await {
            if tell.send(packet).is_err() {
                return;
            }
        }
    });
    answer_all(&mut to, requests, disk, manner).await;
    // The other half is still in the task above, so dropping this one would not end the stream.
    let _ = to.shutdown().await;
}

async fn answer_all(
    to: &mut WriteHalf<DuplexStream>,
    mut requests: mpsc::UnboundedReceiver<Vec<u8>>,
    disk: Arc<Mutex<Disk>>,
    mut manner: Manner,
) {
    let mut held: Vec<Vec<u8>> = Vec::new();
    loop {
        let packet = if held.is_empty() {
            requests.recv().await
        } else {
            match timeout(Duration::from_millis(1), requests.recv()).await {
                Ok(packet) => packet,
                Err(_) => {
                    if let Order::Shuffled(seed) = &mut manner.order {
                        shuffle(&mut held, seed);
                    }
                    {
                        let mut disk = disk.lock().unwrap();
                        disk.most_waiting = disk.most_waiting.max(held.len());
                    }
                    if !write_all(to, held.drain(..)).await {
                        return;
                    }
                    continue;
                }
            }
        };
        let Some(packet) = packet else { return };
        let mut last = false;
        let answer = if packet[0] == 1 {
            Some(version(&manner))
        } else {
            let seen = parse(&packet);
            let mut disk = disk.lock().unwrap();
            disk.seen.push(Seen {
                data: Vec::new(),
                ..seen.clone()
            });
            match (manner.fault)(&seen, &mut disk) {
                Act::AsItShould => Some(answer(&seen, &mut disk, &manner)),
                Act::Refuse(code) => Some(status(seen.id, code)),
                Act::Silence => {
                    answer(&seen, &mut disk, &manner);
                    None
                }
                Act::Say(bytes) => Some(bytes),
                Act::LastOne => {
                    last = true;
                    Some(answer(&seen, &mut disk, &manner))
                }
            }
        };
        if !manner.pause.is_zero() {
            tokio::time::sleep(manner.pause).await;
        }
        match manner.order {
            Order::AsAsked => {
                if !write_all(to, answer.into_iter()).await {
                    return;
                }
            }
            Order::Shuffled(_) => held.extend(answer),
        }
        if last {
            write_all(to, held.drain(..)).await;
            return;
        }
    }
}

async fn write_all(
    to: &mut WriteHalf<DuplexStream>,
    packets: impl Iterator<Item = Vec<u8>>,
) -> bool {
    for packet in packets {
        if to.write_all(&packet).await.is_err() {
            return false;
        }
    }
    true
}

async fn read_packet(from: &mut ReadHalf<DuplexStream>) -> Option<Vec<u8>> {
    let length = from.read_u32().await.ok()?;
    let mut packet = vec![0; length as usize];
    from.read_exact(&mut packet).await.ok()?;
    Some(packet)
}

/// Fisher and Yates, with a generator of one line.
fn shuffle(packets: &mut [Vec<u8>], seed: &mut u64) {
    for last in (1..packets.len()).rev() {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        packets.swap(last, (*seed >> 33) as usize % (last + 1));
    }
}

pub fn string(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

/// A whole packet with its length.
pub fn frame(kind: u8, id: u32, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    [
        &(body.len() as u32 + 5).to_be_bytes()[..],
        &[kind],
        &id.to_be_bytes(),
        &body,
    ]
    .concat()
}

pub fn status(id: u32, code: u32) -> Vec<u8> {
    let words: &[u8] = match code {
        0 => b"Success",
        1 => b"End of file",
        2 => b"No such file",
        3 => b"Permission denied",
        _ => b"Failure",
    };
    frame(
        STATUS,
        id,
        &[&code.to_be_bytes(), &string(words), &string(b"")],
    )
}

pub fn version(manner: &Manner) -> Vec<u8> {
    let extensions: Vec<u8> = manner
        .extensions
        .iter()
        .flat_map(|(name, data)| [string(name.as_bytes()), string(data.as_bytes())].concat())
        .collect();
    frame(2, 3, &[&extensions])
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> &'a [u8] {
    let (now, after) = rest.split_at(count);
    *rest = after;
    now
}

fn take_u32(rest: &mut &[u8]) -> u32 {
    u32::from_be_bytes(take(rest, 4).try_into().unwrap())
}

fn take_u64(rest: &mut &[u8]) -> u64 {
    u64::from_be_bytes(take(rest, 8).try_into().unwrap())
}

fn take_string(rest: &mut &[u8]) -> Vec<u8> {
    let count = take_u32(rest) as usize;
    take(rest, count).to_vec()
}

fn take_handle(rest: &mut &[u8]) -> u32 {
    u32::from_be_bytes(take_string(rest).try_into().unwrap())
}

/// Reads a request; one that is not well formed stops the test.
fn parse(packet: &[u8]) -> Seen {
    let mut rest = packet;
    let mut seen = Seen {
        kind: take(&mut rest, 1)[0],
        id: take_u32(&mut rest),
        ..Seen::default()
    };
    let attributes = |rest: &mut &[u8], seen: &mut Seen| {
        let flags = take_u32(rest);
        seen.size = (flags & 1 != 0).then(|| take_u64(rest));
        if flags & 2 != 0 {
            take(rest, 8);
        }
        seen.mode = (flags & 4 != 0).then(|| take_u32(rest));
        seen.times = (flags & 8 != 0).then(|| (take_u32(rest), take_u32(rest)));
    };
    match seen.kind {
        OPEN => {
            seen.path = take_string(&mut rest);
            seen.flags = take_u32(&mut rest);
            attributes(&mut rest, &mut seen);
        }
        CLOSE | FSTAT | READDIR => seen.handle = take_handle(&mut rest),
        READ => {
            seen.handle = take_handle(&mut rest);
            seen.offset = take_u64(&mut rest);
            seen.length = take_u32(&mut rest) as usize;
        }
        WRITE => {
            seen.handle = take_handle(&mut rest);
            seen.offset = take_u64(&mut rest);
            seen.data = take_string(&mut rest);
            seen.length = seen.data.len();
        }
        SETSTAT | MKDIR => {
            seen.path = take_string(&mut rest);
            attributes(&mut rest, &mut seen);
        }
        FSETSTAT => {
            seen.handle = take_handle(&mut rest);
            attributes(&mut rest, &mut seen);
        }
        RENAME => {
            seen.path = take_string(&mut rest);
            seen.to = take_string(&mut rest);
        }
        EXTENDED => {
            seen.name = take_string(&mut rest);
            match &seen.name.clone()[..] {
                b"posix-rename@openssh.com" => {
                    seen.path = take_string(&mut rest);
                    seen.to = take_string(&mut rest);
                }
                b"fsync@openssh.com" | b"fstatvfs@openssh.com" => {
                    seen.handle = take_handle(&mut rest);
                }
                b"lsetstat@openssh.com" => {
                    seen.path = take_string(&mut rest);
                    attributes(&mut rest, &mut seen);
                }
                _ => {}
            }
        }
        _ => seen.path = take_string(&mut rest),
    }
    assert!(rest.is_empty(), "{} bytes too many", rest.len());
    seen
}

/// From the home folder, where it does not begin with a slash.
fn full(path: &[u8]) -> Vec<u8> {
    match path {
        b"." | b"" => HOME.to_vec(),
        [b'/', ..] => path.to_vec(),
        _ => [HOME, b"/", path].concat(),
    }
}

/// Where a path leads, through its last part only.
fn follow(disk: &Disk, path: &[u8]) -> Option<Vec<u8>> {
    let mut path = full(path);
    for _ in 0..8 {
        match disk.nodes.get(&path)? {
            Node::Link(to) => {
                path = if to.starts_with(b"/") {
                    to.clone()
                } else {
                    let folder = path.iter().rposition(|byte| *byte == b'/').unwrap();
                    [&path[..=folder], &to[..]].concat()
                };
            }
            _ => return Some(path),
        }
    }
    None
}

/// An answer to a look that says this of a file, whatever is there.
pub fn says_file(id: u32, size: u64, owner: u32, modified: u32) -> Vec<u8> {
    frame(
        ATTRS,
        id,
        &[
            &0x0f_u32.to_be_bytes(),
            &size.to_be_bytes(),
            &owner.to_be_bytes(),
            &100_u32.to_be_bytes(),
            &0o100_644_u32.to_be_bytes(),
            &modified.to_be_bytes(),
            &modified.to_be_bytes(),
        ],
    )
}

fn attributes(node: &Node) -> Vec<u8> {
    let (mode, size, modified) = match node {
        Node::File {
            data,
            mode,
            modified,
        } => (0o100_000 | mode, data.len() as u64, *modified),
        Node::Folder { mode } => (0o040_000 | mode, 4096, 1),
        Node::Link(to) => (0o120_777, to.len() as u64, 1),
        Node::Pipe => (0o010_644, 0, 1),
    };
    [
        &0x0f_u32.to_be_bytes()[..],
        &size.to_be_bytes(),
        &1000_u32.to_be_bytes(),
        &100_u32.to_be_bytes(),
        &mode.to_be_bytes(),
        &modified.to_be_bytes(),
        &modified.to_be_bytes(),
    ]
    .concat()
}

/// An entry in an answer with names.
pub fn item(name: &[u8], attributes: &[u8]) -> Vec<u8> {
    [
        &string(name)[..],
        &string(b"-rw-r--r-- 1 deploy"),
        attributes,
    ]
    .concat()
}

/// Does what is asked, and answers it.
fn answer(seen: &Seen, disk: &mut Disk, manner: &Manner) -> Vec<u8> {
    let id = seen.id;
    let by_handle = matches!(seen.kind, CLOSE | READ | WRITE | FSTAT | FSETSTAT | READDIR)
        || matches!(
            &seen.name[..],
            b"fsync@openssh.com" | b"fstatvfs@openssh.com"
        );
    if by_handle && !disk.open.contains_key(&seen.handle) {
        disk.bogus += 1;
        return status(id, 4);
    }
    let of_handle = disk.open.get(&seen.handle).map(|open| open.path.clone());
    let opened = |disk: &mut Disk, path: Vec<u8>, left| {
        let number = (0..)
            .find(|number| !disk.open.contains_key(number))
            .unwrap();
        disk.open.insert(number, Open { path, left });
        frame(HANDLE, id, &[&string(&number.to_be_bytes())])
    };
    match seen.kind {
        OPEN => {
            let path = follow(disk, &seen.path).unwrap_or_else(|| full(&seen.path));
            match disk.nodes.get(&path) {
                Some(_) if seen.flags & 0x20 != 0 => return status(id, 4),
                Some(Node::File { .. }) => {}
                Some(Node::Pipe) => panic!("a pipe was opened"),
                Some(_) => return status(id, 4),
                None if seen.flags & 0x08 != 0 => {
                    disk.nodes.insert(
                        path.clone(),
                        Node::File {
                            data: Vec::new(),
                            mode: seen.mode.unwrap_or(0o644),
                            modified: NOW,
                        },
                    );
                }
                None => return status(id, 2),
            }
            opened(disk, path, None)
        }
        OPENDIR => {
            let Some(path) = follow(disk, &seen.path) else {
                return status(id, 2);
            };
            if !matches!(disk.nodes.get(&path), Some(Node::Folder { .. })) {
                return status(id, 2);
            }
            let before = if path == b"/" {
                path.clone()
            } else {
                [&path[..], b"/"].concat()
            };
            let names = disk
                .nodes
                .keys()
                .filter_map(|node| node.strip_prefix(&before[..]))
                .filter(|name| !name.is_empty() && !name.contains(&b'/'))
                .map(<[u8]>::to_vec);
            let left = [b".".to_vec(), b"..".to_vec()]
                .into_iter()
                .chain(names)
                .collect();
            opened(disk, path, Some(left))
        }
        CLOSE => {
            disk.open.remove(&seen.handle);
            status(id, 0)
        }
        READ => match disk.nodes.get(&of_handle.unwrap()) {
            Some(Node::File { data, .. }) => {
                let from = usize::try_from(seen.offset).unwrap().min(data.len());
                let count = seen.length.min(manner.most_read).min(data.len() - from);
                if count == 0 {
                    status(id, 1)
                } else {
                    frame(DATA, id, &[&string(&data[from..from + count])])
                }
            }
            _ => status(id, 4),
        },
        WRITE => {
            if let Some(room) = &mut disk.room {
                let length = seen.length as u64;
                if *room < length {
                    return status(id, 4);
                }
                *room -= length;
            }
            let Some(Node::File { data, modified, .. }) = disk.nodes.get_mut(&of_handle.unwrap())
            else {
                return status(id, 4);
            };
            *modified = NOW;
            let from = usize::try_from(seen.offset).unwrap();
            let end = from + seen.data.len();
            if data.len() < end {
                data.resize(end, 0);
            }
            data[from..end].copy_from_slice(&seen.data);
            status(id, 0)
        }
        READDIR => {
            let open = disk.open.get_mut(&seen.handle).unwrap();
            let Some(left) = &mut open.left else {
                return status(id, 4);
            };
            let names: Vec<Vec<u8>> = left.drain(..left.len().min(100)).collect();
            if names.is_empty() {
                return status(id, 1);
            }
            let folder = of_handle.unwrap();
            let dots = Node::Folder { mode: 0o755 };
            let items: Vec<u8> = names
                .iter()
                .flat_map(|name| {
                    let slash: &[u8] = if folder == b"/" { b"" } else { b"/" };
                    let path = [&folder[..], slash, &name[..]].concat();
                    let node = disk.nodes.get(&path).unwrap_or(&dots);
                    item(name, &attributes(node))
                })
                .collect();
            frame(NAME, id, &[&(names.len() as u32).to_be_bytes(), &items])
        }
        LSTAT | STAT | FSTAT => {
            let path = match (seen.kind, of_handle) {
                (FSTAT, Some(path)) => Some(path),
                (STAT, _) => follow(disk, &seen.path),
                _ => Some(full(&seen.path)),
            };
            match path.and_then(|path| disk.nodes.get(&path)) {
                Some(node) => frame(ATTRS, id, &[&attributes(node)]),
                None => status(id, 2),
            }
        }
        SETSTAT | FSETSTAT => {
            let path = if seen.kind == SETSTAT {
                follow(disk, &seen.path)
            } else {
                of_handle
            };
            change(disk, path, seen)
        }
        REMOVE => match disk.nodes.get(&full(&seen.path)) {
            Some(Node::Folder { .. }) => status(id, 4),
            Some(_) => {
                disk.nodes.remove(&full(&seen.path));
                status(id, 0)
            }
            None => status(id, 2),
        },
        RMDIR => {
            let path = full(&seen.path);
            let within = [&path[..], b"/"].concat();
            if disk.nodes.keys().any(|node| node.starts_with(&within)) {
                return status(id, 4);
            }
            match disk.nodes.remove(&path) {
                Some(Node::Folder { .. }) => status(id, 0),
                Some(other) => {
                    disk.nodes.insert(path, other);
                    status(id, 2)
                }
                None => status(id, 2),
            }
        }
        MKDIR => {
            let path = full(&seen.path);
            if disk.nodes.contains_key(&path) {
                return status(id, 4);
            }
            let mode = seen.mode.unwrap_or(0o777);
            disk.nodes.insert(path, Node::Folder { mode });
            status(id, 0)
        }
        REALPATH => frame(
            NAME,
            id,
            &[&1_u32.to_be_bytes(), &item(&full(&seen.path), &[0; 4])],
        ),
        READLINK => match disk.nodes.get(&full(&seen.path)) {
            Some(Node::Link(to)) => frame(NAME, id, &[&1_u32.to_be_bytes(), &item(to, &[0; 4])]),
            Some(_) => status(id, 5),
            None => status(id, 2),
        },
        RENAME => rename(disk, seen, false),
        EXTENDED => match &seen.name[..] {
            b"posix-rename@openssh.com" => rename(disk, seen, true),
            b"fsync@openssh.com" => status(id, 0),
            b"lsetstat@openssh.com" => change(disk, Some(full(&seen.path)), seen),
            b"limits@openssh.com" => {
                let numbers: Vec<u8> = manner.limits.iter().flat_map(|n| n.to_be_bytes()).collect();
                frame(EXTENDED_REPLY, id, &[&numbers])
            }
            b"fstatvfs@openssh.com" => {
                let free = disk.room.unwrap_or(1 << 40);
                let numbers: Vec<u8> = [4096, 1, 1 << 50, free, free, 9, 9, 9, 1, 0, 255]
                    .iter()
                    .flat_map(|n: &u64| n.to_be_bytes())
                    .collect();
                frame(EXTENDED_REPLY, id, &[&numbers])
            }
            _ => status(id, 8),
        },
        _ => status(id, 8),
    }
}

/// Changes what is at `path` itself.
fn change(disk: &mut Disk, path: Option<Vec<u8>>, seen: &Seen) -> Vec<u8> {
    match path.and_then(|path| disk.nodes.get_mut(&path)) {
        Some(Node::File {
            data,
            mode,
            modified,
        }) => {
            if let Some(size) = seen.size {
                data.resize(usize::try_from(size).unwrap(), 0);
                *modified = NOW;
            }
            *mode = seen.mode.unwrap_or(*mode);
            *modified = seen.times.map_or(*modified, |(_, changed)| changed);
            status(seen.id, 0)
        }
        Some(Node::Folder { mode }) => {
            *mode = seen.mode.unwrap_or(*mode);
            status(seen.id, 0)
        }
        // Linux has no rights of links; their time can be changed.
        Some(Node::Link(_)) if seen.mode.is_none() => status(seen.id, 0),
        Some(_) => status(seen.id, 4),
        None => status(seen.id, 2),
    }
}

fn rename(disk: &mut Disk, seen: &Seen, replace: bool) -> Vec<u8> {
    let (from, to) = (full(&seen.path), full(&seen.to));
    if !disk.nodes.contains_key(&from) {
        return status(seen.id, 2);
    }
    let there = disk.nodes.get(&to);
    if there.is_some() && (!replace || matches!(there, Some(Node::Folder { .. }))) {
        return status(seen.id, 4);
    }
    let node = disk.nodes.remove(&from).unwrap();
    disk.nodes.insert(to, node);
    status(seen.id, 0)
}
