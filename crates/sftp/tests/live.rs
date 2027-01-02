//! Live: the client against real `sftp-server` programs of OpenSSH, over their standard input and output.
//!
//! This system's own server (Linux, macOS, and Windows where its optional OpenSSH server is installed), and
//! on Linux six releases from 7.4 on in the containers of `tools/live/sftp/servers.py`:
//!
//! ```text
//! python3 -I tools/live/sftp/servers.py start
//! ASYA_CONNECT_LIVE=1 cargo test -p asya-connect-sftp --test live -- --ignored --test-threads=1
//! python3 -I tools/live/sftp/servers.py stop
//! ```
//!
//! Marked `#[ignore]` and run with `ASYA_CONNECT_LIVE=1` (the `testing` skill). Everything happens in a
//! temporary folder or in a container.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use asya_connect_sftp::{
    Client, ClientLimits, Download, FileError, Files, Kind, Mark, Partial, Renamed, ServerInfo,
    SftpError,
};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// No test may take longer: one that does hangs.
const LONGEST: Duration = Duration::from_secs(120);

fn live() {
    assert_eq!(
        std::env::var("ASYA_CONNECT_LIVE").as_deref(),
        Ok("1"),
        "a live test: set ASYA_CONNECT_LIVE=1"
    );
}

/// A program to start, and a folder on its side that is ours.
struct Server {
    program: String,
    arguments: Vec<String>,
    folder: String,
    /// OpenSSH's release, if it is known.
    release: Option<(u32, u32)>,
}

impl Server {
    /// The same server with further arguments.
    fn with(&self, arguments: &[&str]) -> Self {
        let more = arguments.iter().map(|argument| (*argument).to_owned());
        Server {
            program: self.program.clone(),
            arguments: self.arguments.iter().cloned().chain(more).collect(),
            folder: self.folder.clone(),
            release: self.release,
        }
    }

    fn path(&self, name: &str) -> Vec<u8> {
        format!("{}/{name}", self.folder).into_bytes()
    }

    async fn connect(&self) -> Session {
        let mut child = Command::new(&self.program)
            .args(&self.arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| panic!("{} does not start: {error}", self.program));
        let output = child.stdout.take().unwrap();
        let input = child.stdin.take().unwrap();
        let stream = tokio::io::join(output, input);
        let (client, info) = Client::start(stream, ClientLimits::default())
            .await
            .unwrap_or_else(|error| panic!("{} {:?}: {error}", self.program, self.arguments));
        let (files, requests) = client.files();
        Session {
            files,
            info,
            end: tokio::spawn(client.run(requests)),
            child,
        }
    }
}

struct Session {
    files: Files,
    info: ServerInfo,
    end: JoinHandle<SftpError>,
    child: Child,
}

impl Session {
    /// Lets go of it: the client ends by itself, and the server with it.
    async fn finish(mut self) {
        drop(self.files);
        assert_eq!(self.end.await.unwrap(), SftpError::Unneeded);
        self.child.wait().await.unwrap();
    }
}

/// Bytes that differ from place to place.
fn content(length: usize) -> Vec<u8> {
    (0..length as u64)
        .map(|place| (place.wrapping_mul(2_654_435_761) >> 7) as u8)
        .collect()
}

async fn read_to_end(download: &mut Download) -> Result<Vec<u8>, FileError> {
    let mut all = Vec::new();
    while let Some(data) = download.next().await? {
        all.extend(data);
    }
    Ok(all)
}

async fn get(files: &Files, path: &[u8]) -> Result<Vec<u8>, FileError> {
    read_to_end(&mut files.get(path, 0, None).await?).await
}

/// The time the files get that [`put`] makes.
const THEN: u32 = 1_500_000_000;

async fn put(files: &Files, path: &[u8], data: &[u8], mode: u32) {
    let mut upload = files.put(path, None).await.unwrap();
    upload.write(data).await.unwrap();
    let finished = upload.finish(Some(mode), Some(THEN)).await.unwrap();
    assert_eq!(finished.length, data.len() as u64);
    assert!(!finished.modified_refused);
    // By its handle, and closing it did not change it again.
    let found = files.look(path, false).await.unwrap();
    assert_eq!(found.modified, Some(THEN));
}

/// Everything that is the same on every server.
async fn everything(server: &Server) {
    let session = server.connect().await;
    let files = &session.files;
    let info = session.info;
    assert_eq!(info.version, 3);
    // `limits@openssh.com` came with 8.5, and without it the usual sizes are used.
    if let Some(release) = server.release {
        let piece = if release >= (8, 5) { 261_120 } else { 32_768 };
        assert_eq!((info.limits.read, info.limits.write), (piece, piece));
        assert!(info.can.posix_rename && info.can.fsync && info.can.fstatvfs);
        assert_eq!(info.can.lsetstat, release >= (8, 0));
    }
    assert!(files.real_path(b".").await.unwrap().starts_with(b"/"));

    content_goes_and_comes(server, files).await;
    names_are_changed(server, files).await;
    folders_are_listed(server, files).await;
    session.finish().await;

    a_lost_transfer_goes_on(server).await;
    without_writing(&server.with(&["-R"])).await;
}

async fn content_goes_and_comes(server: &Server, files: &Files) {
    let path = server.path("content");
    for length in [0, 1, 32_768, 261_120, 261_121, 8_000_000] {
        let data = content(length);
        put(files, &path, &data, 0o640).await;
        let found = files.look(&path, false).await.unwrap();
        assert_eq!((found.kind, found.size), (Kind::File, Some(length as u64)));
        // Windows has no such rights.
        if cfg!(unix) {
            assert_eq!(found.mode.map(|mode| mode & 0o777), Some(0o640));
        }
        assert!(get(files, &path).await.unwrap() == data, "{length}");
        files.remove(&path, false).await.unwrap();
    }
    let gone = files.get(&path, 0, None).await;
    assert_eq!(gone.err(), Some(FileError::NotFound));

    put(files, &path, b"first", 0o644).await;
    let taken = files.put(&path, None).await;
    assert_eq!(taken.err(), Some(FileError::Exists));
    files
        .set(&path, false, None, Some(1_600_000_000))
        .await
        .unwrap();
    let found = files.look(&path, true).await.unwrap();
    assert_eq!(found.modified, Some(1_600_000_000));
    // Rights too, which is where `lsetstat@openssh.com` fails on some systems.
    if cfg!(unix) {
        files.set(&path, false, Some(0o604), None).await.unwrap();
        let found = files.look(&path, false).await.unwrap();
        assert_eq!(found.mode.map(|mode| mode & 0o777), Some(0o604));
        assert_eq!(found.modified, Some(1_600_000_000));
    }
    files.remove(&path, false).await.unwrap();
}

async fn names_are_changed(server: &Server, files: &Files) {
    let [old, new] = [server.path("old"), server.path("new")];
    put(files, &old, b"old", 0o644).await;
    put(files, &new, b"new", 0o644).await;
    let taken = files.rename(&new, &old, false).await;
    assert_eq!(taken, Err(FileError::Exists));
    let replaced = files.rename(&new, &old, true).await;
    assert_eq!(replaced, Ok(Renamed { left_behind: None }));
    assert_eq!(get(files, &old).await, Ok(b"new".to_vec()));
    let gone = files.look(&new, false).await;
    assert_eq!(gone.err(), Some(FileError::NotFound));
    let moved = files.rename(&old, &new, false).await;
    assert_eq!(moved, Ok(Renamed { left_behind: None }));
    files.remove(&new, false).await.unwrap();
}

async fn folders_are_listed(server: &Server, files: &Files) {
    let folder = server.path("folder");
    files.make_folder(&folder, 0o755).await.unwrap();
    let again = files.make_folder(&folder, 0o755).await;
    assert_eq!(again, Err(FileError::Exists));

    // OpenSSH gives 100 at a time.
    let mut names: Vec<Vec<u8>> = (0..250)
        .map(|number| format!("{number:03}").into_bytes())
        .collect();
    names.push("İğne ve iplik.txt".into());
    names.push("日本語".into());
    names.push(b" -rf ".to_vec());
    // No text at all: a name on Linux is bytes.
    if cfg!(target_os = "linux") {
        names.push(b"\xff\x01\n\x1b[31m".to_vec());
    }
    let path_of = |name: &[u8]| [&folder[..], b"/", name].concat();
    // Windows takes a space at the end of a name away.
    if cfg!(windows) {
        names.retain(|name| !name.ends_with(b" "));
    }
    for name in &names {
        put(files, &path_of(name), name, 0o600).await;
    }
    let mut listing = files.list(&folder).await.unwrap();
    let mut found = Vec::new();
    loop {
        let page = listing.next(64).await.unwrap();
        assert!(page.last || page.entries.len() == 64);
        for entry in page.entries {
            assert_eq!(entry.kind, Kind::File);
            assert_eq!(entry.size, Some(entry.name.len() as u64));
            found.push(entry.name);
        }
        if page.last {
            break;
        }
    }
    found.sort();
    names.sort();
    assert_eq!(found, names);

    // It is not empty.
    let full = files.remove(&folder, true).await;
    assert!(matches!(full, Err(FileError::Server { code: 4, .. })));
    for name in &names {
        files.remove(&path_of(name), false).await.unwrap();
    }
    files.remove(&folder, true).await.unwrap();
}

/// The server dies in the middle of each, and another one goes on.
async fn a_lost_transfer_goes_on(server: &Server) {
    let data = content(20_000_000);
    let path = server.path("large");

    let mut session = server.connect().await;
    let mut upload = session.files.put(&path, None).await.unwrap();
    upload.write(&data[..10_000_000]).await.unwrap();
    session.child.kill().await.unwrap();
    let mut lost = upload.write(&data[10_000_000..]).await;
    if lost.is_ok() {
        lost = upload.finish(None, None).await.map(|_| ());
    }
    assert_eq!(lost, Err(FileError::Ended));
    let arrived = upload.arrived();
    assert!(arrived > 0 && arrived < 20_000_000);
    let partial = upload.partial().expect("the server says what a file is");
    assert_eq!(partial.offset, arrived);

    let mut session = server.connect().await;
    // Another owner's, or an older one.
    for other in [
        Partial {
            owner: partial.owner.map(|(user, group)| (user ^ 1, group)),
            ..partial
        },
        Partial {
            modified: partial.modified.map(|time| time + 1_000_000),
            ..partial
        },
    ] {
        let refused = session.files.put(&path, Some(other)).await;
        assert_eq!(refused.err(), Some(FileError::Changed));
    }
    let mut upload = session.files.put(&path, Some(partial)).await.unwrap();
    let rest = &data[usize::try_from(arrived).unwrap()..];
    upload.write(rest).await.unwrap();
    let finished = upload.finish(Some(0o644), None).await.unwrap();
    assert_eq!(finished.length, 20_000_000);

    let mut download = session.files.get(&path, 0, None).await.unwrap();
    let mark = Mark::of(download.attributes());
    assert!(mark.is_some());
    let mut found = download.next().await.unwrap().unwrap();
    session.child.kill().await.unwrap();
    let lost = loop {
        match download.next().await {
            Ok(Some(piece)) => found.extend(piece),
            Ok(None) => panic!("20 MB were on their way already"),
            Err(error) => break error,
        }
    };
    assert_eq!(lost, FileError::Ended);
    assert_eq!(download.position(), found.len() as u64);

    let session = server.connect().await;
    let position = download.position();
    let mut download = session.files.get(&path, position, mark).await.unwrap();
    found.extend(read_to_end(&mut download).await.unwrap());
    assert!(found == data);
    drop(download);

    // Another file by now.
    session
        .files
        .set(&path, false, None, Some(5))
        .await
        .unwrap();
    let changed = session.files.get(&path, position, mark).await;
    assert_eq!(changed.err(), Some(FileError::Changed));
    session.files.remove(&path, false).await.unwrap();
    session.finish().await;
}

/// A server that was started with `-R`.
async fn without_writing(server: &Server) {
    let session = server.connect().await;
    let files = &session.files;
    let path = server.path("denied");
    assert_eq!(
        files.put(&path, None).await.err(),
        Some(FileError::Denied),
        "writing"
    );
    let made = files.make_folder(&path, 0o755).await;
    assert_eq!(made, Err(FileError::Denied));
    session.finish().await;
}

/// A server that may not use `posix-rename@openssh.com` and says so: three steps in its place.
async fn without_posix_rename(server: &Server) {
    let server = server.with(&["-P", "posix-rename"]);
    let session = server.connect().await;
    assert!(!session.info.can.posix_rename);
    names_are_changed(&server, &session.files).await;
    session.finish().await;
}

/// Links, a pipe and a closed file, as the container's image and the test of this system make them.
#[cfg(unix)]
async fn special_files(server: &Server, folder: &str) {
    use asya_connect_sftp::LinkTo;

    let session = server.connect().await;
    let files = &session.files;
    let path = |name: &str| format!("{folder}/{name}").into_bytes();
    let mut listing = files.list(folder.as_bytes()).await.unwrap();
    let page = listing.next(256).await.unwrap();
    assert!(page.last);
    let mut found: Vec<(String, Kind, Option<String>)> = page
        .entries
        .into_iter()
        .map(|entry| {
            let text = |bytes| String::from_utf8(bytes).unwrap();
            (text(entry.name), entry.kind, entry.link.map(text))
        })
        .collect();
    found.sort_by(|one, other| one.0.cmp(&other.0));
    type Found = (String, Kind, Option<String>);
    let link = |name: &str, to, text: &str| -> Found {
        (name.into(), Kind::Link { to }, Some(text.into()))
    };
    let own = |name: &str, kind| -> Found { (name.into(), kind, None) };
    assert_eq!(
        found,
        [
            own("closed", Kind::File),
            own("file", Kind::File),
            own("folder", Kind::Folder),
            own("pipe", Kind::Other),
            link("to-file", LinkTo::File, "file"),
            link("to-folder", LinkTo::Folder, "folder"),
            link("to-itself", LinkTo::Nothing, "to-itself"),
            link("to-nowhere", LinkTo::Nothing, "nowhere"),
        ]
    );
    assert_eq!(get(files, &path("to-file")).await, Ok(b"hello".to_vec()));
    // Opening it would stop the server until somebody writes into it.
    assert_eq!(get(files, &path("pipe")).await, Err(FileError::NotAFile));
    assert_eq!(get(files, &path("folder")).await, Err(FileError::NotAFile));
    assert_eq!(get(files, &path("closed")).await, Err(FileError::Denied));
    // A link in the place of a partial file, which would be the right one by everything else.
    let hello = files.look(&path("to-file"), true).await.unwrap();
    let partial = Partial {
        offset: 1,
        sent: 5,
        owner: hello.uid.zip(hello.gid),
        modified: hello.modified,
    };
    let through = files.put(&path("to-file"), Some(partial)).await;
    assert_eq!(through.err(), Some(FileError::Changed));
    let through = files.put(&path("to-nowhere"), None).await;
    assert_eq!(through.err(), Some(FileError::Exists));
    for (mode, modified) in [(None, Some(5)), (Some(0o666), None)] {
        let changed = files.set(&path("to-file"), false, mode, modified).await;
        assert_eq!(changed, Err(FileError::Changed));
    }
    let after = files.look(&path("to-file"), true).await;
    assert_eq!(after, Ok(hello));
    drop(listing);
    session.finish().await;
}

/// The path of a folder of this system as its server writes it: `C:\Users` is `/C:/Users`.
fn as_the_server_has_it(folder: &Path) -> String {
    let folder = folder.to_str().unwrap().replace('\\', "/");
    if folder.starts_with('/') {
        folder
    } else {
        format!("/{folder}")
    }
}

fn own_server() -> String {
    let places = [
        "/usr/libexec/openssh/sftp-server", // Fedora
        "/usr/lib/openssh/sftp-server",     // Debian, Ubuntu
        "/usr/lib/ssh/sftp-server",         // Arch, openSUSE, Alpine
        "/usr/libexec/sftp-server",         // macOS
        "C:\\Windows\\System32\\OpenSSH\\sftp-server.exe",
        "C:\\Program Files\\OpenSSH\\sftp-server.exe",
    ];
    places
        .into_iter()
        .find(|place| Path::new(place).exists())
        .expect("OpenSSH's server must be installed")
        .to_owned()
}

#[tokio::test]
#[ignore = "live: ASYA_CONNECT_LIVE=1 and this system's own sftp-server"]
async fn this_systems_own_server() {
    live();
    let folder = tempfile::tempdir().unwrap();
    let server = Server {
        program: own_server(),
        arguments: Vec::new(),
        folder: as_the_server_has_it(folder.path()),
        release: None,
    };
    timeout(LONGEST, async {
        everything(&server).await;
        without_posix_rename(&server).await;

        // What is here as the system itself sees it, both ways.
        let session = server.connect().await;
        let data = content(1_000_000);
        put(&session.files, &server.path("up"), &data, 0o644).await;
        assert!(std::fs::read(folder.path().join("up")).unwrap() == data);
        std::fs::write(folder.path().join("down"), &data).unwrap();
        assert!(get(&session.files, &server.path("down")).await.unwrap() == data);
        session.finish().await;

        // A file that says it has a page and has a few digits.
        #[cfg(target_os = "linux")]
        {
            let session = server.connect().await;
            let short = get(&session.files, b"/sys/kernel/uevent_seqnum").await;
            assert!(
                matches!(short, Err(FileError::Short { stated, arrived })
                    if arrived > 0 && arrived < stated),
                "{short:?}"
            );
            session.finish().await;
        }

        #[cfg(unix)]
        {
            make_special_files(&folder.path().join("special"));
            special_files(&server, &format!("{}/special", server.folder)).await;
        }
    })
    .await
    .expect("it hangs");
}

/// The same as in `tools/live/sftp/Containerfile`.
#[cfg(unix)]
fn make_special_files(folder: &Path) {
    use std::os::unix::fs::{PermissionsExt, symlink};

    std::fs::create_dir_all(folder.join("folder")).unwrap();
    std::fs::write(folder.join("file"), "hello").unwrap();
    for (to, name) in [
        ("file", "to-file"),
        ("folder", "to-folder"),
        ("nowhere", "to-nowhere"),
        ("to-itself", "to-itself"),
    ] {
        symlink(to, folder.join(name)).unwrap();
    }
    let made = std::process::Command::new("mkfifo")
        .arg(folder.join("pipe"))
        .status()
        .unwrap();
    assert!(made.success());
    let closed = folder.join("closed");
    std::fs::write(&closed, "closed").unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
}

/// The servers `tools/live/sftp/servers.py` started.
#[cfg(target_os = "linux")]
fn containers() -> Vec<Server> {
    let run = std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR is set");
    let list = Path::new(&run).join("asya-connect-sftp-live/servers.txt");
    let list = std::fs::read_to_string(list).expect("run tools/live/sftp/servers.py start first");
    let servers: Vec<Server> = list
        .lines()
        .map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let [container, major, minor] = fields[..] else {
                panic!("{line:?}");
            };
            let arguments = ["exec", "-i", container, "/usr/lib/ssh/sftp-server"];
            Server {
                program: "podman".into(),
                arguments: arguments.map(String::from).to_vec(),
                folder: "/home/tester".into(),
                release: Some((major.parse().unwrap(), minor.parse().unwrap())),
            }
        })
        .collect();
    assert_eq!(servers.len(), 6);
    servers
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "live: ASYA_CONNECT_LIVE=1 and tools/live/sftp/servers.py start"]
async fn openssh_from_7_4_on() {
    live();
    for server in containers() {
        let release = server.release;
        timeout(LONGEST, async {
            everything(&server).await;
            special_files(&server, "/srv/live").await;
            a_small_disk_is_full(&server).await;
            // Tried where the server surely announces nothing that it was told to refuse.
            if release >= Some((10, 0)) {
                without_posix_rename(&server).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("OpenSSH {release:?} hangs"));
    }
}

/// `/small` holds 1 MiB.
#[cfg(target_os = "linux")]
async fn a_small_disk_is_full(server: &Server) {
    let session = server.connect().await;
    let files = &session.files;
    let path = b"/small/a";
    let mut upload = files.put(path, None).await.unwrap();
    let mut written = upload.write(&content(3_000_000)).await;
    if written.is_ok() {
        written = upload.finish(None, None).await.map(|_| ());
    }
    assert_eq!(written, Err(FileError::NoSpace));
    assert!(upload.arrived() > 0 && upload.arrived() <= 1024 * 1024);
    drop(upload);
    files.remove(path, false).await.unwrap();
    session.finish().await;
}
