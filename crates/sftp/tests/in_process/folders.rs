//! Listings, links and paths against a server that keeps the protocol.

use asya_connect_sftp::{Entry, FileError, Kind, LinkTo, ServerInfo};

use crate::fake::{
    Act, Disk, Manner, NAME, Node, Order, READDIR, READLINK, STAT, connect, file, frame, item,
};

fn link(to: &str) -> Node {
    Node::Link(to.as_bytes().to_vec())
}

/// `/srv` with `count` files in it.
fn many(count: usize) -> Disk {
    let mut disk = Disk::new([]);
    for number in 0..count {
        let path = format!("/srv/{number:04}").into_bytes();
        disk.nodes.insert(path, file(b""));
    }
    disk
}

async fn names(listing: &mut asya_connect_sftp::Listing, most: usize) -> Vec<(usize, bool)> {
    let mut pages = Vec::new();
    loop {
        let page = listing.next(most).await.unwrap();
        pages.push((page.entries.len(), page.last));
        if page.last {
            return pages;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_folder_comes_in_pages() {
    for (count, pages) in [
        (0, vec![(0, true)]),
        (1, vec![(1, true)]),
        (256, vec![(256, true)]),
        (257, vec![(256, false), (1, true)]),
        (600, vec![(256, false), (256, false), (88, true)]),
    ] {
        let session = connect(many(count), Manner::default()).await;
        let mut listing = session.files.list(b"/srv").await.unwrap();
        assert_eq!(names(&mut listing, 256).await, pages, "{count}");
        // Closed with the last page, not only when it is dropped.
        session.is_clean().await;
        let after = listing.next(256).await.unwrap();
        assert!(after.entries.is_empty() && after.last);
    }
}

#[tokio::test(start_paused = true)]
async fn no_page_is_asked_for_before_it_is_wanted() {
    let session = connect(many(1000), Manner::default()).await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    session.settle().await;
    assert_eq!(session.disk().count(READDIR), 0);
    listing.next(50).await.unwrap();
    session.settle().await;
    assert_eq!(session.disk().count(READDIR), 1);
    drop(listing);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn links_say_where_they_lead() {
    let session = connect(
        Disk::new([
            ("/srv/file", file(b"12345")),
            ("/srv/l-file", link("file")),
            ("/srv/l-folder", link("/home")),
            ("/srv/l-gone", link("../nowhere")),
            ("/srv/l-loop", link("l-loop")),
            ("/srv/l-pipe", link("pipe")),
            ("/srv/pipe", Node::Pipe),
        ]),
        Manner {
            order: Order::Shuffled(99),
            ..Manner::default()
        },
    )
    .await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    let page = listing.next(256).await.unwrap();
    let found: Vec<(&[u8], Kind, Option<&[u8]>)> = page
        .entries
        .iter()
        .map(|entry| (&entry.name[..], entry.kind, entry.link.as_deref()))
        .collect();
    let to = |to| Kind::Link { to };
    let expected: [(&[u8], Kind, Option<&[u8]>); 7] = [
        (b"file", Kind::File, None),
        (b"l-file", to(LinkTo::File), Some(b"file")),
        (b"l-folder", to(LinkTo::Folder), Some(b"/home")),
        (b"l-gone", to(LinkTo::Nothing), Some(b"../nowhere")),
        (b"l-loop", to(LinkTo::Nothing), Some(b"l-loop")),
        (b"l-pipe", to(LinkTo::Unknown), Some(b"pipe")),
        (b"pipe", Kind::Other, None),
    ];
    assert_eq!(found, expected);
    let disk = session.disk();
    assert_eq!((disk.count(READLINK), disk.count(STAT)), (5, 5));
}

#[tokio::test(start_paused = true)]
async fn links_are_looked_at_32_at_a_time() {
    let mut disk = Disk::new([]);
    for number in 0..100 {
        let path = format!("/srv/{number:03}").into_bytes();
        disk.nodes.insert(path, link("/home"));
    }
    let session = connect(
        disk,
        Manner {
            order: Order::Shuffled(4),
            ..Manner::default()
        },
    )
    .await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    let page = listing.next(1024).await.unwrap();
    assert_eq!(page.entries.len(), 100);
    let to_folder = Kind::Link { to: LinkTo::Folder };
    assert!(page.entries.iter().all(|entry| entry.kind == to_folder));
    assert_eq!(session.disk().most_waiting, 64);
}

#[tokio::test(start_paused = true)]
async fn one_thing_is_looked_at_as_it_is_or_as_it_leads() {
    let session = connect(
        Disk::new([("/srv/a", file(b"12345")), ("/srv/l", link("a"))]),
        Manner::default(),
    )
    .await;
    let files = &session.files;
    let plain = Entry {
        name: b"l".to_vec(),
        kind: Kind::File,
        size: Some(5),
        mode: Some(0o100_644),
        uid: Some(1000),
        gid: Some(100),
        modified: Some(1_700_000_000),
        link: None,
    };
    assert_eq!(files.look(b"/srv/l", true).await, Ok(plain));
    let found = files.look(b"/srv/l", false).await.unwrap();
    assert_eq!(found.kind, Kind::Link { to: LinkTo::File });
    assert_eq!(found.link.as_deref(), Some(&b"a"[..]));
    let top = files.look(b"/", false).await.unwrap();
    assert_eq!((top.name, top.kind), (Vec::new(), Kind::Folder));
    assert_eq!(files.look(b"/none", false).await, Err(FileError::NotFound));
}

#[tokio::test(start_paused = true)]
async fn the_home_folder_is_a_dot() {
    let session = connect(Disk::new([]), Manner::default()).await;
    let home = session.files.real_path(b".").await;
    assert_eq!(home, Ok(b"/home/deploy".to_vec()));
}

#[tokio::test(start_paused = true)]
async fn a_ninth_folder_is_refused_until_one_is_closed() {
    let session = connect(Disk::new([]), Manner::default()).await;
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(session.files.list(b"/srv").await.unwrap());
    }
    let ninth = session.files.list(b"/srv").await;
    assert_eq!(ninth.err(), Some(FileError::Busy));
    open.pop();
    assert!(session.files.list(b"/srv").await.is_ok());
    let missing = session.files.list(b"/none").await;
    assert_eq!(missing.err(), Some(FileError::NotFound));
    drop(open);
    session.is_clean().await;
}

#[tokio::test(start_paused = true)]
async fn what_the_server_says_of_itself_is_told() {
    let session = connect(Disk::new([]), Manner::default()).await;
    let ServerInfo {
        version,
        limits,
        can,
    } = session.info;
    assert_eq!(version, 3);
    assert_eq!((limits.read, limits.handles), (261_120, Some(1019)));
    assert!(can.posix_rename && can.fsync && can.fstatvfs && !can.statvfs && !can.hardlink);
    assert!(can.lsetstat);
    let plain = connect(Disk::new([]), Manner::plain()).await.info;
    assert_eq!((plain.limits.read, plain.limits.write), (32_768, 32_768));
    assert_eq!(plain.can, asya_connect_sftp::Extensions::default());
}

#[tokio::test(start_paused = true)]
async fn a_folder_without_an_end_costs_what_is_looked_at() {
    let mut number = 0_u64;
    let session = connect(
        Disk::new([]),
        Manner::with_fault(move |seen, _| {
            if seen.kind != READDIR {
                return Act::AsItShould;
            }
            let items: Vec<u8> = (0..100)
                .flat_map(|_| {
                    number += 1;
                    item(number.to_string().as_bytes(), &[0; 4])
                })
                .collect();
            Act::Say(frame(NAME, seen.id, &[&100_u32.to_be_bytes(), &items]))
        }),
    )
    .await;
    let mut listing = session.files.list(b"/srv").await.unwrap();
    for _ in 0..20 {
        let page = listing.next(100).await.unwrap();
        assert!(page.entries.len() == 100 && !page.last);
    }
    assert!(session.disk().count(READDIR) <= 21);
    drop(listing);
    session.is_clean().await;
}
