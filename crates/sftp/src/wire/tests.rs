use super::*;
use proptest::prelude::*;

/// A string as it stands in a packet.
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend(bytes);
    out
}

/// An answer to request 7.
fn packet(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 0, 7];
    parts.iter().for_each(|part| out.extend(*part));
    out
}

fn encoded(request: &Request<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    encode(request, 7, &mut out);
    out
}

const NO_ATTRIBUTES: &[u8] = &[0; 4];
const ONE: &[u8] = &[0, 0, 0, 1];

#[test]
fn the_first_packet_is_the_version_and_nothing_else() {
    assert_eq!(encoded(&Request::Init), [0, 0, 0, 5, 1, 0, 0, 0, 3]);
}

#[test]
fn requests_are_written_as_the_draft_has_them() {
    // Section 6.4: id, handle, offset, length.
    assert_eq!(
        encoded(&Request::Read {
            handle: b"h1",
            offset: 0x0102_0304_0506,
            length: 32_768,
        }),
        [
            &[0, 0, 0, 23, 5, 0, 0, 0, 7][..],
            &[0, 0, 0, 2, b'h', b'1'],
            &[0, 0, 1, 2, 3, 4, 5, 6],
            &[0, 0, 0x80, 0],
        ]
        .concat()
    );
    // Section 6.3: id, name, flags, attributes; only the mode is there.
    assert_eq!(
        encoded(&Request::Open {
            path: b"/a",
            flags: open::WRITE | open::CREATE | open::EXCLUSIVE,
            mode: Some(0o600),
        }),
        [
            &[0, 0, 0, 23, 3, 0, 0, 0, 7][..],
            &[0, 0, 0, 2, b'/', b'a'],
            &[0, 0, 0, 0x2a],
            &[0, 0, 0, 4, 0, 0, 1, 0x80],
        ]
        .concat()
    );
    // PROTOCOL section 4.3: the name of the extension, then both paths.
    let name = b"posix-rename@openssh.com";
    assert_eq!(
        encoded(&Request::PosixRename {
            from: b"a",
            to: b"b",
        }),
        [
            &[0, 0, 0, 43, 200, 0, 0, 0, 7][..],
            &string(name),
            &string(b"a"),
            &string(b"b"),
        ]
        .concat()
    );
    // PROTOCOL section 4.7: the name, the path, and the attributes as in `SSH_FXP_SETSTAT`.
    assert_eq!(
        encoded(&Request::LinkSetStat {
            path: b"/a",
            attributes: Attributes::with_mode(0o600),
        }),
        [
            &[0, 0, 0, 43, 200, 0, 0, 0, 7][..],
            &string(b"lsetstat@openssh.com"),
            &string(b"/a"),
            &[0, 0, 0, 4, 0, 0, 1, 0x80],
        ]
        .concat()
    );
}

#[test]
fn attributes_are_written_in_the_order_of_the_draft() {
    let attributes = Attributes {
        size: Some(1),
        owner: Some((2, 3)),
        mode: Some(4),
        times: Some((5, 6)),
    };
    let request = encoded(&Request::FileSetStat {
        handle: b"h",
        attributes,
    });
    let found = &request[14..];
    assert_eq!(found[..4], [0, 0, 0, 0x0f]);
    assert_eq!(found[4..12], 1_u64.to_be_bytes());
    for (place, value) in (12..).step_by(4).zip(2_u32..=6) {
        assert_eq!(found[place..place + 4], value.to_be_bytes());
    }
    // And they are read back the same.
    assert_eq!(
        decode(&packet(kind::ATTRS, &[found]), Expects::Attributes),
        Ok(Answer::Attributes(attributes))
    );
}

#[test]
fn a_request_gets_its_id_later() {
    let mut out = encoded(&Request::Close { handle: b"h" });
    set_id(&mut out, 0xdead_beef);
    assert_eq!(answer_id(&out[4..]), Ok(0xdead_beef));
}

#[test]
fn what_is_too_long_still_makes_a_packet() {
    let long = vec![b'a'; MAX_PACKET + 10];
    let out = encoded(&Request::Remove { path: &long });
    assert_eq!(out[..4], ((out.len() - 4) as u32).to_be_bytes());
    assert_eq!(out[9..13], (MAX_PACKET as u32).to_be_bytes());
}

#[test]
fn a_version_says_what_the_server_can() {
    let mut version = vec![kind::VERSION, 0, 0, 0, 3];
    for (name, data) in [
        ("posix-rename@openssh.com", "1"),
        ("statvfs@openssh.com", "2"),
        // A version of it that is not known, and a name that is not.
        ("fsync@openssh.com", "2"),
        ("newline@example.internal", "\r\n"),
        ("limits@openssh.com", "1"),
        ("lsetstat@openssh.com", "1"),
    ] {
        version.extend(string(name.as_bytes()));
        version.extend(string(data.as_bytes()));
    }
    assert_eq!(
        decode(&version, Expects::Version),
        Ok(Answer::Version(Version {
            can: Extensions {
                posix_rename: true,
                statvfs: true,
                lsetstat: true,
                ..Extensions::default()
            },
            limits: true,
        }))
    );
    version.extend(string(b"without-data"));
    assert_eq!(decode(&version, Expects::Version), Err(WireError::Short));
    for other in [0, 2, 4, 6] {
        assert_eq!(
            decode(&[kind::VERSION, 0, 0, 0, other], Expects::Version),
            Err(WireError::Version(u32::from(other)))
        );
    }
    assert_eq!(
        decode(&packet(kind::STATUS, &[ONE]), Expects::Version),
        Err(WireError::Kind(kind::STATUS))
    );
}

#[test]
fn a_status_is_read_with_its_words_and_without() {
    let answer = |message| {
        Ok(Answer::Status(Status {
            code: status::NO_SUCH_FILE,
            message,
        }))
    };
    let code: &[u8] = &[0, 0, 0, 2];
    let whole = packet(
        kind::STATUS,
        &[code, &string(b"No such file"), &string(b"")],
    );
    assert_eq!(decode(&whole, Expects::Handle), answer(b"No such file"));
    let bare = packet(kind::STATUS, &[code]);
    assert_eq!(decode(&bare, Expects::Done), answer(b""));
    let cut = packet(kind::STATUS, &[code, &[0, 0, 0, 9, b'N']]);
    assert_eq!(decode(&cut, Expects::Done), Err(WireError::Short));
    let long = packet(kind::STATUS, &[code, &string(&[b'x'; 5000])]);
    assert_eq!(decode(&long, Expects::Done), answer(&[b'x'; MAX_MESSAGE]));
}

#[test]
fn success_is_no_answer_to_a_question() {
    let done = packet(kind::STATUS, &[&[0; 4], &string(b"Success"), &string(b"")]);
    assert!(matches!(
        decode(&done, Expects::Done),
        Ok(Answer::Status(Status { code: 0, .. }))
    ));
    for expects in [
        Expects::Handle,
        Expects::Data { most: 9 },
        Expects::Items,
        Expects::Path,
        Expects::Attributes,
        Expects::Limits,
        Expects::Room,
    ] {
        assert_eq!(decode(&done, expects), Err(WireError::Empty), "{expects:?}");
    }
}

#[test]
fn another_kind_of_answer_is_refused() {
    let handle = packet(kind::HANDLE, &[&string(b"h")]);
    for expects in [
        Expects::Done,
        Expects::Data { most: 9 },
        Expects::Items,
        Expects::Path,
        Expects::Attributes,
        Expects::Limits,
        Expects::Room,
    ] {
        assert_eq!(
            decode(&handle, expects),
            Err(WireError::Kind(kind::HANDLE)),
            "{expects:?}"
        );
    }
    // A request is no answer either.
    let request = encoded(&Request::Close { handle: b"h" });
    assert_eq!(
        decode(&request[4..], Expects::Done),
        Err(WireError::Kind(kind::CLOSE))
    );
}

#[test]
fn handles_have_1_to_256_bytes() {
    for (length, good) in [(0, false), (1, true), (256, true), (257, false)] {
        let bytes = vec![0xff; length];
        let packet = packet(kind::HANDLE, &[&string(&bytes)]);
        let expected = if good {
            Ok(Answer::Handle(&bytes))
        } else {
            Err(WireError::Handle(length))
        };
        assert_eq!(decode(&packet, Expects::Handle), expected);
    }
}

#[test]
fn data_is_never_more_than_was_asked_for() {
    let data = packet(kind::DATA, &[&string(b"12345")]);
    assert_eq!(
        decode(&data, Expects::Data { most: 5 }),
        Ok(Answer::Data(Contents(b"12345")))
    );
    assert_eq!(
        decode(&data, Expects::Data { most: 4 }),
        Err(WireError::TooMuch)
    );
}

#[test]
fn what_is_in_a_file_is_not_in_debug_output() {
    let data = packet(kind::DATA, &[&string(b"hunter2")]);
    let answer = decode(&data, Expects::Data { most: 99 }).unwrap();
    assert_eq!(format!("{answer:?}"), "Data(Contents(7 bytes))");
    let request = Request::Write {
        handle: b"h",
        offset: 0,
        data: Contents(b"hunter2"),
    };
    // Neither as text nor as numbers.
    let shown = format!("{request:?}");
    assert!(
        !shown.contains("hunter2") && !shown.contains("104, 117"),
        "{shown}"
    );
}

/// Whether `shown` has these bytes as text or as numbers.
fn shows(shown: &str, bytes: &str) -> bool {
    let numbers = format!("{:?}", bytes.as_bytes());
    shown.contains(bytes) || shown.contains(numbers.trim_matches(['[', ']']))
}

#[test]
fn names_paths_and_handles_are_not_in_debug_output() {
    let said = b"salaries";
    let attributes = Attributes::with_mode(0o600);
    let (path, handle, from, to) = (said, said, said, said);
    let requests = [
        Request::Open {
            path,
            flags: open::READ,
            mode: None,
        },
        Request::Close { handle },
        Request::Read {
            handle,
            offset: 1,
            length: 2,
        },
        Request::Write {
            handle,
            offset: 1,
            data: Contents(said),
        },
        Request::LinkStat { path },
        Request::Stat { path },
        Request::FileStat { handle },
        Request::SetStat { path, attributes },
        Request::FileSetStat { handle, attributes },
        Request::OpenFolder { path },
        Request::ReadFolder { handle },
        Request::Remove { path },
        Request::MakeFolder { path, mode: 0o700 },
        Request::RemoveFolder { path },
        Request::RealPath { path },
        Request::Rename { from, to },
        Request::ReadLink { path },
        Request::PosixRename { from, to },
        Request::LinkSetStat { path, attributes },
        Request::Sync { handle },
        Request::Room { handle },
    ];
    for request in &requests {
        let shown = format!("{request:?} {request:#?}");
        assert!(!shows(&shown, "salaries"), "{shown}");
        assert!(shown.contains("8 bytes"), "{shown}");
    }
    assert_eq!(format!("{:?}", Request::Limits), "Limits");
    assert_eq!(
        format!("{:?}", Request::Rename { from, to: b"x" }),
        "Rename { from: [8 bytes], to: [1 bytes] }"
    );

    let listed = packet(kind::NAME, &[ONE, &item(said)]);
    for (packet, expects) in [
        (packet(kind::HANDLE, &[&string(said)]), Expects::Handle),
        (
            packet(kind::DATA, &[&string(said)]),
            Expects::Data { most: 9 },
        ),
        (listed.clone(), Expects::Items),
        (listed.clone(), Expects::Path),
        (
            packet(kind::STATUS, &[ONE, &string(said), &string(b"")]),
            Expects::Done,
        ),
    ] {
        let answer = decode(&packet, expects).unwrap();
        let shown = format!("{answer:?} {answer:#?}");
        assert!(!shows(&shown, "salaries"), "{shown}");
    }
    let Ok(Answer::Items(mut items)) = decode(&listed, Expects::Items) else {
        panic!("not accepted");
    };
    let item = items.next().unwrap();
    let shown = format!("{item:?}");
    assert!(!shows(&shown, "salaries") && shown.contains("[8 bytes]"));
}

/// One entry in a packet of names.
fn item(name: &[u8]) -> Vec<u8> {
    [&string(name)[..], &string(b"-rw-r--r-- 1"), NO_ATTRIBUTES].concat()
}

#[test]
fn names_are_checked_before_any_is_given_out() {
    let good = packet(
        kind::NAME,
        &[
            &[0, 0, 0, 3],
            &item(b"."),
            &item(b"caf\xe9 \n"),
            &item(b"b"),
        ],
    );
    let Ok(Answer::Items(items)) = decode(&good, Expects::Items) else {
        panic!("not accepted");
    };
    let names: Vec<&[u8]> = items.map(|item| item.name).collect();
    assert_eq!(names, [&b"."[..], b"caf\xe9 \n", b"b"]);

    for name in [
        &b""[..],
        b"../../etc/passwd",
        b"a/b",
        b"/",
        b"a\0b",
        &[b'a'; MAX_NAME + 1],
        &[b'a'; 64 * 1024],
    ] {
        // Also where a good one is before it.
        let bad = packet(kind::NAME, &[&[0, 0, 0, 2], &item(b"good"), &item(name)]);
        assert_eq!(decode(&bad, Expects::Items), Err(WireError::Name));
    }
    let longest = packet(kind::NAME, &[ONE, &item(&[b'a'; MAX_NAME])]);
    assert!(decode(&longest, Expects::Items).is_ok());
}

#[test]
fn counts_that_lie_are_refused() {
    for count in [2_u32, 1000, u32::MAX] {
        let names = packet(kind::NAME, &[&count.to_be_bytes(), &item(b"one")]);
        assert_eq!(decode(&names, Expects::Items), Err(WireError::Short));
        // Extended attributes: flags, a count, and nothing of the kind.
        let attributes = packet(kind::ATTRS, &[&[0x80, 0, 0, 0], &count.to_be_bytes()]);
        assert_eq!(
            decode(&attributes, Expects::Attributes),
            Err(WireError::Short)
        );
    }
}

#[test]
fn an_answer_with_a_path_has_exactly_one() {
    let path = |count: u32, name: &[u8]| packet(kind::NAME, &[&count.to_be_bytes(), &item(name)]);
    assert_eq!(
        decode(&path(1, b"/home/deploy"), Expects::Path),
        Ok(Answer::Path(b"/home/deploy"))
    );
    for bad in [
        path(0, b"/"),
        path(2, b"/"),
        path(1, b""),
        path(1, b"/a\0"),
        path(1, &[b'/'; MAX_PATH + 1]),
    ] {
        assert_eq!(decode(&bad, Expects::Path), Err(WireError::Path));
    }
}

#[test]
fn unknown_attributes_are_an_error_and_extended_ones_are_passed_over() {
    let unknown = packet(kind::ATTRS, &[&[0, 0, 0, 0x10], &[0; 32]]);
    assert_eq!(
        decode(&unknown, Expects::Attributes),
        Err(WireError::Attributes)
    );
    let extended = packet(
        kind::ATTRS,
        &[
            &[0x80, 0, 0, 4],
            &[0, 0, 0x81, 0xa4],
            ONE,
            &string(b"acl@example.internal"),
            &string(b"data"),
        ],
    );
    assert_eq!(
        decode(&extended, Expects::Attributes),
        Ok(Answer::Attributes(Attributes::with_mode(0o100_644)))
    );
}

#[test]
fn limits_and_room_are_read() {
    let numbers = |numbers: &[u64]| {
        let bytes: Vec<u8> = numbers.iter().flat_map(|n| n.to_be_bytes()).collect();
        packet(kind::EXTENDED_REPLY, &[&bytes])
    };
    assert_eq!(
        decode(&numbers(&[1, 2, 3, 4]), Expects::Limits),
        Ok(Answer::Limits(ServerLimits {
            packet: 1,
            read: 2,
            write: 3,
            handles: 4,
        }))
    );
    assert_eq!(
        decode(&numbers(&[1, 2, 3]), Expects::Limits),
        Err(WireError::Short)
    );
    let Ok(Answer::Room(room)) = decode(
        &numbers(&[9, 4096, 9, 9, 10, 9, 9, 9, 9, 9, 9]),
        Expects::Room,
    ) else {
        panic!("not accepted");
    };
    assert_eq!(room.bytes(), 40_960);
    let most = Room {
        block: u64::MAX,
        free: 2,
    };
    assert_eq!(most.bytes(), u64::MAX);
}

fn any_expects() -> impl Strategy<Value = Expects> {
    prop_oneof![
        Just(Expects::Version),
        Just(Expects::Done),
        Just(Expects::Handle),
        any::<u32>().prop_map(|most| Expects::Data { most }),
        Just(Expects::Items),
        Just(Expects::Path),
        Just(Expects::Attributes),
        Just(Expects::Limits),
        Just(Expects::Room),
    ]
}

proptest! {
    /// Whatever comes, it is refused or has what its type promises.
    #[test]
    fn nothing_that_comes_breaks_the_reader(
        kind in prop_oneof![Just(2_u8), 101_u8..=105, Just(201), any::<u8>()],
        rest in prop::collection::vec(prop_oneof![3 => Just(0_u8), 1 => 1_u8..8, 2 => any::<u8>()], 0..300),
        expects in any_expects(),
    ) {
        let mut packet = vec![kind];
        packet.extend(rest);
        let _ = answer_id(&packet);
        match decode(&packet, expects) {
            Ok(Answer::Items(items)) => {
                for item in items {
                    prop_assert!(!item.name.is_empty() && item.name.len() <= MAX_NAME);
                    prop_assert!(!item.name.contains(&b'/') && !item.name.contains(&0));
                }
            }
            Ok(Answer::Path(path)) => {
                prop_assert!(!path.is_empty() && !path.contains(&0));
            }
            Ok(Answer::Handle(handle)) => {
                prop_assert!((1..=MAX_HANDLE).contains(&handle.len()));
            }
            Ok(_) | Err(_) => {}
        }
    }

    /// An answer that ends anywhere before its end is never taken for a whole one.
    #[test]
    fn a_cut_answer_is_refused(
        names in prop::collection::vec(prop::collection::vec(1_u8..b'/', 1..20), 1..5),
        cut in any::<prop::sample::Index>(),
    ) {
        let items: Vec<u8> = names.iter().flat_map(|name| item(name)).collect();
        let whole = packet(kind::NAME, &[&(names.len() as u32).to_be_bytes(), &items]);
        let Ok(Answer::Items(found)) = decode(&whole, Expects::Items) else {
            return Err(TestCaseError::fail("not accepted"));
        };
        let found: Vec<Vec<u8>> = found.map(|item| item.name.to_vec()).collect();
        prop_assert_eq!(&found, &names);
        let cut = cut.index(whole.len());
        prop_assert_eq!(decode(&whole[..cut], Expects::Items), Err(WireError::Short));
    }
}
