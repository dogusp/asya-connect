//! The messages on the wire: every one comes back as it went, the largest of each kind fits, and what no
//! message may say is refused on both sides.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unreachable_pub,
    reason = "test helpers outside `#[test]` functions stop at the line that failed"
)]

mod common;

use std::collections::VecDeque;

use asya_connect_ipc::{
    BoundedBytes, BoundedString, BoundedVec, Carries, MAX_PROTOCOL_BYTES,
    MAX_PROTOCOL_SECRET_BYTES, SocketId,
};
use asya_connect_ssh_wire::*;
use asya_connect_terminal_wire::limits::{
    MAX_HIGHLIGHTS, MAX_HYPERLINK_URI_BYTES, MAX_ROWS, MAX_TEXT_CHUNK_BYTES, MAX_TITLE_BYTES,
    ROWS_CHUNK_BUDGET,
};
use asya_connect_terminal_wire::{
    CopyChunk, HyperlinkInfo, PasteChunk, PastePart, RowSegment, TerminalCommand, TerminalOutput,
};
use common::{any_command, any_entry, any_event, bytes, options, string};
use proptest::prelude::*;

/// What is around a terminal's message: two variants' numbers and the terminal's.
const AROUND_A_TERMINALS: usize = 16;

fn full<const MAX: usize>() -> BoundedBytes<MAX> {
    BoundedBytes::new(vec![0xff; MAX]).unwrap()
}

fn full_text<const MAX: usize>() -> BoundedString<MAX> {
    BoundedString::new("x".repeat(MAX)).unwrap()
}

fn full_plain<const MAX: usize>() -> Plain<MAX> {
    Plain::new(&"x".repeat(MAX))
}

fn full_list<T: Clone, const MAX: usize>(item: &T) -> BoundedVec<T, MAX> {
    BoundedVec::new(vec![item.clone(); MAX]).unwrap()
}

fn binding() -> Binding {
    Binding {
        host_key: full(),
        session_id: full(),
        signature: full(),
    }
}

fn partial() -> Partial {
    Partial {
        offset: 20_000,
        sent: 60_000,
        owner: Some((1000, 100)),
        modified: Some(1_700_000_000),
    }
}

fn entry(name: &[u8]) -> RemoteEntry {
    RemoteEntry {
        name: bytes(name),
        kind: RemoteKind::File,
        size: Some(1),
        mode: Some(0o644),
        uid: None,
        gid: None,
        modified: None,
        link: None,
    }
}

fn largest_entry() -> RemoteEntry {
    RemoteEntry {
        name: full(),
        kind: RemoteKind::Link {
            to: LinkTo::Unknown,
        },
        size: Some(u64::MAX),
        mode: Some(u32::MAX),
        uid: Some(u32::MAX),
        gid: Some(u32::MAX),
        modified: Some(u32::MAX),
        link: Some(full()),
    }
}

fn connect() -> Connect {
    Connect {
        attempt: 1,
        stream: SocketId(1),
        host_keys: BoundedVec::new(vec![string("ssh-ed25519")]).unwrap(),
        certificates: BoundedVec::default(),
        keep_alive: Some(KeepAlive {
            every_seconds: 30,
            missed: 3,
        }),
        handshake_seconds: 15,
    }
}

fn sign_in(method: Method) -> SshCommand {
    SshCommand::SignIn {
        attempt: 1,
        step: 2,
        user: string("anna"),
        method,
    }
}

fn answers(lengths: &[u16]) -> SshCommand {
    SshCommand::Answers {
        attempt: 1,
        step: 2,
        lengths: BoundedVec::new(lengths.to_vec()).unwrap(),
    }
}

fn get(path: &[u8]) -> FileCommand {
    FileCommand::Get {
        job: JobId(7),
        path: bytes(path),
        offset: 0,
        expected: None,
    }
}

proptest! {
    #[test]
    fn a_command_comes_back_as_it_went(command in any_command()) {
        let encoded = command.encode().unwrap();
        prop_assert!(SshCommand::decode(&encoded).unwrap() == command);
    }

    #[test]
    fn an_event_comes_back_as_it_went(event in any_event()) {
        let encoded = event.encode().unwrap();
        prop_assert!(SshEvent::decode(&encoded).unwrap() == event);
    }

    #[test]
    fn any_bytes_are_a_message_or_an_error(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(command) = SshCommand::decode(&bytes) {
            let again = command.encode().unwrap();
            prop_assert!(SshCommand::decode(&again).unwrap() == command);
        }
        if let Ok(event) = SshEvent::decode(&bytes) {
            let again = event.encode().unwrap();
            prop_assert!(SshEvent::decode(&again).unwrap() == event);
        }
    }

    #[test]
    fn a_message_that_was_cut_or_goes_on_is_none(
        command in any_command(),
        event in any_event(),
        at in any::<prop::sample::Index>(),
    ) {
        let whole = command.encode().unwrap();
        prop_assert!(SshCommand::decode(&whole[..at.index(whole.len())]).is_err());
        let mut longer = whole.into_inner();
        longer.push(0);
        prop_assert!(SshCommand::decode(&longer).is_err());
        let whole = event.encode().unwrap();
        prop_assert!(SshEvent::decode(&whole[..at.index(whole.len())]).is_err());
        let mut longer = whole.into_inner();
        longer.push(0);
        prop_assert!(SshEvent::decode(&longer).is_err());
    }

    #[test]
    fn a_folder_goes_in_pages_that_lose_nothing(
        entries in proptest::collection::vec(any_entry(), 0..600),
        complete in any::<bool>(),
    ) {
        let mut waiting = VecDeque::from(entries.clone());
        let mut came = Vec::new();
        loop {
            let page = FileEvent::page(JobId(1), &mut waiting, complete).unwrap();
            SshEvent::Files(page.clone()).encode().unwrap();
            let FileEvent::Page { entries, last, .. } = page else {
                panic!("a page is a page");
            };
            prop_assert_eq!(last, complete && waiting.is_empty());
            prop_assert!(!entries.is_empty() || waiting.is_empty());
            came.extend(entries.into_inner());
            if waiting.is_empty() {
                break;
            }
        }
        prop_assert_eq!(came, entries);
    }
}

#[test]
fn unknown_variants_are_refused() {
    // One past the last of each.
    let last_command = SshCommand::Files(FileCommand::Open).encode().unwrap();
    assert_eq!(last_command.as_slice(), [19, 0]);
    assert!(matches!(
        SshCommand::decode(&[20, 0]),
        Err(WireError::Decode(_))
    ));
    let last_event = SshEvent::Note {
        code: NoteCode::WindowsFull,
    };
    assert_eq!(last_event.encode().unwrap().as_slice(), [25, 17]);
    assert!(SshEvent::decode(&[26, 0]).is_err());
    assert!(SshEvent::decode(&[25, 18]).is_err());
    assert!(SshCommand::decode(&[]).is_err());
    assert!(SshEvent::decode(&[]).is_err());
}

#[test]
fn what_is_left_over_or_too_large_is_named() {
    let mut disconnect = SshCommand::Disconnect.encode().unwrap().into_inner();
    disconnect.extend([1, 2]);
    assert!(matches!(
        SshCommand::decode(&disconnect),
        Err(WireError::TrailingBytes { extra: 2 })
    ));
    assert!(matches!(
        SshEvent::decode(&vec![0; MAX_PROTOCOL_BYTES + 1]),
        Err(WireError::TooLarge { .. })
    ));
}

/// Encodes what should fit, and decodes it again.
fn command_fits(command: &SshCommand) {
    let encoded = command.encode().unwrap();
    assert!(SshCommand::decode(&encoded).unwrap() == *command);
}

fn event_fits(event: &SshEvent) {
    let encoded = event.encode().unwrap();
    assert!(SshEvent::decode(&encoded).unwrap() == *event);
}

#[test]
fn the_largest_commands_fit() {
    command_fits(&SshCommand::Connect(Connect {
        host_keys: full_list(&full_text()),
        certificates: full_list(&full_text()),
        ..connect()
    }));
    command_fits(&SshCommand::SignIn {
        attempt: u32::MAX,
        step: u32::MAX,
        user: full_text(),
        method: Method::PublicKey {
            algorithm: full_text(),
            key: full(),
        },
    });
    command_fits(&SshCommand::ProveHostKey { key: full() });
    command_fits(&SshCommand::OpenTerminal {
        terminal: TerminalId(MAX_TERMINALS - 1),
        options: TerminalOptions {
            terminal_type: full_text(),
            environment: full_list(&Variable {
                name: full_text(),
                value: full_text(),
            }),
            command: Some(full_text()),
            forward_x11: Some([0xff; 16]),
            ..options()
        },
    });
    command_fits(&SshCommand::Terminal {
        terminal: TerminalId(0),
        command: TerminalCommand::Paste(PasteChunk {
            text: full_text(),
            part: PastePart::Middle,
            bracketed: true,
        }),
    });
    command_fits(&SshCommand::Files(FileCommand::Rename {
        job: JobId(u32::MAX),
        from: full(),
        to: full(),
        replace: true,
    }));
}

#[test]
fn the_largest_events_fit() {
    event_fits(&SshEvent::Secured {
        attempt: u32::MAX,
        algorithms: Agreed {
            kex: full_text(),
            host_key: full_text(),
            cipher: full_text(),
            mac: full_text(),
        },
        binding: binding(),
    });
    event_fits(&SshEvent::Banner {
        attempt: u32::MAX,
        text: full_plain(),
    });
    event_fits(&SshEvent::Asked {
        attempt: u32::MAX,
        step: u32::MAX,
        questions: Questions {
            name: full_plain(),
            text: full_plain(),
            prompts: full_list(&Prompt {
                text: full_plain(),
                shown: true,
            }),
            more: true,
        },
    });
    event_fits(&SshEvent::HostKeyProof {
        key: full(),
        signature: Some(full()),
    });
    for ask in [
        AgentAsk::Sign {
            key: full(),
            data: full(),
            flags: u32::MAX,
        },
        AgentAsk::Bind(binding(), true),
    ] {
        event_fits(&SshEvent::AgentAsked {
            request: u32::MAX,
            channel: u16::MAX,
            ask,
        });
    }
    event_fits(&SshEvent::Files(FileEvent::Found {
        job: JobId(u32::MAX),
        entry: largest_entry(),
    }));
    event_fits(&SshEvent::Files(FileEvent::Done {
        job: JobId(u32::MAX),
        bytes: u64::MAX,
        mode_refused: true,
        modified_refused: true,
        left_behind: Some(full()),
    }));
    event_fits(&SshEvent::Files(FileEvent::Trouble {
        job: JobId(u32::MAX),
        what: FileFailure::Displaced { at: full() },
        bytes: u64::MAX,
        partial: Some(Partial {
            offset: u64::MAX,
            sent: u64::MAX,
            owner: Some((u32::MAX, u32::MAX)),
            modified: Some(u32::MAX),
        }),
    }));
}

#[test]
fn whatever_a_terminal_says_fits() {
    // A chunk of rows keeps to its own budget, and so leaves room for what is around it. The largest
    // frame's end is measured in the terminal's crate; its two lists are all that grows in it.
    const { assert!(ROWS_CHUNK_BUDGET + AROUND_A_TERMINALS <= MAX_PROTOCOL_BYTES) };
    // Three numbers of 16 bits, each three bytes at most.
    let segment = 3 * 3;
    let overlays = usize::from(MAX_ROWS) * segment + MAX_HIGHLIGHTS * (segment + 1);
    assert!(overlays + 256 + AROUND_A_TERMINALS <= MAX_PROTOCOL_BYTES);
    let row = RowSegment {
        line: u16::MAX,
        first: u16::MAX,
        last: u16::MAX,
    };
    for output in [
        TerminalOutput::Title(Some(
            BoundedString::new("x".repeat(MAX_TITLE_BYTES)).unwrap(),
        )),
        TerminalOutput::Copy(CopyChunk {
            text: BoundedString::new("x".repeat(MAX_TEXT_CHUNK_BYTES)).unwrap(),
            last: true,
            concealed: true,
        }),
        TerminalOutput::Hyperlink(HyperlinkInfo {
            position: Default::default(),
            uri: Some(BoundedString::new("u".repeat(MAX_HYPERLINK_URI_BYTES)).unwrap()),
            segments: full_list(&row),
        }),
    ] {
        event_fits(&SshEvent::Terminal {
            terminal: TerminalId(MAX_TERMINALS - 1),
            output,
        });
    }
}

#[test]
fn a_page_is_as_full_as_it_can_be_and_no_fuller() {
    // By size: each is over 5 KiB.
    let mut waiting = VecDeque::from(vec![largest_entry(); 30]);
    let page = FileEvent::page(JobId(1), &mut waiting, true).unwrap();
    let FileEvent::Page { entries, last, .. } = &page else {
        panic!("a page is a page");
    };
    assert!(!last && entries.len() == 30 - waiting.len());
    let encoded = SshEvent::Files(page.clone()).encode().unwrap();
    assert!(encoded.len() > MAX_PROTOCOL_BYTES - 6 * 1024);
    // By number.
    let mut waiting = VecDeque::from(vec![entry(b"notes"); MAX_PAGE_ENTRIES + 1]);
    let full_page = FileEvent::page(JobId(1), &mut waiting, true).unwrap();
    assert!(matches!(full_page, FileEvent::Page { last: false, .. }));
    assert_eq!(waiting.len(), 1);
    let rest = FileEvent::page(JobId(1), &mut waiting, true).unwrap();
    assert!(matches!(rest, FileEvent::Page { last: true, entries, .. } if entries.len() == 1));
    // An empty folder is one empty page.
    let empty = FileEvent::page(JobId(1), &mut waiting, true).unwrap();
    assert!(matches!(empty, FileEvent::Page { last: true, entries, .. } if entries.is_empty()));
}

#[test]
fn an_agents_keys_go_as_far_as_they_fit() {
    let line = |size| AgentKeyLine {
        key: bytes(&vec![1; size]),
        comment: Plain::new("anna@example.internal"),
    };
    // The second large one does not fit beside the first, and hides none of the small ones.
    let lines = vec![line(32 * 1024), line(32 * 1024), line(51), line(51)];
    let (answer, left_out) = AgentAnswer::keys(lines).unwrap();
    assert_eq!(left_out, 1);
    assert!(matches!(&answer, AgentAnswer::Keys(keys) if keys.len() == 3));
    command_fits(&SshCommand::AgentAnswer {
        request: u32::MAX,
        answer,
    });
    let (answer, left_out) = AgentAnswer::keys(vec![line(51); MAX_AGENT_KEYS + 2]).unwrap();
    assert_eq!(left_out, 2);
    assert!(matches!(answer, AgentAnswer::Keys(keys) if keys.len() == MAX_AGENT_KEYS));
}

/// Encoding refuses it. Decoding runs the same check, which
/// `numbers_over_their_limit_are_refused_when_decoding` shows.
fn refused_command(command: SshCommand) {
    assert!(
        matches!(command.encode(), Err(WireError::Value { .. })),
        "{command:?}"
    );
}

fn refused_event(event: SshEvent) {
    assert!(
        matches!(event.encode(), Err(WireError::Value { .. })),
        "{event:?}"
    );
}

#[test]
fn numbers_over_their_limit_are_refused_when_decoding() {
    // TerminalOpened (variant 12), Remote (variant 20), HostKeysOffered (variant 8).
    let value = |bytes: &[u8]| matches!(SshEvent::decode(bytes), Err(WireError::Value { .. }));
    assert!(SshEvent::decode(&[12, MAX_TERMINALS - 1]).is_ok());
    assert!(value(&[12, MAX_TERMINALS]));
    assert!(SshEvent::decode(&[20, 63, 1]).is_ok());
    assert!(value(&[20, 64, 1]));
    assert!(SshEvent::decode(&[8, MAX_KEYS_LEFT, 1, 7]).is_ok());
    assert!(value(&[8, MAX_KEYS_LEFT + 1, 1, 7]));
    // Tried (variant 4): Refused with the highest bit there is, and with one there is not.
    assert!(SshEvent::decode(&[4, 1, 1, 1, 0, 0x3f]).is_ok());
    assert!(SshEvent::decode(&[4, 1, 1, 1, 0, 0x40]).is_err());
}

#[test]
fn numbers_over_their_limit_are_not_sent_either() {
    let terminal = TerminalId(MAX_TERMINALS);
    let tunnel = TunnelKey(MAX_TUNNELS);
    refused_command(SshCommand::SaveOutput { terminal });
    refused_command(SshCommand::CloseTerminal { terminal });
    refused_command(SshCommand::Terminal {
        terminal,
        command: TerminalCommand::Copy,
    });
    refused_command(SshCommand::OpenTerminal {
        terminal,
        options: options(),
    });
    refused_command(SshCommand::CloseRemote { tunnel });
    refused_command(SshCommand::Probe { seconds: 0 });
    refused_event(SshEvent::Terminal {
        terminal,
        output: TerminalOutput::Bell,
    });
    refused_event(SshEvent::Traffic {
        tunnel,
        connections: 0,
        bytes: 0,
    });
    refused_event(SshEvent::Wants {
        request: 1,
        what: Wanted::RemoteTarget { tunnel },
    });
}

#[test]
fn a_connection_is_described_sensibly() {
    let with = |change: fn(&mut Connect)| {
        let mut connect = connect();
        change(&mut connect);
        SshCommand::Connect(connect)
    };
    command_fits(&with(|_| {}));
    refused_command(with(|connect| connect.handshake_seconds = 0));
    refused_command(with(|connect| {
        connect.keep_alive = Some(KeepAlive {
            every_seconds: 0,
            missed: 3,
        });
    }));
    refused_command(with(|connect| {
        connect.keep_alive = Some(KeepAlive {
            every_seconds: 30,
            missed: 0,
        });
    }));
    // No name of an algorithm: RFC 4251 section 6.
    for name in ["", "a,b", "a b", "a\n", "\u{e9}"] {
        let algorithm: Algorithm = string(name);
        refused_command(SshCommand::Connect(Connect {
            certificates: BoundedVec::new(vec![algorithm.clone()]).unwrap(),
            ..connect()
        }));
        refused_command(sign_in(Method::PublicKey {
            algorithm: algorithm.clone(),
            key: bytes(b"key"),
        }));
        let agreed = |mac: Algorithm, cipher: Algorithm| SshEvent::Secured {
            attempt: 1,
            algorithms: Agreed {
                kex: string("mlkem768x25519-sha256"),
                host_key: string("ssh-ed25519"),
                cipher,
                mac,
            },
            binding: binding(),
        };
        refused_event(agreed(Algorithm::default(), algorithm.clone()));
        if algorithm.is_empty() {
            // A cipher that guards its packets itself has none.
            event_fits(&agreed(algorithm, string("aes256-gcm@openssh.com")));
        } else {
            refused_event(agreed(algorithm, string("aes256-ctr")));
        }
    }
}

#[test]
fn a_terminal_is_described_sensibly() {
    let with = |change: fn(&mut TerminalOptions)| {
        let mut options = options();
        change(&mut options);
        SshCommand::OpenTerminal {
            terminal: TerminalId(0),
            options,
        }
    };
    command_fits(&with(|_| {}));
    refused_command(with(|options| options.terminal_type = string("")));
    refused_command(with(|options| options.command = Some(string(""))));
    refused_command(with(|options| options.command = Some(string("a\0b"))));
    for (name, value) in [("", "x"), ("A=B", "x"), ("A\0", "x"), ("A", "x\0")] {
        let variable = Variable {
            name: string(name),
            value: string(value),
        };
        let environment = BoundedVec::new(vec![variable]).unwrap();
        refused_command(SshCommand::OpenTerminal {
            terminal: TerminalId(0),
            options: TerminalOptions {
                environment,
                ..options()
            },
        });
    }
}

#[test]
fn places_are_named() {
    for host in ["", "web\0.example.internal"] {
        refused_command(SshCommand::OpenWay {
            stream: SocketId(1),
            host: string(host),
            port: 22,
        });
        refused_command(SshCommand::TunnelConnection {
            tunnel: TunnelKey(0),
            stream: SocketId(1),
            from: string("192.0.2.1"),
            from_port: 50_000,
            to: TunnelTo::Fixed {
                host: string(host),
                port: 80,
            },
        });
    }
    // All addresses of the server.
    command_fits(&SshCommand::OpenRemote {
        tunnel: TunnelKey(0),
        host: string(""),
        port: 8080,
    });
}

#[test]
fn files_have_paths_and_entries_have_names() {
    for path in [&b""[..], b"/srv\0/www"] {
        refused_command(SshCommand::Files(get(path)));
        refused_command(SshCommand::Files(FileCommand::Rename {
            job: JobId(1),
            from: bytes(b"/srv"),
            to: bytes(path),
            replace: false,
        }));
        refused_event(SshEvent::Files(FileEvent::RealPath {
            job: JobId(1),
            path: bytes(path),
        }));
        refused_event(SshEvent::Files(FileEvent::Found {
            job: JobId(1),
            entry: RemoteEntry {
                link: Some(bytes(path)),
                ..entry(b"www")
            },
        }));
        refused_event(SshEvent::Files(FileEvent::Done {
            job: JobId(1),
            bytes: 0,
            mode_refused: false,
            modified_refused: false,
            left_behind: Some(bytes(path)),
        }));
        refused_event(SshEvent::Files(FileEvent::Trouble {
            job: JobId(1),
            what: FileFailure::Displaced { at: bytes(path) },
            bytes: 0,
            partial: None,
        }));
        refused_event(SshEvent::OutputSaved {
            terminal: TerminalId(0),
            result: Err(FileFailure::Displaced { at: bytes(path) }),
        });
    }
    for mode in [0o10000, 0o100_644, u32::MAX] {
        refused_command(SshCommand::Files(FileCommand::MakeFolder {
            job: JobId(1),
            path: bytes(b"/srv/www"),
            mode,
        }));
        refused_command(SshCommand::Files(FileCommand::Set {
            job: JobId(1),
            path: bytes(b"/srv/www"),
            follow: false,
            mode: Some(mode),
            modified: None,
        }));
        refused_command(SshCommand::Files(FileCommand::Put {
            job: JobId(1),
            path: bytes(b"/srv/www"),
            partial: None,
            mode,
            modified: None,
        }));
    }
    let page = |name: &[u8]| {
        SshEvent::Files(FileEvent::Page {
            job: JobId(1),
            entries: BoundedVec::new(vec![entry(b"first"), entry(name)]).unwrap(),
            last: true,
        })
    };
    // A name is the server's bytes, whatever they are.
    event_fits(&page(b"caf\xe9\n"));
    event_fits(&page(b"..."));
    for name in [&b""[..], b".", b"..", b"../etc", b"a\0"] {
        refused_event(page(name));
    }
    // `/` has no name.
    let found = |name: &[u8]| {
        SshEvent::Files(FileEvent::Found {
            job: JobId(1),
            entry: entry(name),
        })
    };
    event_fits(&found(b""));
    refused_event(found(b"/"));
    let ready = |read| {
        SshEvent::Files(FileEvent::Ready {
            version: 3,
            limits: Limits {
                packet: 34_000,
                read,
                write: 32_768,
                handles: None,
            },
            can: Extensions::default(),
            home: bytes(b"/home/anna"),
        })
    };
    event_fits(&ready(32_768));
    refused_event(ready(0));
}

#[test]
fn what_an_upload_left_has_something_in_it() {
    let put = |partial| {
        SshCommand::Files(FileCommand::Put {
            job: JobId(1),
            path: bytes(b"/srv/www/.a.0123abcd.part"),
            partial,
            mode: 0o644,
            modified: Some(u32::MAX),
        })
    };
    let trouble = |what, partial| {
        SshEvent::Files(FileEvent::Trouble {
            job: JobId(1),
            what,
            bytes: 20_000,
            partial,
        })
    };
    let all = Partial {
        sent: 20_000,
        ..partial()
    };
    for good in [None, Some(partial()), Some(all)] {
        command_fits(&put(good));
        event_fits(&trouble(FileFailure::Lost, good));
    }
    let nothing = Partial {
        offset: 0,
        ..partial()
    };
    let less = Partial {
        sent: 19_999,
        ..partial()
    };
    for bad in [nothing, less] {
        refused_command(put(Some(bad)));
        refused_event(trouble(FileFailure::Lost, Some(bad)));
    }
    // A file that is short is shorter than was said.
    let short = |stated| {
        let arrived = 2;
        trouble(FileFailure::Short { stated, arrived }, None)
    };
    event_fits(&short(4096));
    refused_event(short(2));
    refused_event(short(1));
}

#[test]
fn a_session_is_named_by_a_hash() {
    let named = |length: usize| Binding {
        session_id: bytes(&vec![7; length]),
        ..binding()
    };
    let secured = |length| SshEvent::Secured {
        attempt: 1,
        algorithms: Agreed {
            kex: string("mlkem768x25519-sha256"),
            host_key: string("ssh-ed25519"),
            cipher: string("aes256-gcm@openssh.com"),
            mac: Algorithm::default(),
        },
        binding: named(length),
    };
    let asked = |length| SshEvent::AgentAsked {
        request: 1,
        channel: 0,
        ask: AgentAsk::Bind(named(length), false),
    };
    // SHA-1, SHA-256, SHA-384, SHA-512.
    for length in [20, 32, 48, 64] {
        event_fits(&secured(length));
        event_fits(&asked(length));
    }
    for length in [0, 1, 19] {
        refused_event(secured(length));
        refused_event(asked(length));
    }
    // And when it comes: the same bytes with a shorter identifier, which no honest side encodes.
    let short = [&[23_u8, 1, 0, 2, 1, 7, 19][..], &[7; 19], &[1, 7, 0]].concat();
    assert!(matches!(
        SshEvent::decode(&short),
        Err(WireError::Value { .. })
    ));
    let whole = [&[23_u8, 1, 0, 2, 1, 7, 20][..], &[7; 20], &[1, 7, 0]].concat();
    assert!(SshEvent::decode(&whole).is_ok());
}

#[test]
fn a_key_and_a_signature_are_never_empty() {
    let none = || bytes(b"");
    let line = |key: &[u8]| AgentKeyLine {
        key: bytes(key),
        comment: Plain::new("anna@example.internal"),
    };
    let agents = |answer| SshCommand::AgentAnswer { request: 1, answer };
    let keys = |lines| agents(AgentAnswer::Keys(BoundedVec::new(lines).unwrap()));
    for command in [
        sign_in(Method::PublicKey {
            algorithm: string("ssh-ed25519"),
            key: none(),
        }),
        SshCommand::Signed {
            attempt: 1,
            step: 2,
            signature: Some(bytes(b"")),
        },
        SshCommand::ProveHostKey { key: none() },
        // Also behind a good one.
        keys(vec![line(b"key"), line(b"")]),
        agents(AgentAnswer::Signature(bytes(b""))),
    ] {
        refused_command(command);
    }
    // That there is none is said otherwise.
    command_fits(&SshCommand::Signed {
        attempt: 1,
        step: 2,
        signature: None,
    });
    command_fits(&keys(vec![]));

    let asked = |ask| SshEvent::AgentAsked {
        request: 1,
        channel: 0,
        ask,
    };
    let sign = |key: &[u8]| {
        asked(AgentAsk::Sign {
            key: bytes(key),
            data: bytes(b""),
            flags: 0,
        })
    };
    let proof = |key: &[u8], signature| SshEvent::HostKeyProof {
        key: bytes(key),
        signature,
    };
    let bind = |host_key: &[u8], signature: &[u8]| {
        asked(AgentAsk::Bind(
            Binding {
                host_key: bytes(host_key),
                signature: bytes(signature),
                ..binding()
            },
            false,
        ))
    };
    for event in [
        SshEvent::HostKey {
            attempt: 1,
            presented: none(),
        },
        SshEvent::HostKeysOffered {
            keys_left: 0,
            key: none(),
        },
        proof(b"", None),
        proof(b"key", Some(bytes(b""))),
        bind(b"", b"signature"),
        bind(b"key", b""),
        sign(b""),
    ] {
        refused_event(event);
    }
    event_fits(&proof(b"key", None));
    event_fits(&bind(b"key", b"signature"));
    // What is to be signed may be anything.
    event_fits(&sign(b"key"));

    // And when it comes, encoded by hand: ProveHostKey (6), HostKey (1), Signed (3) with one.
    for bytes in [&[6_u8, 0][..], &[3, 1, 2, 1, 0]] {
        assert!(
            matches!(SshCommand::decode(bytes), Err(WireError::Value { .. })),
            "{bytes:?}"
        );
    }
    assert!(SshCommand::decode(&[6, 1, 7]).is_ok());
    assert!(matches!(
        SshEvent::decode(&[1, 1, 0]),
        Err(WireError::Value { .. })
    ));
    assert!(SshEvent::decode(&[1, 1, 1, 7]).is_ok());

    // One of an agent's that is empty does not take the others with it.
    let (answer, left_out) =
        AgentAnswer::keys(vec![line(b"one"), line(b""), line(b"two")]).unwrap();
    assert_eq!(left_out, 1);
    assert!(matches!(&answer, AgentAnswer::Keys(keys) if keys.len() == 2));
    command_fits(&agents(answer));
}

#[test]
fn every_text_of_a_server_is_plain() {
    // It is encoded by hand, as a worker that was taken over would.
    let hostile = "\u{1b}[2J\u{202e}a\u{200b}";
    let plain = "\u{241b}[2Ja\u{fffd}";
    let text = [
        &[u8::try_from(hostile.len()).unwrap()][..],
        hostile.as_bytes(),
    ]
    .concat();
    // TerminalClosed (variant 16) by a signal; Files (24), Trouble (7), Server (9) with its code.
    let signal = [&[16_u8, 0, 1][..], &text].concat();
    assert!(matches!(
        SshEvent::decode(&signal).unwrap(),
        SshEvent::TerminalClosed { exit: Exit::Signal(name), .. } if name.as_str() == plain
    ));
    let failed = [&[24_u8, 7, 1, 9, 4][..], &text, &[0, 0]].concat();
    assert!(matches!(
        SshEvent::decode(&failed).unwrap(),
        SshEvent::Files(FileEvent::Trouble {
            what: FileFailure::Server { code: 4, text },
            ..
        }) if text.as_str() == plain
    ));
    // OutputSaved (15), which failed (1).
    let unsaved = [&[15_u8, 0, 1, 9, 4][..], &text].concat();
    assert!(matches!(
        SshEvent::decode(&unsaved).unwrap(),
        SshEvent::OutputSaved {
            result: Err(FileFailure::Server { code: 4, text }),
            ..
        } if text.as_str() == plain
    ));
}

#[test]
fn every_command_says_what_travels_beside_it() {
    let secret = |len| Carries::Secret { len };
    let accepts = |command: &SshCommand, carries| command.check_companion(carries).is_ok();

    let password = sign_in(Method::Password);
    assert!(accepts(&password, secret(1)) && accepts(&password, secret(u32::MAX)));
    // One that was forgotten is not an empty one.
    for wrong in [Carries::Nothing, secret(0), Carries::File] {
        assert!(matches!(
            password.check_companion(wrong),
            Err(WireError::Companion { message: "SignIn" })
        ));
    }

    let two = answers(&[3, 0, 4]);
    assert!(accepts(&two, secret(7)));
    for wrong in [secret(6), secret(8), Carries::Nothing, Carries::File] {
        assert!(matches!(
            two.check_companion(wrong),
            Err(WireError::Companion { message: "Answers" })
        ));
    }
    for none in [answers(&[]), answers(&[0, 0])] {
        assert!(accepts(&none, Carries::Nothing));
        assert!(!accepts(&none, secret(0)) && !accepts(&none, secret(1)));
    }
    let most = answers(&[u16::MAX; MAX_PROMPTS]);
    assert_eq!(most.companion(), Companion::SecretOf(524_280));
    const { assert!(524_280 <= MAX_PROTOCOL_SECRET_BYTES) };

    let save = SshCommand::SaveOutput {
        terminal: TerminalId(0),
    };
    let put = SshCommand::Files(FileCommand::Put {
        job: JobId(1),
        path: bytes(b"/srv/www/index.html"),
        partial: None,
        mode: 0o644,
        modified: None,
    });
    for with_file in [save, put, SshCommand::Files(get(b"/srv/log"))] {
        assert!(accepts(&with_file, Carries::File));
        assert!(!accepts(&with_file, Carries::Nothing) && !accepts(&with_file, secret(1)));
    }
    for alone in [
        sign_in(Method::None),
        sign_in(Method::KeyboardInteractive),
        SshCommand::Disconnect,
        SshCommand::Files(FileCommand::Open),
        SshCommand::Connect(connect()),
    ] {
        assert!(accepts(&alone, Carries::Nothing));
        assert!(!accepts(&alone, Carries::File) && !accepts(&alone, secret(1)));
    }
}

#[test]
fn nothing_said_or_typed_is_in_debug() {
    let shown = [
        format!("{:?}", sign_in(Method::Password)),
        format!(
            "{:?}",
            SshCommand::Terminal {
                terminal: TerminalId(1),
                command: TerminalCommand::Text(string("hunter2")),
            }
        ),
        format!(
            "{:?}",
            SshCommand::OpenTerminal {
                terminal: TerminalId(1),
                options: TerminalOptions {
                    command: Some(string("hunter2")),
                    forward_x11: Some([0xab; 16]),
                    ..options()
                },
            }
        ),
        format!(
            "{:?}",
            TerminalOptions {
                command: Some(string("hunter2")),
                environment: BoundedVec::new(vec![Variable {
                    name: string("TOKEN"),
                    value: string("hunter2"),
                }])
                .unwrap(),
                forward_x11: Some([0xab; 16]),
                ..options()
            }
        ),
        format!(
            "{:?}",
            Variable {
                name: string("TOKEN"),
                value: string("hunter2"),
            }
        ),
        format!("{:?}", SshCommand::Files(get(b"/home/anna/hunter2"))),
        format!(
            "{:?}",
            SshEvent::Terminal {
                terminal: TerminalId(1),
                output: TerminalOutput::Title(Some(string("hunter2"))),
            }
        ),
        format!(
            "{:?}",
            SshEvent::Lost {
                attempt: 1,
                why: Lost::ByServer {
                    code: 2,
                    text: Plain::new("hunter2"),
                },
            }
        ),
        format!("{:?}", entry(b"hunter2")),
    ];
    for shown in shown {
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("anna"), "{shown}");
        // The cookie, in decimal.
        assert!(!shown.contains("171"), "{shown}");
    }
    // And it says enough to follow a session.
    assert_eq!(
        format!("{:?}", sign_in(Method::Password)),
        "SignIn { attempt: 1, step: 2, .. }"
    );
}

#[test]
fn an_error_never_says_what_was_in_the_message() {
    let refused = SshCommand::OpenWay {
        stream: SocketId(1),
        host: string("hunter2\0"),
        port: 22,
    };
    let error = refused.encode().unwrap_err();
    assert!(!format!("{error:?} {error}").contains("hunter2"));
}

#[test]
fn ways_to_sign_in_have_their_names() {
    let left: MethodSet = ["publickey", "keyboard-interactive", "something-new"]
        .into_iter()
        .map(MethodSet::named)
        .collect();
    assert!(left.contains(MethodSet::PUBLIC_KEY));
    assert!(left.contains(MethodSet::KEYBOARD_INTERACTIVE.with(MethodSet::OTHER)));
    assert!(!left.contains(MethodSet::PASSWORD));
    assert!(!left.contains(MethodSet::PASSWORD.with(MethodSet::PUBLIC_KEY)));
    assert!(MethodSet::EMPTY.is_empty() && !left.is_empty());
    assert_eq!(MethodSet::named("hostbased"), MethodSet::HOST_BASED);
    assert_eq!(MethodSet::named("gssapi-with-mic"), MethodSet::GSSAPI);
    assert!(MethodSet::try_from(0x40).is_err());
}
