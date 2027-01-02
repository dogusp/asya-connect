//! What goes through a connection: terminals, ways, and what is refused.

use std::fs::File;
use std::io::{Read, Seek};

use asya_connect_ssh_wire::{
    ChannelKind, ChannelRefused, Exit, FileCommand, FileEvent, FileFailure, NoSftp, NoteCode,
    TerminalId, TerminalOptions, TunnelKey, TunnelTo, Variable,
};
use asya_connect_terminal::Palette;
use asya_connect_terminal::wire::{TerminalCommand, TerminalSize};

use super::*;

const TERMINAL: TerminalId = TerminalId(0);

const SIZE: TerminalSize = TerminalSize {
    columns: 80,
    rows: 24,
    cell_width: 9,
    cell_height: 18,
};

fn options() -> TerminalOptions {
    TerminalOptions {
        size: SIZE,
        scrollback_lines: 1000,
        palette: Palette::DARK,
        terminal_type: BoundedString::new("xterm-256color").unwrap(),
        environment: BoundedVec::default(),
        command: None,
        forward_agent: false,
        forward_x11: None,
    }
}

impl Main {
    async fn open_terminal(&mut self, options: TerminalOptions) {
        self.send(SshCommand::OpenTerminal {
            terminal: TERMINAL,
            options,
        })
        .await;
        self.next(|event| matches!(event, SshEvent::TerminalOpened { .. }).then_some(()))
            .await;
    }

    async fn type_in(&self, text: &str) {
        self.send(SshCommand::Terminal {
            terminal: TERMINAL,
            command: TerminalCommand::Text(BoundedString::new(text).unwrap()),
        })
        .await;
    }

    async fn resize(&self, columns: u16) {
        self.send(SshCommand::Terminal {
            terminal: TERMINAL,
            command: TerminalCommand::Resize(TerminalSize { columns, ..SIZE }),
        })
        .await;
    }

    /// Everything that is on the terminal, as the user saves it.
    async fn screen(&mut self) -> String {
        let mut file = tempfile::tempfile().unwrap();
        let theirs: File = file.try_clone().unwrap();
        let save = SshCommand::SaveOutput { terminal: TERMINAL };
        self.send_with(save, ReceivedExtra::File(theirs)).await;
        let saved = self
            .next(|event| match event {
                SshEvent::OutputSaved { result, .. } => Some(result.clone()),
                _ => None,
            })
            .await;
        let mut text = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(saved, Ok(text.len() as u64));
        text
    }

    /// Waits until `text` is on the terminal.
    async fn shows(&mut self, text: &str) {
        for _ in 0..100 {
            if self.screen().await.contains(text) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{text:?} is not in {:?}", self.screen().await);
    }

    async fn failed(&mut self) -> ChannelRefused {
        self.next(|event| match event {
            SshEvent::TerminalFailed { why, .. } => Some(*why),
            _ => None,
        })
        .await
    }

    async fn note(&mut self, code: NoteCode) {
        self.next(|event| (*event == SshEvent::Note { code }).then_some(()))
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_shell_runs_in_a_terminal_until_it_exits() {
    let mut main = Main::start();
    let mut server = main.signed_in(1, &Plan::new()).await;
    main.open_terminal(TerminalOptions {
        environment: BoundedVec::new(vec![Variable {
            name: BoundedString::new("MADE").unwrap(),
            value: BoundedString::new("up").unwrap(),
        }])
        .unwrap(),
        ..options()
    })
    .await;
    for asked in [
        "pty xterm-256color 80x24 720x432 true",
        "env COLORTERM=truecolor",
        "env MADE=up",
        "shell",
    ] {
        server.hears(asked).await;
    }
    main.shows("welcome").await;
    main.type_in("say hello").await;
    main.shows("say hello").await;

    // Only the last of many sizes matters, and not all are sent.
    for columns in 81..=120 {
        main.resize(columns).await;
    }
    server.hears("size 120x24").await;

    main.type_in("exit").await;
    let exit = main
        .next(|event| match event {
            SshEvent::TerminalClosed { exit, .. } => Some(exit.clone()),
            _ => None,
        })
        .await;
    assert_eq!(exit, Exit::Status(3));
    // It can still be read, and closing it says nothing new.
    assert!(main.screen().await.contains("goodbye"));
    main.send(SshCommand::CloseTerminal { terminal: TERMINAL })
        .await;
    main.open_terminal(options()).await;
    let closed = main
        .said
        .iter()
        .filter(|event| matches!(event, SshEvent::TerminalClosed { .. }));
    assert_eq!(closed.count(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_command_never_runs_without_the_terminal_it_was_to_have() {
    let plan = Plan {
        refuses_pty: true,
        ..Plan::new()
    };
    let mut main = Main::start();
    let mut server = main.signed_in(1, &plan).await;
    main.send(SshCommand::OpenTerminal {
        terminal: TERMINAL,
        options: TerminalOptions {
            command: Some(BoundedString::new("made-up --now").unwrap()),
            ..options()
        },
    })
    .await;
    main.note(NoteCode::PtyRefused).await;
    assert_eq!(main.failed().await, ChannelRefused::Prohibited);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        !server
            .all_heard()
            .iter()
            .any(|heard| heard.starts_with("exec"))
    );
}

#[tokio::test(start_paused = true)]
async fn a_command_runs_in_place_of_the_shell() {
    let mut main = Main::start();
    let mut server = main.signed_in(1, &Plan::new()).await;
    main.open_terminal(TerminalOptions {
        command: Some(BoundedString::new("made-up --now").unwrap()),
        ..options()
    })
    .await;
    server.hears("exec made-up --now").await;
}

#[tokio::test(start_paused = true)]
async fn a_terminal_outlives_its_connection() {
    let plan = Plan::new();
    let mut main = Main::start();
    let server = main.signed_in(1, &plan).await;
    main.open_terminal(options()).await;
    main.type_in("say before").await;
    main.shows("say before").await;

    server.wire.abort();
    assert_eq!(main.lost(1).await, Lost::Closed);
    tokio::time::sleep(Duration::from_secs(45)).await;
    // What is on it stays, and input goes nowhere.
    main.type_in("say nothing").await;
    assert!(main.screen().await.contains("say before"));

    let _server = main.signed_in(2, &plan).await;
    main.next(|event| matches!(event, SshEvent::TerminalOpened { .. }).then_some(()))
        .await;
    main.type_in("say after").await;
    main.shows("say after").await;
    let text = main.screen().await;
    assert!(text.contains("Connection lost"), "{text}");
    assert!(text.contains("say before") && !text.contains("say nothing"));
    assert!(
        !main
            .said
            .iter()
            .any(|event| matches!(event, SshEvent::TerminalClosed { .. })),
        "only the connection ended"
    );
}

#[tokio::test(start_paused = true)]
async fn terminals_are_refused_without_a_connection_and_over_their_number() {
    let mut main = Main::start();
    let open = |id| SshCommand::OpenTerminal {
        terminal: TerminalId(id),
        options: options(),
    };
    main.send(open(0)).await;
    assert_eq!(main.failed().await, ChannelRefused::NoConnection);

    let _server = main.signed_in(1, &Plan::new()).await;
    for id in 0..4 {
        main.send(open(id)).await;
        main.next(|event| matches!(event, SshEvent::TerminalOpened { .. }).then_some(()))
            .await;
    }
    main.send(open(3)).await;
    assert_eq!(main.failed().await, ChannelRefused::Other);
}

#[tokio::test(start_paused = true)]
async fn a_text_that_cannot_be_written_says_so() {
    let mut main = Main::start();
    let _server = main.signed_in(1, &Plan::new()).await;
    main.open_terminal(options()).await;
    main.shows("welcome").await;
    // One that is only open to be read.
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("made-up.txt");
    std::fs::write(&path, "").unwrap();
    let save = |terminal| SshCommand::SaveOutput { terminal };
    let file = File::open(&path).unwrap();
    main.send_with(save(TERMINAL), ReceivedExtra::File(file))
        .await;
    let result = |event: &SshEvent| match event {
        SshEvent::OutputSaved { result, .. } => Some(result.clone()),
        _ => None,
    };
    let failed = main.next(result).await;
    assert!(matches!(failed, Err(FileFailure::LocalDisk(_))));
    // And there is no such terminal.
    let file = tempfile::tempfile().unwrap();
    main.send_with(save(TerminalId(2)), ReceivedExtra::File(file))
        .await;
    assert_eq!(main.next(result).await, Err(FileFailure::Lost));
}

#[tokio::test(start_paused = true)]
async fn a_way_carries_bytes_and_each_end_by_itself() {
    let mut main = Main::start();
    let mut server = main.signed_in(1, &Plan::new()).await;
    let (given, mut ours) = duplex(1024);
    main.streams.put(SocketId(7), given).unwrap();
    main.send(SshCommand::OpenWay {
        stream: SocketId(7),
        host: BoundedString::new("next.example").unwrap(),
        port: 2222,
    })
    .await;
    main.next(|event| {
        (*event
            == SshEvent::WayOpen {
                stream: SocketId(7),
            })
        .then_some(())
    })
    .await;
    server
        .hears("way next.example:2222 from 127.0.0.1:65535")
        .await;
    // More than fits anywhere on the way at once.
    let sent: Vec<u8> = (0..3_000_000_u32).map(|at| (at % 251) as u8).collect();
    let (mut from, mut to) = tokio::io::split(&mut ours);
    let mut came = Vec::new();
    let sending = async {
        to.write_all(&sent).await.unwrap();
        to.shutdown().await.unwrap();
    };
    let ((), read) = tokio::join!(sending, from.read_to_end(&mut came));
    read.unwrap();
    assert!(came.starts_with(&sent));
    assert_eq!(&came[sent.len()..], b"after the end");
}

#[tokio::test(start_paused = true)]
async fn a_way_that_cannot_be_says_why_and_closes_its_stream() {
    let mut main = Main::start();
    let way = |id| SshCommand::OpenWay {
        stream: SocketId(id),
        host: BoundedString::new("refuses.example").unwrap(),
        port: 22,
    };
    let failed = |event: &SshEvent| match event {
        SshEvent::WayFailed { why, .. } => Some(*why),
        _ => None,
    };
    let (given, mut ours) = duplex(16);
    main.streams.put(SocketId(1), given).unwrap();
    main.send(way(1)).await;
    assert_eq!(main.next(failed).await, ChannelRefused::NoConnection);
    assert_eq!(ours.read(&mut [0; 1]).await.unwrap(), 0);

    let _server = main.signed_in(1, &Plan::new()).await;
    let (given, mut ours) = duplex(16);
    main.streams.put(SocketId(2), given).unwrap();
    main.send(way(2)).await;
    assert_eq!(main.next(failed).await, ChannelRefused::ConnectFailed);
    assert_eq!(ours.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn what_a_server_opens_unasked_is_refused_and_noted() {
    let mut main = Main::start();
    let server = main.signed_in(1, &Plan::new()).await;
    for _ in 0..50 {
        assert!(server.handle.channel_open_agent().await.is_err());
    }
    main.note(NoteCode::ChannelRefusedByUs(ChannelKind::Agent))
        .await;
    let x11 = server.handle.channel_open_x11("192.0.2.1", 4000).await;
    assert!(x11.is_err());
    let back = server
        .handle
        .channel_open_forwarded_tcpip("localhost", 8080, "192.0.2.1", 4000);
    assert!(back.await.is_err());
    assert!(server.handle.channel_open_session().await.is_err());
    main.note(NoteCode::ChannelRefusedByUs(ChannelKind::Session))
        .await;
    // Fifty of a kind are not fifty lines, and the connection goes on.
    let notes = main.said.iter().filter(|event| {
        matches!(
            event,
            SshEvent::Note {
                code: NoteCode::ChannelRefusedByUs(_)
            }
        )
    });
    assert!(notes.count() < 10);
    main.open_terminal(options()).await;
}

/// The places of what comes later answer by name.
#[tokio::test(start_paused = true)]
async fn what_is_not_there_yet_is_refused_by_name() {
    let mut main = Main::start();
    main.send(SshCommand::Files(FileCommand::Open)).await;
    let files = |event: &SshEvent| match event {
        SshEvent::Files(event) => Some(event.clone()),
        _ => None,
    };
    assert_eq!(
        main.next(files).await,
        FileEvent::Failed {
            why: NoSftp::Refused
        }
    );
    let tunnel: TunnelKey = TunnelKey(1);
    main.send(SshCommand::OpenRemote {
        tunnel,
        host: BoundedString::new("localhost").unwrap(),
        port: 8080,
    })
    .await;
    main.next(|event| {
        (*event
            == SshEvent::Remote {
                tunnel,
                open: false,
            })
        .then_some(())
    })
    .await;
    // The program's connection is closed, and a hundred of them are not a hundred lines.
    for id in 0..100 {
        let (given, mut ours) = duplex(16);
        main.streams.put(SocketId(id), given).unwrap();
        main.send(SshCommand::TunnelConnection {
            tunnel,
            stream: SocketId(id),
            from: BoundedString::new("127.0.0.1").unwrap(),
            from_port: 40_000,
            to: TunnelTo::Socks,
        })
        .await;
        assert_eq!(ours.read(&mut [0; 1]).await.unwrap(), 0);
    }
    main.send(SshCommand::Files(FileCommand::Open)).await;
    main.next(files).await;
    let failed = main
        .said
        .iter()
        .filter(|event| matches!(event, SshEvent::TunnelFailed { .. }));
    assert_eq!(failed.count(), 1);
}
