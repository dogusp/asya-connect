//! Any message there can be, for the property tests.

use asya_connect_ipc::{BoundedBytes, BoundedString, BoundedVec, SocketId};
use asya_connect_ssh_wire::*;
use asya_connect_terminal_wire::{Palette, TerminalCommand, TerminalOutput, TerminalSize};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;

pub fn bytes<const MAX: usize>(data: &[u8]) -> BoundedBytes<MAX> {
    BoundedBytes::copy_from(data).unwrap()
}

pub fn string<const MAX: usize>(text: &str) -> BoundedString<MAX> {
    BoundedString::new(text).unwrap()
}

/// Bytes of a blob or a signature.
fn any_bytes<const MAX: usize>() -> impl Strategy<Value = BoundedBytes<MAX>> {
    vec(any::<u8>(), 0..64).prop_map(|data| bytes(&data))
}

/// A key or a signature.
fn any_blob<const MAX: usize>() -> impl Strategy<Value = BoundedBytes<MAX>> {
    vec(any::<u8>(), 1..64).prop_map(|data| bytes(&data))
}

fn any_path() -> impl Strategy<Value = RemotePath> {
    vec(1..=u8::MAX, 1..64).prop_map(|data| bytes(&data))
}

/// A name without a slash, never `.` or `..`, and never empty.
fn any_name() -> impl Strategy<Value = RemoteName> {
    vec(
        (1..=u8::MAX).prop_filter("no slash", |byte| *byte != b'/'),
        1..32,
    )
    .prop_filter("not a folder's own", |name| name != b"." && name != b"..")
    .prop_map(|data| bytes(&data))
}

fn any_algorithm() -> impl Strategy<Value = Algorithm> {
    "[a-z0-9@.-]{1,64}".prop_map(|name| string(&name))
}

fn any_host<const MAX: usize>() -> impl Strategy<Value = BoundedString<MAX>> {
    "[a-z0-9.:]{1,40}".prop_map(|name| string(&name))
}

/// Anything a server can write, controls included.
fn any_plain<const MAX: usize>() -> impl Strategy<Value = Plain<MAX>> {
    vec(any::<char>(), 0..40).prop_map(|text| Plain::new(&String::from_iter(text)))
}

fn terminal() -> impl Strategy<Value = TerminalId> {
    (0..MAX_TERMINALS).prop_map(TerminalId)
}

fn tunnel() -> impl Strategy<Value = TunnelKey> {
    (0..MAX_TUNNELS).prop_map(TunnelKey)
}

fn stream() -> impl Strategy<Value = SocketId> {
    any::<u32>().prop_map(SocketId)
}

fn job() -> impl Strategy<Value = JobId> {
    any::<u32>().prop_map(JobId)
}

pub fn options() -> TerminalOptions {
    TerminalOptions {
        size: TerminalSize {
            columns: 80,
            rows: 24,
            cell_width: 8,
            cell_height: 16,
        },
        scrollback_lines: 10_000,
        palette: Palette::DARK,
        terminal_type: string("xterm-256color"),
        environment: BoundedVec::default(),
        command: None,
        forward_agent: false,
        forward_x11: None,
    }
}

fn any_options() -> impl Strategy<Value = TerminalOptions> {
    (
        any::<u32>(),
        vec(("[A-Z_]{1,16}", "[ -~]{0,40}"), 0..4),
        option::of("[ -~]{1,40}"),
        any::<bool>(),
        option::of(any::<[u8; 16]>()),
    )
        .prop_map(
            |(scrollback_lines, variables, command, forward_agent, forward_x11)| {
                let variables = variables.iter().map(|(name, value)| Variable {
                    name: string(name),
                    value: string(value),
                });
                TerminalOptions {
                    scrollback_lines,
                    environment: BoundedVec::new(variables.collect()).unwrap(),
                    command: command.map(|command| string(&command)),
                    forward_agent,
                    forward_x11,
                    ..options()
                }
            },
        )
}

fn any_connect() -> impl Strategy<Value = Connect> {
    (
        any::<u32>(),
        stream(),
        vec(any_algorithm(), 0..8),
        vec(any_algorithm(), 0..8),
        option::of((1..=u16::MAX, 1..=u8::MAX)),
        1..=u16::MAX,
    )
        .prop_map(
            |(attempt, stream, host_keys, certificates, keep_alive, handshake_seconds)| Connect {
                attempt,
                stream,
                host_keys: BoundedVec::new(host_keys).unwrap(),
                certificates: BoundedVec::new(certificates).unwrap(),
                keep_alive: keep_alive.map(|(every_seconds, missed)| KeepAlive {
                    every_seconds,
                    missed,
                }),
                handshake_seconds,
            },
        )
}

fn any_method() -> impl Strategy<Value = Method> {
    prop_oneof![
        Just(Method::None),
        (any_algorithm(), any_blob())
            .prop_map(|(algorithm, key)| Method::PublicKey { algorithm, key }),
        Just(Method::Password),
        Just(Method::KeyboardInteractive),
    ]
}

fn any_mark() -> impl Strategy<Value = Mark> {
    (any::<u64>(), any::<Option<u32>>()).prop_map(|(size, modified)| Mark { size, modified })
}

fn any_partial() -> impl Strategy<Value = Partial> {
    (
        1..=u64::MAX,
        any::<u64>(),
        any::<Option<(u32, u32)>>(),
        any::<Option<u32>>(),
    )
        .prop_map(|(offset, more, owner, modified)| Partial {
            offset,
            sent: offset.saturating_add(more),
            owner,
            modified,
        })
}

fn any_file_command() -> impl Strategy<Value = FileCommand> {
    let mode = || 0..=0o7777_u32;
    prop_oneof![
        Just(FileCommand::Open),
        (job(), any_path()).prop_map(|(job, path)| FileCommand::List { job, path }),
        job().prop_map(|job| FileCommand::More { job }),
        (job(), any_path(), any::<bool>()).prop_map(|(job, path, follow)| FileCommand::Look {
            job,
            path,
            follow
        }),
        (job(), any_path()).prop_map(|(job, path)| FileCommand::Real { job, path }),
        (job(), any_path(), mode()).prop_map(|(job, path, mode)| FileCommand::MakeFolder {
            job,
            path,
            mode
        }),
        (job(), any_path(), any_path(), any::<bool>()).prop_map(|(job, from, to, replace)| {
            FileCommand::Rename {
                job,
                from,
                to,
                replace,
            }
        }),
        (job(), any_path(), any::<bool>()).prop_map(|(job, path, folder)| FileCommand::Remove {
            job,
            path,
            folder
        }),
        (
            job(),
            any_path(),
            any::<bool>(),
            option::of(mode()),
            any::<Option<u32>>()
        )
            .prop_map(|(job, path, follow, mode, modified)| FileCommand::Set {
                job,
                path,
                follow,
                mode,
                modified,
            }),
        (job(), any_path(), any::<u64>(), option::of(any_mark())).prop_map(
            |(job, path, offset, expected)| FileCommand::Get {
                job,
                path,
                offset,
                expected,
            }
        ),
        (
            job(),
            any_path(),
            option::of(any_partial()),
            mode(),
            any::<Option<u32>>()
        )
            .prop_map(|(job, path, partial, mode, modified)| FileCommand::Put {
                job,
                path,
                partial,
                mode,
                modified,
            }),
        job().prop_map(|job| FileCommand::Stop { job }),
    ]
}

fn any_key_line() -> impl Strategy<Value = AgentKeyLine> {
    (any_blob(), any_plain()).prop_map(|(key, comment)| AgentKeyLine { key, comment })
}

fn any_agent_answer() -> impl Strategy<Value = AgentAnswer> {
    prop_oneof![
        vec(any_key_line(), 0..6)
            .prop_map(|lines| AgentAnswer::Keys(BoundedVec::new(lines).unwrap())),
        any_blob().prop_map(AgentAnswer::Signature),
        Just(AgentAnswer::Done),
        Just(AgentAnswer::Failed),
    ]
}

fn any_sign_in_command() -> impl Strategy<Value = SshCommand> {
    prop_oneof![
        any_connect().prop_map(SshCommand::Connect),
        (any::<u32>(), any::<bool>())
            .prop_map(|(attempt, accepted)| SshCommand::HostKey { attempt, accepted }),
        (any::<u32>(), any::<u32>(), "[a-z]{0,20}", any_method()).prop_map(
            |(attempt, step, user, method)| SshCommand::SignIn {
                attempt,
                step,
                user: string(&user),
                method,
            }
        ),
        (any::<u32>(), any::<u32>(), option::of(any_blob())).prop_map(
            |(attempt, step, signature)| SshCommand::Signed {
                attempt,
                step,
                signature,
            }
        ),
        (
            any::<u32>(),
            any::<u32>(),
            vec(any::<u16>(), 0..=MAX_PROMPTS)
        )
            .prop_map(|(attempt, step, lengths)| SshCommand::Answers {
                attempt,
                step,
                lengths: BoundedVec::new(lengths).unwrap(),
            }),
        any::<u32>().prop_map(|attempt| SshCommand::AskRsaHash { attempt }),
        any_blob().prop_map(|key| SshCommand::ProveHostKey { key }),
        (1..=u8::MAX).prop_map(|seconds| SshCommand::Probe { seconds }),
        Just(SshCommand::Disconnect),
    ]
}

pub fn any_command() -> impl Strategy<Value = SshCommand> {
    let to = prop_oneof![
        (any_host(), any::<u16>()).prop_map(|(host, port)| TunnelTo::Fixed { host, port }),
        Just(TunnelTo::Socks),
    ];
    prop_oneof![
        4 => any_sign_in_command(),
        1 => (terminal(), any_options())
            .prop_map(|(terminal, options)| SshCommand::OpenTerminal { terminal, options }),
        1 => (terminal(), ".{0,40}").prop_map(|(terminal, text)| SshCommand::Terminal {
            terminal,
            command: TerminalCommand::Text(string(&text)),
        }),
        1 => terminal().prop_map(|terminal| SshCommand::SaveOutput { terminal }),
        1 => terminal().prop_map(|terminal| SshCommand::CloseTerminal { terminal }),
        1 => (stream(), any_host(), any::<u16>())
            .prop_map(|(stream, host, port)| SshCommand::OpenWay { stream, host, port }),
        1 => (tunnel(), stream(), any_host(), any::<u16>(), to).prop_map(
            |(tunnel, stream, from, from_port, to)| SshCommand::TunnelConnection {
                tunnel,
                stream,
                from,
                from_port,
                to,
            }
        ),
        1 => (tunnel(), "[a-z0-9.]{0,20}", any::<u16>()).prop_map(|(tunnel, host, port)| {
            SshCommand::OpenRemote {
                tunnel,
                host: string(&host),
                port,
            }
        }),
        1 => tunnel().prop_map(|tunnel| SshCommand::CloseRemote { tunnel }),
        1 => (any::<u32>(), option::of(stream()))
            .prop_map(|(request, stream)| SshCommand::Given { request, stream }),
        1 => (any::<u32>(), any_agent_answer())
            .prop_map(|(request, answer)| SshCommand::AgentAnswer { request, answer }),
        4 => any_file_command().prop_map(SshCommand::Files),
    ]
}

fn any_binding() -> impl Strategy<Value = Binding> {
    (any_blob(), vec(any::<u8>(), SESSION_ID), any_blob()).prop_map(
        |(host_key, session_id, signature)| Binding {
            host_key,
            session_id: bytes(&session_id),
            signature,
        },
    )
}

fn any_agreed() -> impl Strategy<Value = Agreed> {
    (
        any_algorithm(),
        any_algorithm(),
        any_algorithm(),
        prop_oneof![Just(Algorithm::default()), any_algorithm()],
    )
        .prop_map(|(kex, host_key, cipher, mac)| Agreed {
            kex,
            host_key,
            cipher,
            mac,
        })
}

fn any_method_set() -> impl Strategy<Value = MethodSet> {
    (0_u8..1 << 6).prop_map(|bits| MethodSet::try_from(bits).unwrap())
}

fn any_tried() -> impl Strategy<Value = Tried> {
    prop_oneof![
        Just(Tried::SignedIn),
        (any::<bool>(), any_method_set())
            .prop_map(|(partial, left)| Tried::Refused { partial, left }),
        Just(Tried::NoAnswer),
    ]
}

fn any_questions() -> impl Strategy<Value = Questions> {
    let prompt = (any_plain(), any::<bool>()).prop_map(|(text, shown)| Prompt { text, shown });
    (
        any_plain(),
        any_plain(),
        vec(prompt, 0..=MAX_PROMPTS),
        any::<bool>(),
    )
        .prop_map(|(name, text, prompts, more)| Questions {
            name,
            text,
            prompts: BoundedVec::new(prompts).unwrap(),
            more,
        })
}

fn any_lost() -> impl Strategy<Value = Lost> {
    let handshake = prop_oneof![
        Just(HandshakeProblem::NotSsh),
        Just(HandshakeProblem::NoCommonAlgorithm(AlgorithmKind::Cipher)),
        Just(HandshakeProblem::TooSlow),
        Just(HandshakeProblem::HostKeyRefused),
        Just(HandshakeProblem::BadSignature),
    ];
    prop_oneof![
        Just(Lost::Closed),
        Just(Lost::Reset),
        Just(Lost::TimedOut),
        Just(Lost::Silent),
        handshake.prop_map(Lost::Handshake),
        (any::<u32>(), any_plain()).prop_map(|(code, text)| Lost::ByServer { code, text }),
        Just(Lost::Protocol),
    ]
}

fn any_refused() -> impl Strategy<Value = ChannelRefused> {
    prop::sample::select(vec![
        ChannelRefused::Prohibited,
        ChannelRefused::ConnectFailed,
        ChannelRefused::UnknownType,
        ChannelRefused::Shortage,
        ChannelRefused::TooSlow,
        ChannelRefused::NoConnection,
        ChannelRefused::Other,
    ])
}

fn any_failure() -> impl Strategy<Value = FileFailure> {
    prop_oneof![
        Just(FileFailure::NotFound),
        Just(FileFailure::Denied),
        Just(FileFailure::Exists),
        Just(FileFailure::NoSpace),
        Just(FileFailure::NotSupported),
        Just(FileFailure::Changed),
        any::<i32>().prop_map(FileFailure::LocalDisk),
        Just(FileFailure::Timeout),
        Just(FileFailure::Lost),
        (any::<u32>(), any_plain()).prop_map(|(code, text)| FileFailure::Server { code, text }),
        Just(FileFailure::NotAFile),
        any::<u64>().prop_map(|most| FileFailure::TooLarge { most }),
        Just(FileFailure::Busy),
        Just(FileFailure::BadPath),
        Just(FileFailure::Nonsense),
        any_path().prop_map(|at| FileFailure::Displaced { at }),
        (any::<u64>(), 1..=u64::MAX).prop_map(|(one, other)| FileFailure::Short {
            stated: other,
            arrived: one % other,
        }),
    ]
}

pub fn any_entry() -> impl Strategy<Value = RemoteEntry> {
    let kind = prop::sample::select(vec![
        RemoteKind::File,
        RemoteKind::Folder,
        RemoteKind::Link { to: LinkTo::File },
        RemoteKind::Link { to: LinkTo::Folder },
        RemoteKind::Link {
            to: LinkTo::Nothing,
        },
        RemoteKind::Link {
            to: LinkTo::Unknown,
        },
        RemoteKind::Other,
    ]);
    let numbers = any::<[Option<u32>; 4]>();
    (
        any_name(),
        kind,
        any::<Option<u64>>(),
        numbers,
        option::of(any_path()),
    )
        .prop_map(
            |(name, kind, size, [mode, uid, gid, modified], link)| RemoteEntry {
                name,
                kind,
                size,
                mode,
                uid,
                gid,
                modified,
                link,
            },
        )
}

fn any_file_event() -> impl Strategy<Value = FileEvent> {
    let can = any::<[bool; 4]>().prop_map(|[posix_rename, fsync, hardlink, statvfs]| Extensions {
        posix_rename,
        fsync,
        hardlink,
        statvfs,
    });
    let limits = (
        1..=u32::MAX,
        1..=u32::MAX,
        1..=u32::MAX,
        any::<Option<u32>>(),
    )
        .prop_map(|(packet, read, write, handles)| Limits {
            packet,
            read,
            write,
            handles,
        });
    let why = prop_oneof![
        Just(NoSftp::Refused),
        any::<bool>().prop_map(|text| NoSftp::NotSftp { text }),
        any::<u32>().prop_map(|version| NoSftp::TooOld { version }),
        Just(NoSftp::Ended),
        Just(NoSftp::NoAnswer),
    ];
    prop_oneof![
        (any::<u32>(), limits, can, any_path()).prop_map(|(version, limits, can, home)| {
            FileEvent::Ready {
                version,
                limits,
                can,
                home,
            }
        }),
        why.prop_map(|why| FileEvent::Failed { why }),
        (job(), vec(any_entry(), 0..8), any::<bool>()).prop_map(|(job, entries, last)| {
            FileEvent::Page {
                job,
                entries: BoundedVec::new(entries).unwrap(),
                last,
            }
        }),
        (job(), any_entry()).prop_map(|(job, entry)| FileEvent::Found { job, entry }),
        (job(), any_path()).prop_map(|(job, path)| FileEvent::RealPath { job, path }),
        (job(), any::<u64>()).prop_map(|(job, bytes)| FileEvent::Progress { job, bytes }),
        (
            job(),
            any::<u64>(),
            any::<[bool; 2]>(),
            prop::option::of(any_path())
        )
            .prop_map(
                |(job, bytes, [mode_refused, modified_refused], left_behind)| {
                    FileEvent::Done {
                        job,
                        bytes,
                        mode_refused,
                        modified_refused,
                        left_behind,
                    }
                }
            ),
        (
            job(),
            any_failure(),
            any::<u64>(),
            option::of(any_partial())
        )
            .prop_map(|(job, what, bytes, partial)| FileEvent::Trouble {
                job,
                what,
                bytes,
                partial,
            }),
    ]
}

fn any_note() -> impl Strategy<Value = NoteCode> {
    prop_oneof![
        prop::sample::select(vec![
            NoteCode::NoPostQuantum,
            NoteCode::StrictKex,
            NoteCode::KeysExchangedAnew,
            NoteCode::KeepAliveSent,
            NoteCode::KeepAliveAnswered,
            NoteCode::BannerDropped,
            NoteCode::PtyRefused,
            NoteCode::EnvironmentRefused,
            NoteCode::ShellRefused,
            NoteCode::AgentRefused,
            NoteCode::X11Refused,
            NoteCode::ChannelRefusedByUs(ChannelKind::DirectTcpIp),
            NoteCode::ChannelRefusedByUs(ChannelKind::Other),
            NoteCode::ForwardWithoutTunnel,
            NoteCode::LinksNotRead,
            NoteCode::ListingCut,
            NoteCode::MessageTooLong,
            NoteCode::WindowsFull,
        ]),
        any::<u32>().prop_map(NoteCode::SftpVersion),
    ]
}

fn any_agent_ask() -> impl Strategy<Value = AgentAsk> {
    prop_oneof![
        Just(AgentAsk::List),
        (any_blob(), any_bytes(), any::<u32>()).prop_map(|(key, data, flags)| AgentAsk::Sign {
            key,
            data,
            flags
        }),
        (any_binding(), any::<bool>())
            .prop_map(|(binding, forwarding)| AgentAsk::Bind(binding, forwarding)),
        Just(AgentAsk::Closed),
    ]
}

fn any_sign_in_event() -> impl Strategy<Value = SshEvent> {
    let best = prop::sample::select(vec![
        RsaBest::Unknown,
        RsaBest::Sha512,
        RsaBest::Sha256,
        RsaBest::Sha1Only,
    ]);
    let attempt = any::<u32>;
    prop_oneof![
        (attempt(), any_plain())
            .prop_map(|(attempt, version)| SshEvent::Server { attempt, version }),
        (attempt(), any_blob())
            .prop_map(|(attempt, presented)| SshEvent::HostKey { attempt, presented }),
        (attempt(), any_agreed(), any_binding()).prop_map(|(attempt, algorithms, binding)| {
            SshEvent::Secured {
                attempt,
                algorithms,
                binding,
            }
        }),
        (attempt(), any_plain()).prop_map(|(attempt, text)| SshEvent::Banner { attempt, text }),
        (attempt(), any::<u32>(), any_tried()).prop_map(|(attempt, step, outcome)| {
            SshEvent::Tried {
                attempt,
                step,
                outcome,
            }
        }),
        (attempt(), any::<u32>())
            .prop_map(|(attempt, step)| SshEvent::SignatureWanted { attempt, step }),
        (attempt(), any::<u32>(), any_questions()).prop_map(|(attempt, step, questions)| {
            SshEvent::Asked {
                attempt,
                step,
                questions,
            }
        }),
        (attempt(), best).prop_map(|(attempt, best)| SshEvent::RsaHash { attempt, best }),
        (attempt(), any_lost()).prop_map(|(attempt, why)| SshEvent::Lost { attempt, why }),
    ]
}

pub fn any_event() -> impl Strategy<Value = SshEvent> {
    let exit = prop_oneof![
        any::<u32>().prop_map(Exit::Status),
        any_plain().prop_map(Exit::Signal),
        Just(Exit::Unknown),
    ];
    let saved = prop_oneof![any::<u64>().prop_map(Ok), any_failure().prop_map(Err)];
    let wanted = prop_oneof![
        tunnel().prop_map(|tunnel| Wanted::RemoteTarget { tunnel }),
        (any::<bool>(), any::<u16>(), any::<u16>()).prop_map(|(big_endian, major, minor)| {
            Wanted::Display {
                big_endian,
                major,
                minor,
            }
        }),
    ];
    let terminals = prop_oneof![
        terminal().prop_map(|terminal| SshEvent::TerminalOpened { terminal }),
        (terminal(), any_refused())
            .prop_map(|(terminal, why)| SshEvent::TerminalFailed { terminal, why }),
        terminal().prop_map(|terminal| SshEvent::Terminal {
            terminal,
            output: TerminalOutput::Bell,
        }),
        (terminal(), saved)
            .prop_map(|(terminal, result)| SshEvent::OutputSaved { terminal, result }),
        (terminal(), exit).prop_map(|(terminal, exit)| SshEvent::TerminalClosed { terminal, exit }),
    ];
    let tunnels = prop_oneof![
        stream().prop_map(|stream| SshEvent::WayOpen { stream }),
        (stream(), any_refused()).prop_map(|(stream, why)| SshEvent::WayFailed { stream, why }),
        (tunnel(), any_refused()).prop_map(|(tunnel, why)| SshEvent::TunnelFailed { tunnel, why }),
        (tunnel(), any::<bool>()).prop_map(|(tunnel, open)| SshEvent::Remote { tunnel, open }),
        (tunnel(), any::<u16>(), any::<u64>()).prop_map(|(tunnel, connections, bytes)| {
            SshEvent::Traffic {
                tunnel,
                connections,
                bytes,
            }
        }),
        (any::<u32>(), wanted).prop_map(|(request, what)| SshEvent::Wants { request, what }),
        (any::<u32>(), any::<u16>(), any_agent_ask()).prop_map(|(request, channel, ask)| {
            SshEvent::AgentAsked {
                request,
                channel,
                ask,
            }
        }),
    ];
    let others = prop_oneof![
        (0..=MAX_KEYS_LEFT, any_blob())
            .prop_map(|(keys_left, key)| SshEvent::HostKeysOffered { keys_left, key }),
        (any_blob(), option::of(any_blob()))
            .prop_map(|(key, signature)| SshEvent::HostKeyProof { key, signature }),
        any::<u16>().prop_map(|seconds| SshEvent::Quiet { seconds }),
        any_note().prop_map(|code| SshEvent::Note { code }),
    ];
    prop_oneof![
        any_sign_in_event(),
        terminals,
        tunnels,
        others,
        any_file_event().prop_map(SshEvent::Files),
    ]
}
