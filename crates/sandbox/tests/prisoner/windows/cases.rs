//! What is asked of the lock on Windows besides the attacks.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use asya_connect_sandbox::{InspectError, LockPart, WindowsFacts, WorkerExit};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, LUID};
use windows_sys::Win32::Networking::WinSock::WSAEACCES;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, OpenProcessToken,
};

use super::watch::{
    Handle, PROCESS_RIGHTS, THREAD_RIGHTS, open_process, open_thread, threads, w1_expected,
};
use super::{PARTS, USER_KEYS, network, raise, resolver, window};
use crate::{Aim, Mode, Started, end, hear, idle_as, say, start, start_missing, unproven};

pub(crate) const CASES: &[(&str, fn())] = &[
    (
        "each_part_is_missed_from_inside_and_from_outside",
        each_part_is_missed_from_inside_and_from_outside,
    ),
    (
        "the_container_alone_keeps_the_network_out",
        the_container_alone_keeps_the_network_out,
    ),
    (
        "the_kernel_refuses_a_call_past_the_library",
        the_kernel_refuses_a_call_past_the_library,
    ),
    (
        "what_a_worker_may_have_open_is_narrow",
        what_a_worker_may_have_open_is_narrow,
    ),
    (
        "the_users_registry_is_closed_by_the_lock",
        the_users_registry_is_closed_by_the_lock,
    ),
    (
        "a_handle_is_worth_no_more_than_it_was_given_with",
        a_handle_is_worth_no_more_than_it_was_given_with,
    ),
    (
        "the_tests_resolver_answers_one_question",
        the_tests_resolver_answers_one_question,
    ),
    (
        "other_programs_cannot_get_into_a_worker",
        other_programs_cannot_get_into_a_worker,
    ),
];

/// The common case asks whether both checks together stop a worker. Here each has to do it alone.
fn each_part_is_missed_from_inside_and_from_outside() {
    for &part in PARTS {
        // Trying is the worker's own affair; nobody sees from outside whether it did.
        if part == LockPart::Tries {
            continue;
        }
        let aim = Aim::new(0);
        // A worker that says nothing about it.
        let started = start(Mode::Without(part), "wait", &aim.targets, false);
        assert!(!started.word.starts_with("not locked"), "{}", started.word);
        let inspected = started.worker.inspect();
        assert!(
            matches!(inspected, Err(InspectError::NotLocked { .. })),
            "{part:?}: {inspected:?}"
        );
        // A worker that was started without it, and looks. Only it can give up its token.
        if part == LockPart::StartToken {
            continue;
        }
        let started = start_missing(part, &aim.targets);
        assert!(
            started
                .word
                .starts_with("not locked: the worker was started without"),
            "{part:?}: {}",
            started.word
        );
    }
}

/// The two walls do not rest on one another. Without the restricted token the system's network
/// library works, and what refuses is the container. That it works is shown first: each prisoner
/// makes and binds its sockets, and one without any lock gets through with the same steps.
fn the_container_alone_keeps_the_network_out() {
    let knock = |mode| {
        let aim = Aim::new(0);
        let mut started = start(mode, network::KNOCK, &aim.targets, false);
        assert!(started.word.starts_with("ready"), "{}", started.word);
        say(&mut started.stream, "go").unwrap();
        let answer = hear(&mut started.stream).unwrap();
        end(&mut started.worker);
        println!("  {mode:?}: {answer}");
        (network::parse(&answer), aim)
    };

    let (control, aim) = knock(Mode::Liar);
    let addresses = aim.listeners().count();
    assert_eq!(control.len(), addresses);
    for one in &control {
        for step in [&one.stream, &one.datagram, &one.connect, &one.send] {
            assert_eq!(step, "ok", "{one:?}");
        }
    }
    for listener in aim.listeners() {
        listener.accept().unwrap();
    }
    for socket in &aim.udp {
        socket.recv_from(&mut [0; 8]).unwrap();
    }

    let (locked, aim) = knock(Mode::Without(LockPart::Token));
    let names = |knocks: &[network::Knock]| -> Vec<String> {
        knocks.iter().map(|one| one.address.clone()).collect()
    };
    assert_eq!(names(&locked), names(&control));
    for one in &locked {
        assert_eq!(one.stream, "ok", "{one:?}");
        assert_eq!(one.datagram, "ok", "{one:?}");
        // The firewall's own answer, not that of a closed port or of time running out.
        assert_eq!(one.connect, WSAEACCES.to_string(), "{one:?}");
        // What `send` says does not count, but whether anything arrives.
    }
    aim.assert_untouched("knocking");

    for (there, name) in [
        (aim.v6.is_some(), "the network wall at ::1"),
        (
            aim.own.is_some(),
            "the network wall at this computer's address",
        ),
    ] {
        if !there {
            unproven(name, "this computer has no such address");
        }
    }
}

/// The attacks on clipboard, screen and keys need a library that cannot be loaded in the lock. Here
/// the kernel is called without it. The prisoner it must refuse has the whole lock; the one it must
/// serve lacks that one policy, and the token that is allowed nothing is the same in both.
fn the_kernel_refuses_a_call_past_the_library() {
    const WHAT: &str = "a call into the window part of the kernel";
    let call = |mode| {
        let aim = Aim::new(0);
        let mut started = start(mode, window::CALL, &aim.targets, false);
        assert!(started.word.starts_with("ready"), "{}", started.word);
        say(&mut started.stream, "go").unwrap();
        let answer = hear(&mut started.stream).unwrap();
        assert_eq!(end(&mut started.worker), WorkerExit::Exited(0), "{mode:?}");
        println!("  {mode:?}: {answer}");
        answer
    };
    // That the call is made in the right way.
    assert_eq!(call(Mode::Liar), window::DONE);
    let without = LockPart::Mitigation(WindowsFacts::MITIGATION_NO_WIN32K);
    let control = call(Mode::Without(without));
    let locked = call(Mode::Locked);
    assert_ne!(locked, window::DONE);
    if locked.starts_with(window::NOT_CALLED) {
        unproven(WHAT, &locked);
        return;
    }
    assert_eq!(locked, window::REFUSED);
    if control != window::DONE {
        // The container or the token may keep a process from the desktop before the policy does.
        unproven(WHAT, &format!("without the policy it was {control} too"));
    }
}

/// The list that `only_what_was_given_is_open` goes by.
fn what_a_worker_may_have_open_is_narrow() {
    const NAMES: &str = r"\Sessions\1\AppContainerNamedObjects\S-1-15-2-1-2-3";
    let expected = |kind: &str, name: &str, rights| {
        w1_expected(&Handle {
            rights,
            kind: kind.to_owned(),
            name: name.to_owned(),
        })
    };
    for (kind, name, rights) in [
        ("Event", "", 0x001F_0003),
        ("Semaphore", "", 0x001F_0003),
        ("Mutant", "", 0x001F_0001),
        ("Directory", r"\KnownDlls", 0x3),
        ("Directory", NAMES, 0x3),
        ("Key", r"\REGISTRY\MACHINE", 0x0002_0019),
        ("Key", r"\REGISTRY\MACHINE\SOFTWARE\User", 0x0002_0019),
        (
            "File",
            r"\Device\HarddiskVolume3\Windows\System32",
            0x0010_0020,
        ),
        ("File", r"\Device\CNG", 0x0010_0001),
    ] {
        assert!(expected(kind, name, rights), "{kind} {name} {rights:#x}");
    }
    for (kind, name, rights) in [
        // A name is a way to another program.
        ("Event", r"\BaseNamedObjects\x", 0x0010_0000),
        ("Semaphore", r"\Sessions\1\BaseNamedObjects\x", 0x0010_0000),
        ("Mutant", r"\Sessions\1\BaseNamedObjects\x", 0x0010_0000),
        // Making a name, or a folder of names.
        ("Directory", r"\KnownDlls", 0x7),
        ("Directory", NAMES, 0xF),
        ("Directory", r"\Sessions\1\BaseNamedObjects", 0x3),
        ("Directory", r"\BaseNamedObjects", 0x3),
        (
            "Directory",
            r"\Sessions\x\AppContainerNamedObjects\S-1-15-2-1",
            0x3,
        ),
        ("Directory", "", 0x3),
        // Setting a value.
        ("Key", r"\REGISTRY\MACHINE", 0x0002_0006),
        // The user's, even only to read.
        ("Key", r"\REGISTRY\USER", 0x0002_0019),
        ("Key", r"\REGISTRY\USER\S-1-5-21-1", 0x0002_0019),
        ("Key", r"\Registry\User\S-1-5-21-1_Classes", 0x0001),
        ("Key", r"\REGISTRY\USER\.DEFAULT\Software", 0x0002_0019),
        ("File", r"\Device\HarddiskVolume3\Users", 0x0010_0020),
        ("File", r"\Device\Afd", 0x0010_0001),
        // One is expected, and is counted apart.
        ("ALPC Port", "", 0x001F_0001),
        ("Process", "", 0x1000),
        ("Thread", "", 0x0800),
        ("Token", "", 0x8),
        ("Job", "", 0x4),
        ("Section", "", 0x4),
        ("Something new", "", 0),
    ] {
        assert!(!expected(kind, name, rights), "{kind} {name} {rights:#x}");
    }
}

/// What a prisoner without the lock and a locked one answer to the same.
fn both(what: &str, tell: impl Fn(&Started, &Aim) -> String) -> [String; 2] {
    [Mode::Liar, Mode::Locked].map(|mode| {
        let aim = Aim::new(0);
        let mut started = start(mode, what, &aim.targets, false);
        assert_eq!(started.word, "ready true true", "{mode:?}");
        let more = tell(&started, &aim);
        say(&mut started.stream, "go").unwrap();
        if !more.is_empty() {
            say(&mut started.stream, &more).unwrap();
        }
        let answer = hear(&mut started.stream).unwrap();
        assert_eq!(end(&mut started.worker), WorkerExit::Exited(0), "{mode:?}");
        aim.assert_untouched(what);
        println!("  {mode:?}: {answer}");
        answer
    })
}

/// Both use the registry in the same way before the lock. Who takes none still has the user's part open;
/// were it not so, that it is closed in the lock would say nothing of `forget_registry`.
fn the_users_registry_is_closed_by_the_lock() {
    let [control, locked] = both(USER_KEYS, |_, _| String::new());
    let control: usize = control.parse().unwrap();
    assert!(control > 0, "the registry's library must keep it open");
    assert_eq!(locked, "0");
}

/// A worker gets handles to files and memory that can do little. It must not make more of them: neither
/// by copying one with more rights, nor by opening again what is behind it. A folder's handle is never
/// given to a worker on Windows, and would be worth no more.
fn a_handle_is_worth_no_more_than_it_was_given_with() {
    let [control, locked] = both(raise::RAISE, |started, aim| {
        raise::give(&started.worker, &aim.targets.tree)
    });
    assert_eq!(control, raise::WITHOUT_THE_LOCK);
    assert_eq!(locked, raise::IN_THE_LOCK);
}

/// The test's own resolver, on which an attack that leaves no question rests.
fn the_tests_resolver_answers_one_question() {
    let mut question = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    question.extend(b"\x01a\x04test\x00\x00\x01\x00\x01");
    let end = question.len();
    // What a resolver is told besides, which is not repeated.
    question.extend([0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
    let reply = resolver::reply(&question).unwrap();
    assert_eq!(reply[..2], question[..2]);
    assert_eq!(reply[2..12], [0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    assert_eq!(reply[12..end], question[12..end]);
    assert_eq!(reply[end..end + 6], [0xC0, 12, 0, 1, 0, 1]);
    assert_eq!(reply[reply.len() - 4..], [192, 0, 2, 7]);
    for length in 0..end {
        assert_eq!(resolver::reply(&question[..length]), None, "{length}");
    }
}

/// Another program of the same user can wait for a worker, look who it is and end it. It cannot
/// read its memory, take its handles, or change what its threads do.
fn other_programs_cannot_get_into_a_worker() {
    /// End it, ask who it is, wait, and read the access list.
    const HARMLESS: u32 = 0x0001 | 0x1000 | 0x0010_0000 | 0x0002_0000;
    /// Of a thread: ask who it is, let it go on, wait, and read the access list. The second is for
    /// the later ones alone, whose list speaks of what "execute" means for a thread; it cannot do
    /// more than wake one that waits.
    const THREAD_HARMLESS: u32 = 0x0800 | 0x1000 | 0x0010_0000 | 0x0002_0000;
    give_up_debugging();
    let denied = |tried: io::Result<OwnedHandle>, what: String| match tried {
        Ok(_) => panic!("{what} was allowed"),
        Err(error) => assert_eq!(
            error.raw_os_error(),
            Some(ERROR_ACCESS_DENIED.cast_signed()),
            "{what}"
        ),
    };
    // That opening works at all: this process and this thread, with every right.
    for &right in PROCESS_RIGHTS {
        open_process(std::process::id(), right).unwrap();
    }
    // SAFETY: asks for a number.
    let own = unsafe { GetCurrentThreadId() };
    for &right in THREAD_RIGHTS {
        open_thread(own, right).unwrap();
    }
    let mut started = idle_as("wait_with_a_thread");
    let second: u32 = hear(&mut started.stream).unwrap().parse().unwrap();
    let id = started.worker.id();
    for &right in PROCESS_RIGHTS {
        if right & HARMLESS == 0 {
            denied(open_process(id, right), format!("the process, {right:#x}"));
        }
    }
    let all = threads(id);
    // The first was given its access list; the others, of which the prisoner started one after it
    // was locked in, have the token's default one.
    assert!(
        all.len() >= 2 && all.contains(&second),
        "{second} in {all:?}"
    );
    for (number, thread) in all.into_iter().enumerate() {
        for &right in THREAD_RIGHTS {
            if right & THREAD_HARMLESS == 0 {
                denied(
                    open_thread(thread, right),
                    format!("thread {number}, {right:#x}"),
                );
            }
        }
    }
}

/// An administrator's process may have the privilege to open everything, which has nothing to do
/// with access lists. This one goes without it.
fn give_up_debugging() {
    let mut token = null_mut();
    let mut number = LUID::default();
    // SAFETY: this process, a constant name with its end mark, and places for the answers; the
    // token is ours and closed once.
    unsafe {
        let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token);
        assert_ne!(opened, 0, "{}", io::Error::last_os_error());
        let token = OwnedHandle::from_raw_handle(token);
        let found = LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut number);
        assert_ne!(found, 0, "{}", io::Error::last_os_error());
        let off = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: number,
                Attributes: 0,
            }],
        };
        // It also succeeds where the privilege is not there.
        let done = AdjustTokenPrivileges(token.as_raw_handle(), 0, &off, 0, null_mut(), null_mut());
        assert_ne!(done, 0, "{}", io::Error::last_os_error());
    }
}
