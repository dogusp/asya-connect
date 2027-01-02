//! Windows, in this order:
//!
//! 1. libraries named without a folder come from the program's folder and System32 only; none comes
//!    from another computer or from a place where a program with few rights could have put it;
//! 2. the process has an access list of its own ([`access_list`]). Other programs of the user can then
//!    not read its memory, write into it, take its handles or make a dump of it. KeePassXC does the same;
//! 3. so has each of its threads ([`thread_list`]), those that run and those to come: who may change a
//!    thread's registers or queue a call to it runs code in the process without ever opening that;
//! 4. no box and no report when it crashes: a report could hold what the memory held.
//!
//! What it does not promise:
//!
//! - what was loaded before `main` (the libraries the program is linked with) was loaded by Windows' usual
//!   rules, which look in the program's folder first;
//! - a handle that another program opened before this, to the process or a thread of it, keeps its rights.
//!   So does one opened to a new thread in the moment between its making and its first step, in which it
//!   puts the list on itself;
//! - extension points are not switched off, as some input methods come that way, so what an input method
//!   does in here is the user's trust in it.
//!
//! That last moment would not be there if the list were the token's default one (`TokenDefaultDacl`),
//! which a new thread gets as it is made. But everything else without a list of its own gets that one
//! too, above all the tokens of the programs started from here. Nobody could open those any more: not the
//! sandbox, which takes the worker's start token from a process that way, and not the started program,
//! which asks its own token who the user is. And the default list itself goes on to each program started
//! from here, a browser too, whose parts then could not open one another's objects.

use super::{HardenError, Missing, step};
use crate::raw;

/// Our programs, which Windows makes no crash reports for.
const PROGRAMS: [&str; 3] = [
    "asya-connect.exe",
    "asya-connect-worker.exe",
    "asya-connect-dialogs.exe",
];

/// `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`: to wait for it, to ask which
/// program it is, and to end it, as the Task Manager does.
const USER: u32 = 0x0010_0000 | 0x1000 | 0x0001;
/// `READ_CONTROL`. Without an entry for the owner rights the owner, who is the user, could always write
/// a new list.
const OWNER: u32 = 0x0002_0000;
/// `PROCESS_ALL_ACCESS` and `THREAD_ALL_ACCESS`: Windows itself, which can take every right anyway.
const SYSTEM: u32 = 0x001f_ffff;
/// `SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION`: to wait for a thread, and to ask whose it is.
const USER_THREAD: u32 = 0x0010_0000 | 0x0800;

/// The process's access list: nobody else, and nothing inherited (`P`). `OW` are the owner's rights
/// (`S-1-3-4`), `SY` is Windows.
fn access_list(user: &str) -> String {
    list(user, USER)
}

/// The same for each of its threads.
fn thread_list(user: &str) -> String {
    list(user, USER_THREAD)
}

fn list(user: &str, rights: u32) -> String {
    format!("D:P(A;;{rights:#x};;;{user})(A;;{OWNER:#x};;;OW)(A;;{SYSTEM:#x};;;SY)")
}

pub(super) fn harden() -> Result<Vec<Missing>, HardenError> {
    raw::search_only_safe_folders()
        .and_then(|()| raw::refuse_foreign_images())
        .map_err(step("keep libraries from unsafe folders out"))?;

    let user = raw::user().map_err(step("find out who the user is"))?;
    raw::set_process_access(&access_list(&user))
        .map_err(step("stop other programs from reading its memory"))?;
    raw::set_threads_access(&thread_list(&user)).map_err(step(
        "stop other programs from changing what its threads do",
    ))?;

    raw::show_no_error_boxes();
    raw::keep_heap_out_of_reports().map_err(step("keep its memory out of crash reports"))?;
    // The flag above already keeps the heap out, so a registry that cannot be written stops nothing.
    Ok(PROGRAMS
        .iter()
        .filter_map(|program| {
            let error = raw::make_no_reports_for(program).err()?;
            Some(Missing(format!(
                "Windows may make crash reports of {program}, without its heap: {error}"
            )))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_gets_more_than_the_document_says() {
        assert_eq!(
            access_list("S-1-5-21-1-2-3-1001"),
            "D:P(A;;0x101001;;;S-1-5-21-1-2-3-1001)(A;;0x20000;;;OW)(A;;0x1fffff;;;SY)"
        );
        // Not reading, writing, starting threads in it, taking handles, or changing the list.
        for right in [
            0x0010,
            0x0020,
            0x0008,
            0x0002,
            0x0040,
            0x0004_0000,
            0x0008_0000,
        ] {
            assert_eq!(USER & right, 0);
            assert_eq!(OWNER & right, 0);
        }
        assert_eq!(
            thread_list("S-1-5-21-1-2-3-1001"),
            "D:P(A;;0x100800;;;S-1-5-21-1-2-3-1001)(A;;0x20000;;;OW)(A;;0x1fffff;;;SY)"
        );
        // Not ending or stopping one, its registers, its token, or changing the list.
        for right in [
            0x0001,
            0x0002,
            0x0008,
            0x0010,
            0x0020,
            0x0080,
            0x0100,
            0x0200,
            0x0004_0000,
            0x0008_0000,
        ] {
            assert_eq!(USER_THREAD & right, 0);
        }
    }

    #[test]
    fn windows_says_who_the_user_is() {
        assert!(raw::user().is_ok_and(|user| user.starts_with("S-1-")));
    }
}
