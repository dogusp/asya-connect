//! A disk that is made up: names in one folder, and what was asked of it.

use std::collections::{BTreeSet, HashSet};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};

use asya_connect_ipc::{EntryKind, FolderName, FolderOp};

use super::*;
use crate::folder::check::Make;
use crate::folder::check::tests::{path, request};

/// What a test sees of a [`FakeDisk`], and changes.
#[derive(Default)]
pub(in crate::folder) struct State {
    /// What was asked, in order.
    pub(in crate::folder) calls: Vec<String>,
    /// The files that are there.
    pub(in crate::folder) files: BTreeSet<String>,
    /// The opened files the worker has, by number.
    pub(in crate::folder) held: HashSet<usize>,
    /// Those this side let go of.
    pub(in crate::folder) let_go: Vec<usize>,
    opened: usize,
    /// How many times something is in use before it is not.
    in_use: usize,
    /// What a folder lists, part by part.
    parts: Vec<Vec<FolderEntry>>,
    /// Set when a folder goes on for ever instead; called at each part.
    endless: Option<Box<dyn FnMut() -> Vec<FolderEntry> + Send>>,
    /// Listings that are open.
    listings: usize,
}

#[derive(Default)]
pub(in crate::folder) struct FakeDisk {
    pub(in crate::folder) state: Arc<Mutex<State>>,
    /// Where it waits before it looks at something, as a slow disk.
    pub(in crate::folder) slow: Option<mpsc::Receiver<()>>,
}

pub(in crate::folder) struct FakeListing {
    parts: VecDeque<Vec<FolderEntry>>,
    state: Arc<Mutex<State>>,
}

impl Drop for FakeListing {
    fn drop(&mut self) {
        self.state.lock().unwrap().listings -= 1;
    }
}

fn shown(entry: &Entry) -> String {
    let names = entry.parent.names.iter().chain([&entry.name]);
    names
        .map(|name| name.as_str())
        .collect::<Vec<_>>()
        .join("/")
}

impl FakeDisk {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn use_it(&self, call: String) -> Result<(), FolderProblem> {
        let mut state = self.state();
        state.calls.push(call);
        if state.in_use > 0 {
            state.in_use -= 1;
            return Err(FolderProblem::InUse);
        }
        Ok(())
    }
}

impl Disk for FakeDisk {
    type File = usize;
    type Listing = FakeListing;

    fn open(&mut self, file: &Entry, how: How) -> Result<Opened<usize>, FolderProblem> {
        let name = shown(file);
        self.use_it(format!("open {name}"))?;
        let mut state = self.state();
        match (how.make, state.files.contains(&name)) {
            (Make::Never, false) => return Err(FolderProblem::NotFound),
            (Make::Always, true) => return Err(FolderProblem::Exists),
            _ => state.files.insert(name),
        };
        let number = state.opened;
        state.opened += 1;
        state.held.insert(number);
        Ok(Opened {
            kept: number,
            handed: tempfile::tempfile().unwrap().into(),
        })
    }

    fn is_held(&self, file: &usize) -> bool {
        self.state().held.contains(file)
    }

    fn let_go(&mut self, file: usize) {
        self.state().let_go.push(file);
    }

    fn list(&self, _: &Place) -> Result<FakeListing, FolderProblem> {
        let mut state = self.state();
        state.calls.push("list".to_owned());
        state.listings += 1;
        Ok(FakeListing {
            parts: state.parts.clone().into(),
            state: Arc::clone(&self.state),
        })
    }

    fn more(&self, listing: &mut FakeListing) -> Result<Option<Vec<FolderEntry>>, FolderProblem> {
        if let Some(next) = &mut self.state().endless {
            return Ok(Some(next()));
        }
        Ok(listing.parts.pop_front())
    }

    fn look(&self, _: &Place) -> Result<EntryInfo, FolderProblem> {
        if let Some(slow) = &self.slow {
            // Ends when the test ends.
            let _ = slow.recv();
        }
        self.state().calls.push("look".to_owned());
        Ok(info())
    }

    fn make_folder(&self, entry: &Entry) -> Result<(), FolderProblem> {
        self.use_it(format!("make {}", shown(entry)))
    }

    fn rename(&self, from: &Entry, to: &Entry, _: bool) -> Result<(), FolderProblem> {
        assert_eq!(self.state().listings, 0, "a listing is in the way");
        self.use_it(format!("rename {} {}", shown(from), shown(to)))
    }

    fn remove(&self, entry: &Entry) -> Result<(), FolderProblem> {
        assert_eq!(self.state().listings, 0, "a listing is in the way");
        self.use_it(format!("remove {}", shown(entry)))
    }
}

fn info() -> EntryInfo {
    EntryInfo {
        kind: EntryKind::File,
        size: 1,
        modified_ms: 0,
        read_only: false,
    }
}

fn entries(numbers: std::ops::Range<usize>) -> Vec<FolderEntry> {
    numbers
        .map(|number| FolderEntry {
            name: FolderName::new(number.to_string()).unwrap(),
            info: info(),
        })
        .collect()
}

fn clerk(read_only: bool) -> (Clerk<FakeDisk>, Arc<Mutex<State>>) {
    let disk = FakeDisk::default();
    let state = Arc::clone(&disk.state);
    let over = Arc::new(AtomicBool::new(false));
    (Clerk::new(disk, vec![Grant { read_only }], over), state)
}

fn make(name: &str) -> FolderRequest {
    let what = FolderOp::Open {
        write: true,
        create: true,
        new: false,
    };
    request(&[name], what)
}

fn result(clerk: &mut Clerk<FakeDisk>, request: &FolderRequest) -> FolderResult {
    let reply = clerk.answer(request);
    assert_eq!(reply.answer.id, request.id);
    assert_eq!(
        reply.file.is_some(),
        reply.answer.result == FolderResult::Opened,
        "a file exactly when one was opened"
    );
    reply.answer.result
}

#[test]
fn what_is_not_allowed_never_reaches_the_disk() {
    let (mut clerk, state) = clerk(true);
    let rename = FolderOp::Rename {
        to: path(&["b"]),
        replace: true,
    };
    for request in [
        make("a"),
        request(&["a"], FolderOp::Remove),
        request(&["a"], FolderOp::MakeFolder),
        request(&["a"], rename),
    ] {
        assert_eq!(
            result(&mut clerk, &request),
            FolderResult::Failed(FolderProblem::ReadOnly)
        );
    }
    assert_eq!(
        result(&mut clerk, &request(&["..", "a"], FolderOp::Look)),
        FolderResult::Failed(FolderProblem::NotAllowed)
    );
    assert!(state.lock().unwrap().calls.is_empty());
}

#[test]
fn a_session_has_64_files_open_and_a_closed_one_makes_room() {
    let (mut clerk, state) = clerk(false);
    for number in 0..MAX_FOLDER_FILES {
        let request = make(&format!("f{number}"));
        assert_eq!(result(&mut clerk, &request), FolderResult::Opened);
    }
    let too_many = FolderResult::Failed(FolderProblem::TooManyOpen);
    assert_eq!(result(&mut clerk, &make("more")), too_many);
    assert!(
        !state.lock().unwrap().files.contains("more"),
        "nothing was made"
    );
    // Everything else goes on.
    assert_eq!(
        result(&mut clerk, &request(&["f0"], FolderOp::Remove)),
        FolderResult::Done
    );
    // The worker closes one.
    state.lock().unwrap().held.remove(&7);
    assert_eq!(result(&mut clerk, &make("more")), FolderResult::Opened);
    assert_eq!(state.lock().unwrap().let_go, [7]);
    assert_eq!(result(&mut clerk, &make("again")), too_many);
}

#[test]
fn a_file_that_was_not_opened_takes_no_place() {
    let (mut clerk, _state) = clerk(false);
    let what = FolderOp::Open {
        write: false,
        create: false,
        new: false,
    };
    for _ in 0..=MAX_FOLDER_FILES {
        assert_eq!(
            result(&mut clerk, &request(&["missing"], what.clone())),
            FolderResult::Failed(FolderProblem::NotFound)
        );
    }
    assert!(clerk.is_idle());
}

fn listed(clerk: &mut Clerk<FakeDisk>, after: u32) -> (Vec<String>, bool) {
    match result(clerk, &request(&["sub"], FolderOp::List { after })) {
        FolderResult::Listed { entries, more } => {
            let names = entries.iter().map(|entry| entry.name.to_string());
            (names.collect(), more)
        }
        other => panic!("{other:?}"),
    }
}

fn numbers(range: std::ops::Range<usize>) -> Vec<String> {
    range.map(|number| number.to_string()).collect()
}

#[test]
fn a_listing_goes_on_where_it_ended() {
    let (mut clerk, state) = clerk(false);
    // Parts of any size, an empty one too.
    state.lock().unwrap().parts = vec![
        entries(0..50),
        Vec::new(),
        entries(50..51),
        entries(51..130),
    ];
    assert_eq!(listed(&mut clerk, 0), (numbers(0..60), true));
    assert_eq!(listed(&mut clerk, 60), (numbers(60..120), true));
    assert_eq!(listed(&mut clerk, 120), (numbers(120..130), false));
    assert_eq!(state.lock().unwrap().calls, ["list"], "read once");
    assert_eq!(state.lock().unwrap().listings, 0);
    // From anywhere else, and after a pause, it begins anew.
    assert_eq!(listed(&mut clerk, 65), (numbers(65..125), true));
    clerk.rest();
    assert_eq!(state.lock().unwrap().listings, 0);
    assert_eq!(listed(&mut clerk, 125), (numbers(125..130), false));
    assert_eq!(listed(&mut clerk, u32::MAX), (Vec::new(), false));
}

#[test]
fn a_full_last_part_says_that_nothing_follows() {
    let (mut clerk, state) = clerk(false);
    state.lock().unwrap().parts = vec![entries(0..MAX_FOLDER_ENTRIES)];
    assert_eq!(listed(&mut clerk, 0), (numbers(0..60), false));
    state.lock().unwrap().parts.clear();
    assert_eq!(listed(&mut clerk, 0), (Vec::new(), false));
}

#[test]
fn only_a_few_listings_are_kept_and_none_in_the_way_of_a_rename() {
    let (mut clerk, state) = clerk(false);
    state.lock().unwrap().parts = vec![entries(0..100)];
    for number in 0..2 * MAX_LISTINGS {
        let name = format!("folder {number}");
        let list = request(&[&name], FolderOp::List { after: 0 });
        assert!(matches!(
            result(&mut clerk, &list),
            FolderResult::Listed { more: true, .. }
        ));
    }
    assert_eq!(state.lock().unwrap().listings, MAX_LISTINGS);
    // The fake disk fails if one is still open.
    let what = FolderOp::Rename {
        to: path(&["b"]),
        replace: false,
    };
    assert_eq!(
        result(&mut clerk, &request(&["a"], what)),
        FolderResult::Done
    );
    listed(&mut clerk, 0);
    assert_eq!(
        result(&mut clerk, &request(&["a"], FolderOp::Remove)),
        FolderResult::Done
    );
}

#[test]
fn what_is_in_use_for_a_moment_is_tried_again() {
    let (mut clerk, state) = clerk(false);
    state.lock().unwrap().in_use = 2;
    let remove = request(&["a"], FolderOp::Remove);
    assert_eq!(result(&mut clerk, &remove), FolderResult::Done);
    assert_eq!(state.lock().unwrap().calls.len(), 3);
    state.lock().unwrap().in_use = usize::MAX;
    assert_eq!(
        result(&mut clerk, &remove),
        FolderResult::Failed(FolderProblem::InUse)
    );
    assert_eq!(state.lock().unwrap().calls.len(), 3 + TRIES as usize);
}

#[test]
fn every_file_is_let_go_of_at_the_end() {
    let (mut clerk, state) = clerk(false);
    for name in ["a", "b", "c"] {
        assert_eq!(result(&mut clerk, &make(name)), FolderResult::Opened);
    }
    // The worker died, and one of its files is still held: by what, nobody knows.
    state.lock().unwrap().held = HashSet::from([1]);
    clerk.end(Duration::from_millis(1));
    let mut let_go = state.lock().unwrap().let_go.clone();
    let_go.sort_unstable();
    assert_eq!(let_go, [0, 1, 2]);
}

#[test]
fn a_folder_without_an_end_is_given_up() {
    for part in [0, 1000] {
        let (mut clerk, state) = clerk(false);
        // The names do not matter here.
        state.lock().unwrap().endless = Some(Box::new(move || entries(0..part)));
        let skip = FolderOp::List { after: u32::MAX };
        assert_eq!(
            result(&mut clerk, &request(&["sub"], skip)),
            FolderResult::Failed(FolderProblem::Other)
        );
        assert_eq!(state.lock().unwrap().listings, 0, "nothing of it is kept");
    }
}

#[test]
fn a_listing_ends_with_its_session() {
    let (mut clerk, state) = clerk(false);
    let over = Arc::clone(&clerk.over);
    let parts = Arc::new(Mutex::new(0));
    let count = Arc::clone(&parts);
    state.lock().unwrap().endless = Some(Box::new(move || {
        *count.lock().unwrap() += 1;
        over.store(true, Ordering::Release);
        Vec::new()
    }));
    assert_eq!(
        result(&mut clerk, &request(&["sub"], FolderOp::List { after: 0 })),
        FolderResult::Failed(FolderProblem::Other)
    );
    assert_eq!(*parts.lock().unwrap(), 1);
}
