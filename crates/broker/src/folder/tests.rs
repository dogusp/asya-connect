use std::sync::mpsc::channel;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use asya_connect_ipc::FolderOp;
use tokio::sync::mpsc::unbounded_channel;

use super::check::Grant;
use super::check::tests::request;
use super::clerk::tests::{FakeDisk, State};
use super::clerk::{Clerk, serve};
use super::*;

/// Long enough for anything that is not stuck.
const PATIENCE: Duration = Duration::from_secs(20);

/// A session on a disk that is made up, and its thread.
fn session(disk: FakeDisk) -> (SessionFolders, std::thread::JoinHandle<()>) {
    let (questions, asked) = channel();
    let (reply, replies) = unbounded_channel();
    let over = Arc::new(AtomicBool::new(false));
    let is_over = Arc::clone(&over);
    let thread = std::thread::spawn(move || {
        let clerk = Clerk::new(disk, vec![Grant { read_only: false }]);
        serve(clerk, &asked, &reply, &is_over);
    });
    let folders = SessionFolders {
        line: Some((questions, replies)),
        waiting: VecDeque::new(),
        over,
    };
    (folders, thread)
}

fn numbered(id: u32, name: &str, what: FolderOp) -> FolderRequest {
    FolderRequest {
        id,
        ..request(&[name], what)
    }
}

fn open(id: u32, name: &str) -> FolderRequest {
    let what = FolderOp::Open {
        write: true,
        create: true,
        new: false,
    };
    numbered(id, name, what)
}

async fn next(folders: &mut SessionFolders) -> FolderReply {
    tokio::time::timeout(PATIENCE, folders.next())
        .await
        .unwrap()
}

/// Waits until `is_so` is true of a fake disk.
async fn until(state: &Mutex<State>, is_so: impl Fn(&State) -> bool) {
    let wait = async {
        while !is_so(&state.lock().unwrap_or_else(PoisonError::into_inner)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(PATIENCE, wait).await.unwrap();
}

#[tokio::test]
async fn answers_come_in_the_order_of_the_requests() {
    let (mut folders, _thread) = session(FakeDisk::default());
    folders.ask(open(9, "a")).unwrap();
    folders.ask(numbered(3, "..", FolderOp::Look)).unwrap();
    folders.ask(numbered(7, "a", FolderOp::Look)).unwrap();
    let reply = next(&mut folders).await;
    assert_eq!(reply.answer.id, 9);
    assert!(reply.file.is_some());
    let reply = next(&mut folders).await;
    assert_eq!(
        reply.answer,
        FolderAnswer {
            id: 3,
            result: FolderResult::Failed(FolderProblem::NotAllowed)
        }
    );
    assert!(reply.file.is_none());
    assert_eq!(next(&mut folders).await.answer.id, 7);
}

#[tokio::test]
async fn a_slow_disk_holds_up_its_own_session_only() {
    let (go, slow) = channel();
    let (mut stuck, _thread) = session(FakeDisk {
        slow: Some(slow),
        ..FakeDisk::default()
    });
    let (mut other, _thread) = session(FakeDisk::default());
    stuck.ask(numbered(1, "a", FolderOp::Look)).unwrap();
    // The test's runtime has one thread: if anything here waited for the disk, this would not end.
    other.ask(numbered(2, "a", FolderOp::Look)).unwrap();
    assert_eq!(next(&mut other).await.answer.id, 2);
    // Given up in between, no answer is lost.
    let short = Duration::from_millis(20);
    assert!(tokio::time::timeout(short, stuck.next()).await.is_err());
    go.send(()).unwrap();
    assert_eq!(next(&mut stuck).await.answer.id, 1);
}

#[tokio::test]
async fn only_32_requests_wait() {
    let (_go, slow) = channel();
    let (mut folders, _thread) = session(FakeDisk {
        slow: Some(slow),
        ..FakeDisk::default()
    });
    for id in 0..32 {
        folders.ask(numbered(id, "a", FolderOp::Look)).unwrap();
    }
    let request = numbered(32, "a", FolderOp::Look);
    assert_eq!(folders.ask(request), Err(TooManyRequests));
}

#[tokio::test]
async fn what_waits_when_the_session_ends_is_not_done() {
    let (go, slow) = channel();
    let disk = FakeDisk {
        slow: Some(slow),
        ..FakeDisk::default()
    };
    let state = Arc::clone(&disk.state);
    let (mut folders, thread) = session(disk);
    folders.ask(open(1, "a")).unwrap();
    assert!(next(&mut folders).await.file.is_some());
    folders.ask(numbered(2, "a", FolderOp::Look)).unwrap();
    folders.ask(numbered(3, "a", FolderOp::Remove)).unwrap();
    // The worker died with its file open, which the system then closes.
    state.lock().unwrap().held.clear();
    drop(folders);
    go.send(()).unwrap();
    tokio::task::spawn_blocking(|| thread.join().unwrap())
        .await
        .unwrap();
    let state = state.lock().unwrap();
    assert!(!state.calls.iter().any(|call| call.starts_with("remove")));
    assert_eq!(state.let_go, [0], "its file was let go of");
}

#[tokio::test]
async fn a_closed_file_is_noticed_without_another_request() {
    let disk = FakeDisk::default();
    let state = Arc::clone(&disk.state);
    let (mut folders, _thread) = session(disk);
    folders.ask(open(1, "a")).unwrap();
    assert!(next(&mut folders).await.file.is_some());
    state.lock().unwrap().held.clear();
    until(&state, |state| state.let_go == [0]).await;
}

#[tokio::test]
async fn without_a_thread_every_request_is_answered() {
    let (questions, asked) = channel();
    let (reply, replies) = unbounded_channel();
    let mut folders = SessionFolders {
        line: Some((questions, replies)),
        waiting: VecDeque::new(),
        over: Arc::default(),
    };
    folders.ask(numbered(1, "a", FolderOp::Look)).unwrap();
    // It ended, for whatever reason.
    drop((asked, reply));
    folders.ask(numbered(2, "a", FolderOp::Look)).unwrap();
    for id in [1, 2] {
        let answer = next(&mut folders).await.answer;
        assert_eq!(answer.id, id);
        assert_eq!(answer.result, FolderResult::Failed(FolderProblem::Other));
    }
}

#[tokio::test]
async fn without_folders_nothing_is_answered_and_nothing_hangs() {
    let mut folders = SessionFolders::open(Vec::new()).await.unwrap();
    let short = Duration::from_millis(20);
    assert!(tokio::time::timeout(short, folders.next()).await.is_err());
    folders.ask(numbered(4, "a", FolderOp::Look)).unwrap();
    assert_eq!(next(&mut folders).await.answer.id, 4);
}

#[cfg(unix)]
#[tokio::test]
async fn on_linux_and_macos_the_lock_gives_the_folder() {
    // Not even looked at.
    let shared = SharedFolder {
        path: PathBuf::from("/this folder is not there"),
        read_only: true,
    };
    let folders = SessionFolders::open(vec![shared]).await.unwrap();
    assert!(folders.line.is_none());
}
