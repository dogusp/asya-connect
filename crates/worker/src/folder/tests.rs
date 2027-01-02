//! What is the same on every system, and the questions to the main process, which only Windows asks:
//! their code is the same everywhere.

use asya_connect_ipc::{BoundedVec, EntryKind, FolderName};

use super::*;

/// The Windows side, which has nothing of Windows in it.
#[path = "windows.rs"]
mod asking;

pub(super) fn path(names: &[&str]) -> FolderPath {
    let names = names
        .iter()
        .map(|name| FolderName::new(*name).unwrap())
        .collect();
    FolderPath::new(names).unwrap()
}

fn requests() -> (Asker, Requests) {
    let (asker, asked) = mpsc::channel(1);
    let requests = Requests {
        asked: Some(asked),
        next: 0,
        waiting: HashMap::new(),
    };
    (Asker(asker), requests)
}

const INFO: EntryInfo = EntryInfo {
    kind: EntryKind::File,
    size: 5,
    modified_ms: 1,
    read_only: false,
};

fn answer(id: u32, result: FolderResult) -> FolderAnswer {
    FolderAnswer { id, result }
}

#[test]
fn a_name_that_leads_elsewhere_is_refused_anywhere_in_a_path() {
    for name in ["", ".", "..", "a/b", "/etc", "../a", "a\0b"] {
        for names in [
            vec![name],
            vec![name, "file"],
            vec!["folder", name],
            vec!["folder", name, "file"],
        ] {
            assert_eq!(check_names(&path(&names)), Err(FolderProblem::NotAllowed));
        }
    }
    for name in ["file", ".hidden", "a b", "...", "日本語", "a\\b"] {
        assert_eq!(check_names(&path(&[name])), Ok(()));
    }
    // The folder itself.
    assert_eq!(check_names(&path(&[])), Ok(()));
    assert_eq!(
        check(&path(&[]), FolderProblem::IsAFolder),
        Err(FolderProblem::IsAFolder)
    );
}

#[test]
fn making_a_file_is_a_change() {
    assert!(!How::READ.changes());
    assert!(How::NEW.changes());
    for how in [
        How {
            create: true,
            ..How::READ
        },
        How {
            new: true,
            ..How::READ
        },
        How {
            write: true,
            ..How::READ
        },
    ] {
        assert!(how.changes());
    }
}

/// Two are asked at once and answered the other way round.
#[tokio::test]
async fn each_answer_finds_its_question() {
    let (asker, mut requests) = requests();
    let folders = asking::folders(2, asking::receive(&[]).unwrap(), &asker);
    let (one, two) = (path(&["one"]), path(&["two"]));
    let main = async {
        let first = requests.next().await;
        let second = requests.next().await;
        assert_ne!(first.id, second.id);
        for request in [second, first] {
            let result = if request.folder == 0 {
                FolderResult::Looked(INFO)
            } else {
                FolderResult::Failed(FolderProblem::NotFound)
            };
            requests.answered(answer(request.id, result), None).unwrap();
        }
    };
    let (looked, failed, ()) = tokio::join!(folders[0].look(&one), folders[1].look(&two), main);
    assert_eq!(looked, Ok(INFO));
    assert_eq!(failed, Err(FolderError::Problem(FolderProblem::NotFound)));
}

#[tokio::test]
async fn an_answer_nobody_waits_for_is_told() {
    let (_asker, mut requests) = requests();
    assert_eq!(
        requests.answered(answer(0, FolderResult::Done), None),
        Err(NotAsked)
    );
}

#[tokio::test]
async fn an_answer_of_another_kind_is_an_error() {
    let (asker, mut requests) = requests();
    let folder = asking::folders(1, Vec::new(), &asker).remove(0);
    let file = path(&["file"]);
    let (result, ()) = tokio::join!(folder.look(&file), async {
        let id = requests.next().await.id;
        requests
            .answered(answer(id, FolderResult::Done), None)
            .unwrap();
    });
    assert_eq!(result, Err(FolderError::WrongAnswer));
    // Opened, and nothing came with it.
    let (result, ()) = tokio::join!(folder.open(&file, How::READ), async {
        let id = requests.next().await.id;
        requests
            .answered(answer(id, FolderResult::Opened), None)
            .unwrap();
    });
    assert_eq!(result.err(), Some(FolderError::WrongAnswer));
}

#[tokio::test]
async fn a_listing_is_put_together_from_its_pieces() {
    let (asker, mut requests) = requests();
    let folder = asking::folders(1, Vec::new(), &asker).remove(0);
    let listed = |names: &[&str], more| FolderResult::Listed {
        entries: BoundedVec::new(
            names
                .iter()
                .map(|name| FolderEntry {
                    name: FolderName::new(*name).unwrap(),
                    info: INFO,
                })
                .collect(),
        )
        .unwrap(),
        more,
    };
    let here = path(&[]);
    let (all, ()) = tokio::join!(folder.list(&here), async {
        for (after, result) in [(0, listed(&["a", "b"], true)), (2, listed(&["c"], false))] {
            let request = requests.next().await;
            assert_eq!(request.what, FolderOp::List { after });
            requests.answered(answer(request.id, result), None).unwrap();
        }
    });
    let all = all.unwrap();
    let names: Vec<_> = all.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c"]);

    // A piece with nothing in it that promises more would be asked for without end.
    let (all, ()) = tokio::join!(folder.list(&here), async {
        let id = requests.next().await.id;
        requests
            .answered(answer(id, listed(&[], true)), None)
            .unwrap();
    });
    assert_eq!(all, Err(FolderError::Problem(FolderProblem::Other)));
}

/// The main process ends a session that asks for more than may wait.
#[tokio::test]
async fn no_more_are_sent_than_may_wait() {
    let (asker, mut requests) = requests();
    for _ in 0..=MAX_FOLDER_REQUESTS {
        let asker = asker.clone();
        tokio::spawn(async move { asker.ask(0, &path(&["file"]), FolderOp::Look).await });
    }
    let mut first = None;
    for _ in 0..MAX_FOLDER_REQUESTS {
        let id = requests.next().await.id;
        first.get_or_insert(id);
    }
    let soon = std::time::Duration::from_millis(50);
    assert!(tokio::time::timeout(soon, requests.next()).await.is_err());
    requests
        .answered(answer(first.unwrap(), FolderResult::Done), None)
        .unwrap();
    requests.next().await;
}

#[tokio::test]
async fn two_paths_that_do_not_fit_a_message_are_refused_alone() {
    let (asker, _requests) = requests();
    let folder = asking::folders(1, Vec::new(), &asker).remove(0);
    let long = "n".repeat(asya_connect_ipc::MAX_FOLDER_NAME_BYTES);
    let long = path(&vec![long.as_str(); asya_connect_ipc::MAX_FOLDER_DEPTH]);
    assert_eq!(
        folder.rename(&long, &long, false).await,
        Err(FolderError::Problem(FolderProblem::NotAllowed))
    );
}

#[tokio::test]
async fn nobody_waits_once_the_session_ended() {
    let (asker, requests) = requests();
    drop(requests);
    let folder = asking::folders(1, Vec::new(), &asker).remove(0);
    assert_eq!(folder.look(&path(&["file"])).await, Err(FolderError::Ended));
}
