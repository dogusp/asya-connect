//! Windows: the lock lets a worker into no folder. The main process opens the files and hands them over
//! (docs/PORT.md 3.3).

use std::fs::File;
use std::io;

use asya_connect_ipc::{EntryInfo, FolderEntry, FolderOp, FolderPath, FolderProblem, FolderResult};
use asya_connect_sandbox::{DirAccess, GrantedFolder};

use super::{Asker, FolderError, How, MAX_ENTRIES};

#[derive(Debug)]
pub(super) struct Folder {
    number: u8,
    main: Asker,
}

/// None are handed over.
pub(super) fn receive(_: &[DirAccess]) -> io::Result<Vec<GrantedFolder>> {
    Ok(Vec::new())
}

pub(super) fn folders(count: usize, _: Vec<GrantedFolder>, main: &Asker) -> Vec<Folder> {
    // At most `MAX_FOLDERS`, which a `u8` counts.
    (0..=u8::MAX)
        .take(count)
        .map(|number| Folder {
            number,
            main: main.clone(),
        })
        .collect()
}

impl Folder {
    pub(super) async fn open(&self, path: &FolderPath, how: How) -> Result<File, FolderError> {
        let what = FolderOp::Open {
            write: how.write,
            create: how.create,
            new: how.new,
        };
        match self.main.ask(self.number, path, what).await? {
            (FolderResult::Opened, Some(file)) => Ok(File::from(file)),
            _ => Err(FolderError::WrongAnswer),
        }
    }

    pub(super) async fn list(&self, path: &FolderPath) -> Result<Vec<FolderEntry>, FolderError> {
        let mut all: Vec<FolderEntry> = Vec::new();
        loop {
            let after = u32::try_from(all.len()).map_err(|_| FolderError::TooManyEntries)?;
            let what = FolderOp::List { after };
            let (FolderResult::Listed { entries, more }, None) =
                self.main.ask(self.number, path, what).await?
            else {
                return Err(FolderError::WrongAnswer);
            };
            if more && entries.is_empty() {
                // It would be asked for the same again.
                return Err(FolderProblem::Other.into());
            }
            all.extend(entries.into_inner());
            if all.len() > MAX_ENTRIES {
                return Err(FolderError::TooManyEntries);
            }
            if !more {
                return Ok(all);
            }
        }
    }

    pub(super) async fn look(&self, path: &FolderPath) -> Result<EntryInfo, FolderError> {
        match self.main.ask(self.number, path, FolderOp::Look).await? {
            (FolderResult::Looked(info), None) => Ok(info),
            _ => Err(FolderError::WrongAnswer),
        }
    }

    pub(super) async fn make_folder(&self, path: &FolderPath) -> Result<(), FolderError> {
        self.done(path, FolderOp::MakeFolder).await
    }

    pub(super) async fn rename(
        &self,
        from: &FolderPath,
        to: &FolderPath,
        replace: bool,
    ) -> Result<(), FolderError> {
        let to = to.clone();
        self.done(from, FolderOp::Rename { to, replace }).await
    }

    pub(super) async fn remove(&self, path: &FolderPath) -> Result<(), FolderError> {
        self.done(path, FolderOp::Remove).await
    }

    async fn done(&self, path: &FolderPath, what: FolderOp) -> Result<(), FolderError> {
        match self.main.ask(self.number, path, what).await? {
            (FolderResult::Done, None) => Ok(()),
            _ => Err(FolderError::WrongAnswer),
        }
    }
}
