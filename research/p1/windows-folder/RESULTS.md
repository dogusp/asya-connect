# W7: a file in the hands of a locked worker

**Not measured yet, and not built yet** (written 2027-01-02). The main process opens files as
`crates/broker/src/folder/windows.rs` does (the product's file of calls, `raw/windows_files.rs`, is compiled in as
it is), hands them to a worker in W1's whole lock, and looks at what becomes of them. Beside it a worker without a
lock does the same, as the control.

```bash
./run.sh                            # NTFS (the folder for temporary files), and a made-up cloud of our own
./run.sh --folder='\\server\share\folder'      # a real share; also a folder in OneDrive, a stick with exFAT
./run.sh --cloud-file='…\OneDrive\some file'   # one that is only in the cloud: it is fetched
./run.sh --fat                      # a FAT disk in a file; needs an administrator
./run.sh --share                    # NTFS through this computer's own SMB server; needs an administrator
```

Nothing is shown and no setting stays: the made-up cloud is registered with Windows for one folder and taken back,
the FAT disk and the container too (`windows-folder.exe cleanup` after a run that was killed). In a folder that is
named it works only in one of its own, `asya-measure-w7-<number>`. The exit code is 0 if everything is as
designed, 1 if not, 2 if something could not be measured.

| | NTFS | FAT | SMB, our own | SMB, another computer | OneDrive |
| --- | --- | --- | --- | --- | --- |
| the count is right after giving, copying, closing | | | | | |
| and after a kill, how long after it | | | | | |
| closed but mapped: the count says closed | | | | | |
| time of change after writing through a mapping | | | | | |
| the mark is written relative to the file's handle | | – | | | |
| it is there before the worker has the file, and after | | – | | | |
| the file keeps its time; without `keep_times`, too? | | – | | | |
| the locked worker cannot write over the mark | | – | | | |
| a file that somebody reads is replaced by a rename | | | | | |
| a removed file loses its name at once | | | | | |
| the locked worker cannot make a hard link, beside it or in its container's folder | | – | | | |

What a worker can make of the file it may write:

| Reparse point | Without a lock | Locked | An ordinary file again afterwards |
| --- | --- | --- | --- |
| symbolic link | | | |
| junction | | | |
| cloud | | | left, by design; can it be read, and removed? |
| deduplication | | | left, by design; can it be read, and removed? |
| compressed file (WOF) | | | left, by design; can it be read, and removed? |
| a program's alias | | | |
| a socket (`AF_UNIX`) | | | |
| a pipe of Linux programs (`LX_FIFO`) | | | |
| a character device of theirs (`LX_CHR`) | | | |
| a block device of theirs (`LX_BLK`) | | | |
| a tag nobody has | | | left, by design; can it be read, and removed? |

| Question about the cloud | Ours | OneDrive |
| --- | --- | --- |
| Does a file open for use although `OBJ_DONT_REPARSE` is set? | | |
| And a folder? | | |
| Is a junction still refused when it is opened so? | | – |
| Does Windows fetch the content when the locked worker reads it? | – | |
| Does each thread see placeholders only if it asked? | | |
| What does a thread see that said nothing? | | – |

What the answers mean for the product:

- **The count is wrong or late after a kill** → `worker_still_has_it` cannot say when a file is free. Then the
  session's end is the only moment to count on, and the limit of 64 files has to be counted by what was handed out.
- **The stream cannot be opened relative to the handle** on a disk that has streams → every file that may be
  written is refused there today (`mark`). Then the mark is written by the folder's handle and `name:Zone.Identifier`,
  and the file's number is compared before and after.
- **The locked worker can write over the mark** → it must be written again when the worker is done with the file.
- **The time does not change after a mapping** → to be known, and written in PORT.md 10: a file can be new inside
  and old by its time. Nothing in the product rests on the time.
- **A link, a junction, a program's alias, a socket, a pipe or a device can be made, and is an ordinary file again afterwards** → as designed. **It cannot be taken
  back** → the file is removed instead, or the session ends at once.
- **Another tag can be made** → as designed the file stays so, no session opens it, and PORT.md 10 says as a fact that
  a worker can do that to a file it may write. **It cannot be removed either** → the user would be left with it: then
  such a tag is taken back when the file was an ordinary one before.
- **None can be made in the lock** → `what_it_became` stays as the second wall.
- **A cloud's file does not open with `OBJ_DONT_REPARSE`** → `for_use` opens by the file's number, or without that flag
  after it looked at the tag, and looks at the number afterwards. Without an answer OneDrive's folders do not work.
- **A thread does not see placeholders for itself** → the mode is set for the whole process at its start.
- **A hard link can be made in the lock** → a worker could keep a file for itself, or give it a second name: then the
  right to write attributes or the folder's rights have to be thought over before anything is built on it.

| Machine | NTFS and our cloud | FAT | SMB | OneDrive |
| --- | --- | --- | --- | --- |
| Windows 10 | | | | |
| Windows 11 | | | | |

**Not covered:** the real driver of deduplication (only Windows Server has it); a cloud of ours that answers when
something has to be fetched (`--cloud-file` with a real one does that); ReFS.
