//! What Windows says of files: attributes, times, and a folder's entries. Plain numbers and bytes, so
//! that it is the same code, and tested, on every system. A network share's listing comes from its
//! server, which is as untrusted as any.

use asya_connect_ipc::{EntryInfo, EntryKind, FolderEntry, FolderName};

/// `FILE_ATTRIBUTE_READONLY`.
pub(crate) const READ_ONLY: u32 = 0x1;
/// `FILE_ATTRIBUTE_DIRECTORY`.
pub(crate) const DIRECTORY: u32 = 0x10;
/// `FILE_ATTRIBUTE_DEVICE`.
pub(crate) const DEVICE: u32 = 0x40;
/// `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) const REPARSE_POINT: u32 = 0x400;

/// `IO_REPARSE_TAG_CLOUD`. There are sixteen, which differ in the bits of [`CLOUD_NUMBER`].
const CLOUD: u32 = 0x9000_001A;
/// `IO_REPARSE_TAG_CLOUD_MASK`.
const CLOUD_NUMBER: u32 = 0x0000_F000;
/// `IO_REPARSE_TAG_DEDUP`.
const DEDUP: u32 = 0x8000_0013;
/// Tags that are no names, and whose file holds no content all the same ([MS-FSCC] 2.1.2.1 and the
/// numbers in `winnt.h` and `ntifs.h`).
const EMPTY: [u32; 5] = [
    0x8000_001B, // APPEXECLINK: which packaged program to start
    0x8000_0023, // AF_UNIX: a socket
    0x8000_0024, // LX_FIFO: a pipe of Linux programs
    0x8000_0025, // LX_CHR: a device of theirs
    0x8000_0026, // LX_BLK: another
];
/// What `IsReparseTagNameSurrogate` asks for: the entry stands for another name, as a link does.
const NAME_SURROGATE: u32 = 0x2000_0000;

/// 1970 in the time of Windows, which counts 100 nanoseconds since 1601.
const UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const TICKS_PER_MILLISECOND: i64 = 10_000;

/// Whether the tag is one of a cloud's.
fn is_cloud(tag: u32) -> bool {
    tag & !CLOUD_NUMBER == CLOUD
}

/// What to do about a file that was an ordinary one when a worker got it to write, and has this tag
/// now. The right to write into a file is also the right to make a reparse point of it, so the worker
/// may have done it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code, reason = "asked only on Windows"))]
pub(crate) enum Became {
    /// Nothing. The cloud's own program does this to every new file as soon as it has sent it, and a
    /// cloud's tag names no other place.
    Kept,
    /// It names pieces in the disk's store, which belong to other files too. Nothing may be read
    /// through it. Not taken away: if it was Windows' own job after all, the content would be lost.
    Distrusted,
    /// It is a name for another place, and only that: a link, a junction, a mounted disk. Or it stands for
    /// a program, a socket, a pipe or a device ([`EMPTY`]). It is taken away, and nothing but that is
    /// lost: content the file has besides stays.
    Removed,
    /// Any other. It can be what some program of this computer made of the file, which keeps in it the
    /// only way to the content (Azure File Sync, an archive, single instances, a compressed file), so
    /// taking it away could lose the content for good. A session opens no such file, whoever made it.
    LeftAlone,
}

#[cfg_attr(not(windows), allow(dead_code, reason = "asked only on Windows"))]
pub(crate) fn became(tag: u32) -> Became {
    if is_cloud(tag) {
        Became::Kept
    } else if tag == DEDUP {
        Became::Distrusted
    } else if tag & NAME_SURROGATE != 0 || EMPTY.contains(&tag) {
        Became::Removed
    } else {
        Became::LeftAlone
    }
}

/// Whether a reparse point with this tag is the entry itself, whose content is only kept elsewhere: in
/// a cloud (OneDrive and others, through Windows' own driver), or in the store of Windows'
/// deduplication. Its name leads nowhere else.
fn is_only_kept_elsewhere(tag: u32) -> bool {
    is_cloud(tag) || tag == DEDUP
}

/// What kind of entry has these attributes and, if it is a reparse point, this tag. A reparse point is
/// a [`EntryKind::Link`], whatever it stands for (a symbolic link, a junction, a mounted disk, what no
/// one knows), unless only its content is kept elsewhere: that is a file or a folder as any other.
pub(crate) fn kind_of(attributes: u32, tag: u32) -> EntryKind {
    if attributes & REPARSE_POINT != 0 && !is_only_kept_elsewhere(tag) {
        EntryKind::Link
    } else if attributes & DEVICE != 0 {
        EntryKind::Other
    } else if attributes & DIRECTORY != 0 {
        EntryKind::Folder
    } else {
        EntryKind::File
    }
}

/// What a worker is told of an entry. `tag` is a reparse point's; `read_only`: whether its session may
/// only read the folder. The size of a file in a cloud is the one it has there.
pub(crate) fn info_of(
    attributes: u32,
    tag: u32,
    len: i64,
    modified: i64,
    read_only: bool,
) -> EntryInfo {
    let kind = kind_of(attributes, tag);
    EntryInfo {
        kind,
        size: if kind == EntryKind::File {
            u64::try_from(len).unwrap_or(0)
        } else {
            0
        },
        modified_ms: modified
            .saturating_sub(UNIX_EPOCH)
            .div_euclid(TICKS_PER_MILLISECOND),
        // On a folder the attribute means something else to the Explorer, and forbids nothing.
        read_only: read_only || (kind != EntryKind::Folder && attributes & READ_ONLY != 0),
    }
}

/// A listing that is not what it must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Damaged;

/// The entries in one part of a listing: `FILE_FULL_DIR_INFO`, one after the other, each saying how
/// far it is to the next. Without `.` and `..`. A name that is not Unicode has U+FFFD where it is not:
/// it is shown, and cannot be asked for.
pub(crate) fn entries_in(bytes: &[u8], read_only: bool) -> Result<Vec<FolderEntry>, Damaged> {
    let mut entries = Vec::new();
    let mut at = 0_usize;
    loop {
        let entry = bytes.get(at..).ok_or(Damaged)?;
        let (entry_read, next) = read_entry(entry, read_only).ok_or(Damaged)?;
        entries.extend(entry_read);
        if next == 0 {
            return Ok(entries);
        }
        at = at.checked_add(next).ok_or(Damaged)?;
    }
}

/// The entry at the start of `bytes`, if it is not `.` or `..`, and how far the next one is.
fn read_entry(bytes: &[u8], read_only: bool) -> Option<(Option<FolderEntry>, usize)> {
    /// Where the fields are.
    const NEXT: usize = 0;
    const LAST_WRITE_TIME: usize = 24;
    const END_OF_FILE: usize = 40;
    const ATTRIBUTES: usize = 56;
    /// In bytes.
    const NAME_LENGTH: usize = 60;
    /// The size of its extended attributes, or a reparse point's tag ([MS-FSCC] 2.4.14).
    const TAG: usize = 64;
    const NAME: usize = 68;
    let u32_at = |at: usize| Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let i64_at = |at: usize| Some(i64::from_ne_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
    let next = usize::try_from(u32_at(NEXT)?).ok()?;
    let length = usize::try_from(u32_at(NAME_LENGTH)?).ok()?;
    let units: Vec<u16> = bytes
        .get(NAME..NAME.checked_add(length)?)?
        .chunks_exact(2)
        .map(|unit| u16::from_ne_bytes([unit[0], unit[1]]))
        .collect();
    let name = String::from_utf16_lossy(&units);
    if name == "." || name == ".." {
        return Some((None, next));
    }
    let entry = FolderEntry {
        // Longer than a file system's 255 units is a server's invention.
        name: FolderName::new(name).ok()?,
        info: info_of(
            u32_at(ATTRIBUTES)?,
            u32_at(TAG)?,
            i64_at(END_OF_FILE)?,
            i64_at(LAST_WRITE_TIME)?,
            read_only,
        ),
    };
    Some((Some(entry), next))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: what is in it has to be fetched first.
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

    /// One entry, `next` bytes long in all (0 for the last).
    fn listed(next: u32, name: &[u16], attributes: u32, len: i64, modified: i64) -> Vec<u8> {
        let mut entry = vec![0; 68];
        entry[0..4].copy_from_slice(&next.to_ne_bytes());
        entry[24..32].copy_from_slice(&modified.to_ne_bytes());
        entry[40..48].copy_from_slice(&len.to_ne_bytes());
        entry[56..60].copy_from_slice(&attributes.to_ne_bytes());
        let bytes = u32::try_from(name.len() * 2).unwrap();
        entry[60..64].copy_from_slice(&bytes.to_ne_bytes());
        entry.extend(name.iter().flat_map(|unit| unit.to_ne_bytes()));
        entry.resize(entry.len().max(next as usize), 0);
        entry
    }

    /// The last entry of a listing, a reparse point with `tag`.
    fn listed_tag(name: &str, attributes: u32, tag: u32, len: i64) -> Vec<u8> {
        let mut entry = listed(0, &utf16(name), attributes | REPARSE_POINT, len, UNIX_EPOCH);
        entry[64..68].copy_from_slice(&tag.to_ne_bytes());
        entry
    }

    /// `IO_REPARSE_TAG_CLOUD`, and `_1` to `_F`, as `winnt.h` has them.
    const CLOUDS: [u32; 16] = [
        0x9000_001A,
        0x9000_101A,
        0x9000_201A,
        0x9000_301A,
        0x9000_401A,
        0x9000_501A,
        0x9000_601A,
        0x9000_701A,
        0x9000_801A,
        0x9000_901A,
        0x9000_A01A,
        0x9000_B01A,
        0x9000_C01A,
        0x9000_D01A,
        0x9000_E01A,
        0x9000_F01A,
    ];

    /// Every other tag of Microsoft's that `winnt.h` names, and some that nobody has: those that are a
    /// name for another place...
    const NAMES: [u32; 11] = [
        0xA000_0003, // MOUNT_POINT: a junction or a mounted disk
        0xA000_000C, // SYMLINK
        0xA000_0019, // GLOBAL_REPARSE
        0xA000_001D, // LX_SYMLINK
        0xA000_001F, // WCI_TOMBSTONE
        0xA000_0022, // PROJFS_TOMBSTONE
        0xA000_0027, // WCI_LINK
        0xA000_1027, // WCI_LINK_1
        0xA000_0028, // DATALESS_CIM
        0x2000_1234,
        // Close to the cloud's.
        0xB000_001A,
    ];

    /// ...and the others, whose content may be kept in them alone.
    const CONTENTS: [u32; 20] = [
        0xC000_0004, // HSM
        0x8000_0006, // HSM2
        0x8000_0007, // SIS
        0x8000_0008, // WIM
        0x8000_0009, // CSV
        0x8000_000A, // DFS
        0x8000_0012, // DFSR
        0x8000_0014, // NFS
        0x8000_0015, // FILE_PLACEHOLDER
        0x8000_0017, // WOF
        0x8000_0018, // WCI
        0x9000_1018, // WCI_1
        0x9000_001C, // PROJFS
        0x8000_001E, // STORAGE_SYNC
        0x8000_0020, // UNHANDLED
        0x8000_0021, // ONEDRIVE: not the cloud's, and not used any more
        0,
        0x0000_1234,
        // Close to the cloud's: bits that are not its number.
        0x9001_001A,
        0x1000_001A,
    ];

    /// What is neither a cloud's nor deduplicated. A session opens none of them.
    fn others() -> impl Iterator<Item = u32> {
        NAMES.into_iter().chain(EMPTY).chain(CONTENTS)
    }

    fn utf16(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }

    #[test]
    fn what_a_file_became_in_a_worker_s_hands() {
        for tag in CLOUDS {
            assert_eq!(became(tag), Became::Kept, "{tag:#x}");
        }
        assert_eq!(became(DEDUP), Became::Distrusted);
        for tag in NAMES.into_iter().chain(EMPTY) {
            assert_eq!(became(tag), Became::Removed, "{tag:#x}");
        }
        for tag in CONTENTS {
            assert_eq!(became(tag), Became::LeftAlone, "{tag:#x}");
        }
    }

    #[test]
    fn a_listing_says_what_each_entry_is() {
        let second = UNIX_EPOCH + 10_000_000;
        let mut part = listed(72, &utf16("."), DIRECTORY, 0, 0);
        part.extend(listed(72, &utf16(".."), DIRECTORY, 0, 0));
        part.extend(listed(80, &utf16("a.txt"), READ_ONLY, 7, second));
        part.extend(listed(
            80,
            &utf16("sub"),
            DIRECTORY | READ_ONLY,
            4096,
            second,
        ));
        part.extend(listed(0, &utf16("ünlü"), REPARSE_POINT, 9, UNIX_EPOCH - 1));
        let entries = entries_in(&part, false).unwrap();
        let info = |kind, size, modified_ms, read_only| EntryInfo {
            kind,
            size,
            modified_ms,
            read_only,
        };
        let found: Vec<(&str, EntryInfo)> = entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.info))
            .collect();
        assert_eq!(
            found,
            [
                ("a.txt", info(EntryKind::File, 7, 1000, true)),
                ("sub", info(EntryKind::Folder, 0, 1000, false)),
                ("ünlü", info(EntryKind::Link, 0, -1, false)),
            ]
        );
        assert!(
            entries_in(&part, true)
                .unwrap()
                .iter()
                .all(|entry| entry.info.read_only)
        );
    }

    #[test]
    fn whatever_leads_elsewhere_is_a_link() {
        for tag in others() {
            for more in [0, DIRECTORY, DEVICE, RECALL_ON_DATA_ACCESS] {
                assert_eq!(
                    kind_of(REPARSE_POINT | more, tag),
                    EntryKind::Link,
                    "{tag:#x}, {more:#x}"
                );
            }
        }
        assert_eq!(kind_of(DEVICE, 0), EntryKind::Other);
        assert_eq!(kind_of(DIRECTORY, 0), EntryKind::Folder);
        assert_eq!(kind_of(0, 0), EntryKind::File);
        // Of what is no reparse point the number is the size of its extended attributes.
        assert_eq!(kind_of(0, 0xA000_000C), EntryKind::File);
    }

    #[test]
    fn what_is_only_kept_elsewhere_is_a_file_or_a_folder() {
        for tag in CLOUDS.into_iter().chain([DEDUP]) {
            let kind = |more| kind_of(REPARSE_POINT | more, tag);
            assert_eq!(kind(0), EntryKind::File, "{tag:#x}");
            assert_eq!(kind(RECALL_ON_DATA_ACCESS), EntryKind::File, "{tag:#x}");
            assert_eq!(kind(DIRECTORY), EntryKind::Folder, "{tag:#x}");
            assert_eq!(kind(DEVICE), EntryKind::Other, "{tag:#x}");
        }
        // A placeholder whose reparse point the system hides.
        assert_eq!(kind_of(RECALL_ON_DATA_ACCESS, 0), EntryKind::File);
    }

    #[test]
    fn a_listing_shows_a_placeholder_as_the_file_it_stands_for() {
        for tag in CLOUDS.into_iter().chain([DEDUP]) {
            let file = listed_tag("report", RECALL_ON_DATA_ACCESS | READ_ONLY, tag, 70_000);
            let file = entries_in(&file, false).unwrap().remove(0);
            assert_eq!(file.name.as_str(), "report");
            assert_eq!(
                file.info,
                EntryInfo {
                    kind: EntryKind::File,
                    // What it has in the cloud, although nothing of it is on this disk.
                    size: 70_000,
                    modified_ms: 0,
                    read_only: true,
                },
                "{tag:#x}"
            );
            let folder = listed_tag("Documents", DIRECTORY, tag, 0);
            let folder = entries_in(&folder, false).unwrap().remove(0);
            assert_eq!(folder.info.kind, EntryKind::Folder, "{tag:#x}");
        }
        for tag in others() {
            let entry = listed_tag("elsewhere", 0, tag, 70_000);
            let info = entries_in(&entry, false).unwrap().remove(0).info;
            assert_eq!((info.kind, info.size), (EntryKind::Link, 0), "{tag:#x}");
        }
    }

    #[test]
    fn numbers_that_make_no_sense_stay_in_bounds() {
        assert_eq!(info_of(0, 0, -1, i64::MIN, false).size, 0);
        assert!(info_of(0, 0, 0, i64::MIN, false).modified_ms < 0);
        assert!(info_of(0, 0, 0, i64::MAX, false).modified_ms > 0);
    }

    #[test]
    fn a_name_that_is_not_unicode_is_shown() {
        let part = listed(0, &[0x61, 0xD800], 0, 0, 0);
        assert_eq!(
            entries_in(&part, false).unwrap()[0].name.as_str(),
            "a\u{fffd}"
        );
        // The longest name there is fits, whatever it is made of.
        let part = listed(0, &[0xD800; 255], 0, 0, 0);
        assert!(entries_in(&part, false).is_ok());
    }

    #[test]
    fn a_damaged_listing_is_refused() {
        let mut too_long = listed(0, &utf16("a"), 0, 0, 0);
        too_long[60..64].copy_from_slice(&u32::MAX.to_ne_bytes());
        for damaged in [
            Vec::new(),
            vec![0; 10],
            too_long,
            listed(4096, &utf16("a"), 0, 0, 0)[..72].to_vec(),
            listed(0, &[0x8A9E; 400], 0, 0, 0),
        ] {
            assert_eq!(entries_in(&damaged, false), Err(Damaged));
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_entries_or_damaged(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(entries) = entries_in(&bytes, false) {
                // Each has its own place.
                prop_assert!(entries.len() <= bytes.len());
            }
        }
    }
}
