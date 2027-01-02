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
/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: what is in it has to be fetched first.
pub(crate) const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

/// 1970 in the time of Windows, which counts 100 nanoseconds since 1601.
const UNIX_EPOCH: i64 = 116_444_736_000_000_000;
const TICKS_PER_MILLISECOND: i64 = 10_000;

/// What kind of entry has these attributes. Every reparse point is a [`EntryKind::Link`], whatever it
/// stands for: a symbolic link, a junction, a mounted disk, a file that is kept in a cloud.
pub(crate) fn kind_of(attributes: u32) -> EntryKind {
    if attributes & (REPARSE_POINT | RECALL_ON_DATA_ACCESS) != 0 {
        EntryKind::Link
    } else if attributes & DEVICE != 0 {
        EntryKind::Other
    } else if attributes & DIRECTORY != 0 {
        EntryKind::Folder
    } else {
        EntryKind::File
    }
}

/// What a worker is told of an entry. `read_only`: whether its session may only read the folder.
pub(crate) fn info_of(attributes: u32, len: i64, modified: i64, read_only: bool) -> EntryInfo {
    let kind = kind_of(attributes);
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

    fn utf16(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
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
        assert_eq!(kind_of(REPARSE_POINT), EntryKind::Link);
        assert_eq!(kind_of(REPARSE_POINT | DIRECTORY), EntryKind::Link);
        assert_eq!(kind_of(REPARSE_POINT | DEVICE), EntryKind::Link);
        // A cloud's placeholder whose reparse point the system hides.
        assert_eq!(kind_of(RECALL_ON_DATA_ACCESS), EntryKind::Link);
        assert_eq!(kind_of(DEVICE), EntryKind::Other);
        assert_eq!(kind_of(DIRECTORY), EntryKind::Folder);
        assert_eq!(kind_of(0), EntryKind::File);
    }

    #[test]
    fn numbers_that_make_no_sense_stay_in_bounds() {
        assert_eq!(info_of(0, -1, i64::MIN, false).size, 0);
        assert!(info_of(0, 0, i64::MIN, false).modified_ms < 0);
        assert!(info_of(0, 0, i64::MAX, false).modified_ms > 0);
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
