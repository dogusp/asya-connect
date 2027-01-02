//! The decoders allocate no more than the bounds of the message types allow, whatever bytes they
//! are given: a hostile worker cannot make the main process allocate in proportion to the lengths
//! it claims, and a hostile vault-client helper cannot make a small answer a large one in memory.
//!
//! A counting allocator wraps the system allocator and records, per thread, the peak of the bytes
//! allocated while a decode runs. Per thread, so that the harness's other threads cannot disturb
//! the measurement.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use asya_connect_ipc::vault::{
    KvField, KvListEntry, KvMetadataInfo, MAX_FIELDS, MAX_LIST_ENTRIES, MAX_METADATA_ENTRIES,
    MAX_VERSION_ENTRIES, MAX_VERSIONS, VaultAnswer, VersionInfo,
};
use asya_connect_ipc::{
    BoundedVec, BufferId, Carries, DamageRect, EntryInfo, EntryKind, FatalKind, FatalReport,
    FolderAnswer, FolderEntry, FolderName, FolderOp, FolderPath, FolderRequest, FolderResult,
    FromWorker, MAX_DAMAGE_RECTS, MAX_FATAL_DETAIL_BYTES, MAX_FOLDER_DEPTH, MAX_FOLDER_ENTRIES,
    MAX_PROTOCOL_BYTES, ProtocolBytes, ToWorker,
};
use proptest::prelude::*;

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn add(bytes: usize) {
    // `try_with` fails only while the thread is being torn down; nothing is measured then.
    let _ = LIVE.try_with(|live| {
        let now = live.get().saturating_add(bytes);
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

fn sub(bytes: usize) {
    let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(bytes)));
}

// SAFETY: every method forwards to the system allocator with the caller's arguments unchanged
// and only updates thread-local counters, which neither allocate nor unwind.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        add(layout.size());
        // SAFETY: forwarded unchanged; the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        add(layout.size());
        // SAFETY: as in `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        sub(layout.size());
        // SAFETY: `ptr` came from this allocator, which got it from `System` with `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        add(new_size);
        sub(layout.size());
        // SAFETY: as in `dealloc`; the caller upholds `realloc`'s contract for `new_size`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most decoding `input` bytes may hold on the heap: the room for the longest list a message
/// may have, which is made when its length is read; the texts, which are never longer than what
/// came; and room for the short error texts of refused values.
fn limit(input: usize) -> usize {
    let rects = MAX_DAMAGE_RECTS * size_of::<DamageRect>();
    // A rename has two paths.
    let names = 2 * MAX_FOLDER_DEPTH * size_of::<FolderName>();
    let entries = MAX_FOLDER_ENTRIES * size_of::<FolderEntry>();
    rects.max(names).max(entries) + input + 256
}

/// The same for an answer of the vault-client helper, whose lists are longer.
fn answer_limit(input: usize) -> usize {
    // A metadata entry is two texts.
    let metadata = |entries: usize| entries * size_of::<(String, String)>();
    let names = MAX_LIST_ENTRIES * size_of::<KvListEntry>();
    let fields = MAX_FIELDS * size_of::<KvField>() + metadata(MAX_METADATA_ENTRIES);
    // The secret's own entries, those of all versions, and those of the one that is one too many.
    let versions = MAX_VERSIONS * size_of::<VersionInfo>()
        + metadata(MAX_VERSION_ENTRIES + 2 * MAX_METADATA_ENTRIES);
    names.max(fields).max(versions) + input + 256
}

/// The peak heap use of `f` on this thread, above what was live when it started.
fn peak_of(f: impl FnOnce()) -> usize {
    let start = LIVE.with(Cell::get);
    PEAK.with(|peak| peak.set(start));
    f();
    PEAK.with(Cell::get) - start
}

fn decode_both(bytes: &[u8]) -> usize {
    peak_of(|| {
        let _ = std::hint::black_box(ToWorker::decode(bytes));
        let _ = std::hint::black_box(FromWorker::decode(bytes));
    })
}

fn decode_answer(bytes: &[u8]) -> usize {
    peak_of(|| {
        let _ = std::hint::black_box(VaultAnswer::decode(bytes));
    })
}

/// An unsigned number as `postcard` writes it.
fn varint(number: usize) -> Vec<u8> {
    postcard::to_allocvec(&number).unwrap_or_default()
}

/// The metadata of a secret with `versions` versions of `entries` empty custom metadata entries
/// each: two bytes here and two texts in memory for every entry.
fn metadata_answer(versions: usize, entries: usize) -> Vec<u8> {
    // `KvMetadata` (variant 1), three numbers, two times, no entries of the secret's own.
    let mut bytes = vec![1, 0, 0, 0, 0, 0, 0];
    bytes.extend(varint(versions));
    // A number, two times, not destroyed.
    let mut version = vec![0; 4];
    version.extend(varint(entries));
    version.extend(vec![0; 2 * entries]);
    bytes.extend(version.repeat(versions));
    bytes
}

/// A listing (variant 2) of `count` empty names: two bytes here and a whole entry in memory for
/// each.
fn list_answer(count: usize) -> Vec<u8> {
    let mut bytes = vec![2];
    bytes.extend(varint(count));
    bytes.extend(vec![0; 2 * count]);
    bytes
}

/// Valid answers, as seeds for mutation.
fn answer_seeds() -> Vec<Vec<u8>> {
    let empty = VaultAnswer::KvMetadata(KvMetadataInfo::default()).encode();
    let mut seeds = vec![metadata_answer(16, 256), metadata_answer(200, 3)];
    seeds.push(list_answer(300));
    seeds.extend(empty.ok().map(|bytes| bytes.to_vec()));
    seeds
}

/// Valid encodings of the largest messages, as seeds for mutation.
fn seeds() -> Vec<Vec<u8>> {
    let Some(rect) = DamageRect::new(1, 2, 3, 4) else {
        return Vec::new();
    };
    let mut seeds = Vec::new();
    if let (Some(id), Ok(rects)) = (
        BufferId::new(1),
        BoundedVec::new(vec![rect; MAX_DAMAGE_RECTS]),
    ) {
        seeds.extend(FromWorker::Damage { buffer: id, rects }.encode().ok());
    }
    let fatal = FatalReport {
        kind: FatalKind::Internal,
        detail: asya_connect_ipc::BoundedString::truncating(&"x".repeat(MAX_FATAL_DETAIL_BYTES)),
    };
    seeds.extend(FromWorker::Fatal { report: fatal }.encode().ok());
    seeds.extend(ToWorker::Ping { nonce: u64::MAX }.encode().ok());
    seeds.extend(folder_seeds());
    seeds.extend(protocol_seeds());
    seeds
}

/// A protocol's message, the largest and a small one.
fn protocol_seeds() -> Vec<Vec<u8>> {
    let message = |len| ProtocolBytes::new(vec![0x80; len]).unwrap_or_default();
    let event = FromWorker::Protocol {
        message: message(MAX_PROTOCOL_BYTES),
    };
    let command = ToWorker::Protocol {
        carries: Carries::Secret { len: u32::MAX },
        message: message(300),
    };
    event.encode().into_iter().chain(command.encode()).collect()
}

/// The messages with the longest lists of texts.
fn folder_seeds() -> Vec<Vec<u8>> {
    let name = || FolderName::truncating("name");
    let path = || FolderPath::new(vec![name(); MAX_FOLDER_DEPTH]).unwrap_or_default();
    let request = FolderRequest {
        id: 1,
        folder: 0,
        path: path(),
        what: FolderOp::Rename {
            to: path(),
            replace: false,
        },
    };
    let entry = FolderEntry {
        name: name(),
        info: EntryInfo {
            kind: EntryKind::File,
            size: 1,
            modified_ms: 1,
            read_only: false,
        },
    };
    let answer = FolderAnswer {
        id: 1,
        result: FolderResult::Listed {
            entries: BoundedVec::new(vec![entry; MAX_FOLDER_ENTRIES]).unwrap_or_default(),
            more: false,
        },
    };
    let request = FromWorker::FolderRequest(request).encode();
    let answer = ToWorker::FolderAnswer(answer).encode();
    request.into_iter().chain(answer).collect()
}

#[test]
fn claimed_lengths_far_beyond_the_bounds_allocate_nothing_for_them() {
    // Damage (variant 5), buffer 0, then a rectangle count of u64::MAX as a varint.
    let mut huge_vec = vec![5, 0];
    huge_vec.extend([0xff; 9]);
    huge_vec.push(0x01);
    // Fatal (variant 3), kind 0, then a string length of 2^32.
    let huge_string = vec![3, 0, 0x80, 0x80, 0x80, 0x80, 0x10, b'a'];
    // Damage claiming exactly one rectangle more than allowed, with all of them present.
    let mut one_too_many = vec![5, 0, 0x81, 0x02];
    for _ in 0..=MAX_DAMAGE_RECTS {
        one_too_many.extend([0, 0, 1, 1]);
    }
    // A folder request (variant 6) whose path claims u64::MAX names.
    let mut huge_path = vec![6, 0, 0];
    huge_path.extend([0xff; 9]);
    huge_path.push(0x01);
    // A protocol's message (variant 8) that claims u64::MAX bytes.
    let mut huge_message = vec![8];
    huge_message.extend([0xff; 9]);
    huge_message.push(0x01);
    for bytes in [huge_vec, huge_string, one_too_many, huge_path, huge_message] {
        assert!(FromWorker::decode(&bytes).is_err());
        let used = decode_both(&bytes);
        let limit = limit(bytes.len());
        assert!(used <= limit, "{used} bytes allocated, limit {limit}");
    }
}

#[test]
fn an_answer_of_empty_texts_stays_small_in_memory() {
    // Every version with as many entries as one may have: about 5 MB that would be 120 MB.
    let versions = metadata_answer(MAX_VERSIONS, MAX_METADATA_ENTRIES);
    assert!(VaultAnswer::decode(&versions).is_err());
    // As many as all together may have, and as many names as a listing may have.
    let most = metadata_answer(
        MAX_VERSION_ENTRIES / MAX_METADATA_ENTRIES,
        MAX_METADATA_ENTRIES,
    );
    assert!(VaultAnswer::decode(&most).is_ok());
    let names = list_answer(MAX_LIST_ENTRIES);
    assert!(VaultAnswer::decode(&names).is_ok());
    let too_many_names = list_answer(MAX_LIST_ENTRIES + 1);
    assert!(VaultAnswer::decode(&too_many_names).is_err());
    let too_many_versions = metadata_answer(MAX_VERSIONS + 1, 0);
    assert!(VaultAnswer::decode(&too_many_versions).is_err());
    for bytes in [versions, most, names, too_many_names, too_many_versions] {
        let used = decode_answer(&bytes);
        let limit = answer_limit(bytes.len());
        assert!(used <= limit, "{used} bytes allocated, limit {limit}");
    }
}

proptest! {
    #[test]
    fn arbitrary_answers_stay_within_the_bounds(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        let used = decode_answer(&bytes);
        let limit = answer_limit(bytes.len());
        prop_assert!(used <= limit, "{} bytes allocated, limit {}", used, limit);
    }

    #[test]
    fn mutated_answers_stay_within_the_bounds(
        seed in prop::sample::select(answer_seeds()),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
    ) {
        let mut bytes = seed;
        for (at, value) in edits {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        let used = decode_answer(&bytes);
        let limit = answer_limit(bytes.len());
        prop_assert!(used <= limit, "{} bytes allocated, limit {}", used, limit);
    }

    #[test]
    fn arbitrary_bytes_stay_within_the_bounds(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let used = decode_both(&bytes);
        let limit = limit(bytes.len());
        prop_assert!(used <= limit, "{} bytes allocated, limit {}", used, limit);
    }

    #[test]
    fn mutated_messages_stay_within_the_bounds(
        seed in prop::sample::select(seeds()),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..16),
    ) {
        let mut bytes = seed;
        for (at, value) in edits {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        let used = decode_both(&bytes);
        let limit = limit(bytes.len());
        prop_assert!(used <= limit, "{} bytes allocated, limit {}", used, limit);
    }
}
