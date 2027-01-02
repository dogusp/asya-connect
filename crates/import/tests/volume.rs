//! No import file makes a reader take memory out of proportion to the file: not with values that
//! many connections inherit or share, not with thousands of settings on one connection, and not
//! with a document of countless tiny parts. What is counted is bytes, never time: a counting
//! allocator records what each reader allocates on the test's own thread, at its peak and
//! altogether (a value copied and dropped for every connection shows only in the second).
//!
//! That finding a secret or a note again does not look at all the others is counted where it
//! happens, in `src/secret.rs` and `src/note_list.rs`. The limits here are several times what the
//! data needs, and far below what it took when values were copied for every connection.

#![allow(
    clippy::unwrap_used,
    reason = "the helpers stop the test at the value that is not there"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt::Write as _;
use std::path::PathBuf;

use asya_connect_import::limits::{MAX_FILE_BYTES, MAX_ITEMS, MAX_SECRETS, MAX_XML_TREE_BYTES};
use asya_connect_import::{
    CredentialProblem, ImportError, InputFile, Note, XmlProblem, csv, mremoteng, rdm, rdp,
    ssh_config,
};
use asya_connect_ssh_config::{LocalContext, SshConfig};

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static TOTAL: Cell<usize> = const { Cell::new(0) };
}

fn add(bytes: usize) {
    // `try_with` fails only while the thread is being torn down; nothing is measured then.
    let _ = LIVE.try_with(|live| {
        let now = live.get().saturating_add(bytes);
        live.set(now);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
    });
    let _ = TOTAL.try_with(|total| total.set(total.get().saturating_add(bytes)));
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

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// What reading something took.
struct Taken<T> {
    result: T,
    /// The most bytes at one time, the result included.
    peak: usize,
    /// All the bytes ever allocated.
    total: usize,
}

fn measure<T>(read: impl FnOnce() -> T) -> Taken<T> {
    let live = LIVE.with(Cell::get);
    let total = TOTAL.with(Cell::get);
    PEAK.with(|peak| peak.set(live));
    let result = read();
    Taken {
        result,
        peak: PEAK.with(Cell::get).saturating_sub(live),
        total: TOTAL.with(Cell::get).saturating_sub(total),
    }
}

/// As many bytes as one value of a file may have, nearly.
const LONG: usize = 60 * KIB;

/// Connections that share one value. Copied for each, it would be 300 MB.
const SHARING: usize = 5_000;

/// What one of them may take: its own record, its notes (at most 2,048 characters) and the
/// reader's tables for it.
const EACH: usize = 24 * KIB;

fn shares<T>(what: &str, taken: &Taken<T>, file: &str) {
    let limit = SHARING * EACH + 4 * file.len();
    assert!(taken.total <= limit, "{what}: {} bytes", taken.total);
    assert!(taken.peak <= limit / 2, "{what}: {} at once", taken.peak);
}

/// The encrypted password of the made-up fixture, under mRemoteNG's built-in password.
fn sealed_password() -> String {
    let text = include_str!("fixtures/confCons.xml");
    let (_, rest) = text.split_once(" Password=\"").unwrap();
    rest.split_once('"').unwrap().0.to_owned()
}

/// An mRemoteNG folder with `folder`'s attributes, and connections in it with `child`'s.
fn mremoteng_folder(folder: &str, child: &str) -> String {
    let mut text = format!("<Connections ConfVersion=\"2.7\"><Node Type=\"Container\" {folder}>");
    for i in 0..SHARING {
        write!(
            text,
            "<Node Type=\"Connection\" Name=\"n{i}\" Hostname=\"192.0.2.1\" Protocol=\"SSH2\" {child}/>"
        )
        .unwrap();
    }
    text.push_str("</Node></Connections>");
    text
}

#[test]
fn values_inherited_in_mremoteng_are_not_copied() {
    let long = "x".repeat(LONG);
    let sealed = sealed_password();
    for (what, folder, child, imported) in [
        (
            "description",
            format!("Name=\"F\" Descr=\"{long}\""),
            "InheritDescription=\"True\"",
            SHARING,
        ),
        (
            "jump host",
            format!("Name=\"F\" SSHTunnelConnectionName=\"{long}\""),
            "InheritSSHTunnelConnectionName=\"True\"",
            0,
        ),
        (
            "password's folder",
            format!("Name=\"{long}\" Password=\"{sealed}\""),
            "InheritPassword=\"True\"",
            SHARING,
        ),
    ] {
        let text = mremoteng_folder(&folder, child);
        let taken = measure(|| mremoteng::import(text.as_bytes(), None).unwrap());
        assert_eq!(taken.result.connections.len(), imported, "{what}");
        assert_eq!(taken.result.check(), Ok(()));
        shares(what, &taken, &text);
    }
}

#[test]
fn a_credential_shared_in_remote_desktop_manager_is_not_copied() {
    let mut text = format!(
        "{{\"Connections\":[{{\"ConnectionType\":\"Credential\",\"ID\":\"1\",\"Name\":\"{}\",\
         \"Credentials\":{{\"Password\":\"{}\"}}}}",
        "x".repeat(LONG),
        "y".repeat(16 * KIB),
    );
    for i in 0..SHARING {
        write!(
            text,
            ",{{\"Name\":\"n{i}\",\"Url\":\"192.0.2.1\",\"CredentialConnectionID\":\"1\"}}"
        )
        .unwrap();
    }
    text.push_str("]}");
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), SHARING);
    assert_eq!(taken.result.secrets.len(), 1);
    // The password alone, copied for each, would be 80 MB at once.
    assert!(
        taken.peak <= SHARING * 8 * KIB + 4 * text.len(),
        "{}",
        taken.peak
    );
    shares("credential", &taken, &text);
}

#[test]
fn settings_nobody_knows_do_not_pile_up() {
    // Remote Desktop Manager: 20 entries of 2,000 fields with names of 200 bytes.
    let pad = "x".repeat(190);
    let fields: String = (0..2000).map(|i| format!(",\"{pad}{i:06}\":1")).collect();
    let entry = format!("{{\"Name\":\"n\",\"Url\":\"192.0.2.1\"{fields}}}");
    let text = format!("{{\"Connections\":[{}]}}", vec![entry; 20].join(","));
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), 20);
    assert!(
        taken.peak <= 6 * MIB,
        "RDM: {} for {}",
        taken.peak,
        text.len()
    );

    // `.rdp`: 50 files of 4,000 settings, each twice.
    let lines: String = (0..4000)
        .map(|i| format!("made up {i}:i:1\nmade up {i}:i:2\n"))
        .collect();
    let text = format!("full address:s:192.0.2.1\n{lines}");
    let files = vec![
        InputFile {
            name: "x.rdp",
            bytes: text.as_bytes(),
        };
        50
    ];
    let taken = measure(|| rdp::import(&files).unwrap());
    assert_eq!(taken.result.connections.len(), 50);
    assert!(taken.peak <= 6 * MIB, "rdp: {}", taken.peak);

    // `ssh_config`: 200 hosts that all have 2,000 keywords nobody knows.
    let names: String = (0..200).map(|i| format!(" h{i}")).collect();
    let keywords: String = (0..2000).map(|i| format!("  Madeup{i:04} x\n")).collect();
    let text = format!("Host{names}\n  HostName 192.0.2.1\n{keywords}");
    let local = LocalContext::new("alice", 1000, PathBuf::from("/home/alice"), "laptop");
    let config = SshConfig::from_text(&text, local.clone()).unwrap();
    let taken = measure(|| ssh_config::import(&config, &local));
    assert_eq!(taken.result.connections.len(), 200);
    assert!(
        taken.peak <= 200 * 32 * KIB + 2 * MIB,
        "ssh_config: {}",
        taken.peak
    );
}

/// `start`, then `part` as often as it fits into the largest file, then `end`.
fn full(start: &str, part: &str, end: &str) -> String {
    let count = (MAX_FILE_BYTES - start.len() - end.len()) / part.len();
    format!("{start}{}{end}", part.repeat(count))
}

#[test]
fn a_json_file_of_countless_entries_is_refused_before_it_is_read_in() {
    let text = full("{\"Connections\":[", "{\"a\":1},", "0]}");
    let taken = measure(|| rdm::import(text.as_bytes()));
    assert_eq!(taken.result.unwrap_err(), ImportError::TooLarge);
    assert!(taken.peak <= 64 * MIB, "{}", taken.peak);
}

#[test]
fn a_json_file_is_not_copied() {
    let description = "x".repeat(16 * KIB);
    let entry =
        format!("{{\"Name\":\"n\",\"Url\":\"192.0.2.1\",\"Description\":\"{description}\"}}");
    let text = format!("{{\"Connections\":[{}]}}", vec![entry; 500].join(","));
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), 500);
    assert!(
        taken.peak <= text.len() / 2,
        "{} for {}",
        taken.peak,
        text.len()
    );
}

#[test]
fn a_csv_file_is_read_row_by_row() {
    // A file of separators only: 256 columns in every row, none of them kept.
    let row = format!("{}\n", ",".repeat(255));
    let text = full("host\n", &row, "");
    let taken = measure(|| csv::import(text.as_bytes()).unwrap());
    assert!(taken.result.connections.is_empty());
    assert!(taken.peak <= MIB, "{}", taken.peak);
    // Columns that are not read are not held.
    let row = format!("192.0.2.1,\"{}\"\n", "x".repeat(16 * KIB));
    let text = format!("host,picture\n{}", row.repeat(500));
    let taken = measure(|| csv::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), 500);
    assert!(
        taken.peak <= text.len() / 2,
        "{} for {}",
        taken.peak,
        text.len()
    );
}

#[test]
fn an_xml_file_of_countless_elements_stays_bounded() {
    // One element is four bytes of the file, and about a hundred in memory.
    let elements = 400_000;
    let text = format!("<Connections>{}</Connections>", "<a/>".repeat(elements));
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert!(taken.result.connections.is_empty());
    assert!(taken.peak <= elements * 400, "{}", taken.peak);
}

#[test]
fn an_xml_file_of_nested_elements_with_attributes_stays_bounded() {
    // Each element in another one, so each has a list of its own for what is in it, and one for its
    // attribute. A list that is not cut to what is in it has room for four: about 600 bytes more each.
    let depth = 40;
    let nest = format!("{}{}", "<a b=\"\">".repeat(depth), "</a>".repeat(depth));
    let nests = 5_000;
    let text = format!("<Connections>{}</Connections>", nest.repeat(nests));
    let taken = measure(|| mremoteng::import(text.as_bytes(), None).unwrap());
    assert!(taken.result.connections.is_empty());
    assert!(taken.peak <= depth * nests * 320, "{}", taken.peak);
    // As many as the largest file holds: refused, before the memory is taken.
    let text = full("<Connections>", &nest, "</Connections>");
    for read in [
        |text: &[u8]| mremoteng::import(text, None),
        |text: &[u8]| rdm::import(text),
    ] {
        let taken = measure(|| read(text.as_bytes()));
        assert!(matches!(
            taken.result,
            Err(ImportError::Xml {
                problem: XmlProblem::TooLarge,
                ..
            })
        ));
        assert!(taken.peak <= 2 * MAX_XML_TREE_BYTES, "{}", taken.peak);
    }
}

#[test]
fn what_xml_values_are_copied_for_is_counted() {
    // A reference in a value makes it a copy; here each is as long as one may be.
    let value = format!("&amp;{}", "x".repeat(LONG));
    let part = format!("<a b=\"{value}\">{value}</a>");
    let text = full("<Connections>", &part, "</Connections>");
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert!(taken.peak <= 4 * text.len(), "{}", taken.peak);
}

#[test]
fn fields_deep_in_remote_desktop_manager_entries_share_their_path() {
    // 1,000 fields under ten names of 1,000 bytes each: with a path of its own, each would take
    // 10,000 bytes.
    let name = "n".repeat(1000);
    let open = format!("{{\"{name}\":").repeat(10);
    let fields: String = (0..1000).map(|i| format!(",\"f{i}\":1")).collect();
    let entry = format!(
        "{{\"Name\":\"n\",\"Url\":\"192.0.2.1\",\"deep\":{open}{{\"f\":1{fields}}}{}}}",
        "}".repeat(10)
    );
    let text = format!("{{\"Connections\":[{}]}}", vec![entry; 10].join(","));
    let taken = measure(|| rdm::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), 10);
    assert!(taken.peak <= 6 * MIB, "{}", taken.peak);
}

/// Objects, lists and long names cost a file few bytes: what they take is bounded all the same.
#[test]
fn a_json_file_of_objects_and_lists_stays_bounded() {
    for (start, part, end) in [
        ("{\"Connections\":[{", "\"a\":{\"b\":1},", "\"c\":1}]}"),
        ("{\"Connections\":[", "{\"a\":{\"b\":1}},", "{}]}"),
        ("{\"Connections\":[{\"a\":[", "1,", "1]}]}"),
        ("{\"Connections\":[{\"a\":[", "{\"b\":[1]},", "1]}]}"),
    ] {
        let text = full(start, part, end);
        let taken = measure(|| rdm::import(text.as_bytes()));
        assert!(taken.peak <= 128 * MIB, "{part}: {}", taken.peak);
        match taken.result {
            Ok(import) => assert!(import.connections.is_empty(), "{part}"),
            Err(error) => assert_eq!(error, ImportError::TooLarge, "{part}"),
        }
    }
}

#[test]
fn putty_options_that_many_connections_inherit_are_looked_through_once() {
    // Each look takes a copy without the quotes: for every connection, 300 MB.
    let long = format!("-C {}", "x ".repeat(LONG / 2));
    let text = mremoteng_folder(
        &format!("Name=\"F\" SSHOptions=\"{long}\""),
        "InheritSSHOptions=\"True\"",
    );
    let taken = measure(|| mremoteng::import(text.as_bytes(), None).unwrap());
    assert_eq!(taken.result.connections.len(), SHARING);
    shares("options", &taken, &text);
}

#[test]
fn passwords_of_a_csv_file_are_carried_up_to_a_vaults_size() {
    let mut text = String::from("host,password\n");
    for i in 0..MAX_SECRETS + 10 {
        writeln!(text, "192.0.2.1,made-up-{i:08}").unwrap();
    }
    let taken = measure(|| csv::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.secrets.len(), MAX_SECRETS);
    assert_eq!(taken.result.check(), Ok(()));
    let left_out = taken
        .result
        .connections
        .iter()
        .filter(|c| {
            c.notes.iter().any(|n| {
                matches!(
                    n,
                    Note::CredentialNotImported {
                        problem: CredentialProblem::TooMany,
                        ..
                    }
                )
            })
        })
        .count();
    assert_eq!(left_out, 10);
}

#[test]
fn a_full_import_stays_bounded() {
    // As many connections as an import holds, in the smallest file that has them.
    let text = format!("host\n{}", "a\n".repeat(MAX_ITEMS));
    let taken = measure(|| csv::import(text.as_bytes()).unwrap());
    assert_eq!(taken.result.connections.len(), MAX_ITEMS);
    assert!(taken.peak <= MAX_ITEMS * 8 * KIB, "{}", taken.peak);
}
