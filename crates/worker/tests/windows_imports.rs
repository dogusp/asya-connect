//! On Windows the worker loads no library that needs windows. Its lock keeps it from the window part of
//! the kernel, and these libraries fail to load there, which would end the worker before its `main`
//! (docs/PORT.md 3.2).
#![cfg(windows)]
// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

/// The libraries of windows, drawing and the shell.
const OF_WINDOWS: &[&str] = &[
    "user32.dll",
    "win32u.dll",
    "gdi32.dll",
    "gdi32full.dll",
    "shell32.dll",
    "ole32.dll",
];

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes")).into()
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    let value = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
    usize::try_from(value).expect("an offset")
}

/// Where in the file something is that will be at `address` in memory.
fn in_file(pe: &[u8], address: usize) -> usize {
    let header = u32_at(pe, 0x3c);
    let sections = header + 24 + u16_at(pe, header + 20);
    (0..u16_at(pe, header + 6))
        .map(|index| sections + index * 40)
        .find_map(|section| {
            let start = u32_at(pe, section + 12);
            (start..start + u32_at(pe, section + 16))
                .contains(&address)
                .then(|| u32_at(pe, section + 20) + address - start)
        })
        .expect("a section has it")
}

/// The names in one list of imported libraries: the directory's number, the length of an entry and where
/// its name is.
fn listed(pe: &[u8], directory: usize, entry: usize, name: usize) -> Vec<String> {
    let optional = u32_at(pe, 0x3c) + 24;
    assert_eq!(u16_at(pe, optional), 0x20b, "a 64-bit program");
    let address = u32_at(pe, optional + 112 + directory * 8);
    if address == 0 {
        return Vec::new();
    }
    let mut at = in_file(pe, address);
    let mut names = Vec::new();
    loop {
        let name = u32_at(pe, at + name);
        if name == 0 {
            return names;
        }
        let text: Vec<u8> = pe[in_file(pe, name)..]
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect();
        names.push(String::from_utf8_lossy(&text).to_lowercase());
        at += entry;
    }
}

#[test]
fn the_worker_needs_no_library_of_windows() {
    let pe =
        std::fs::read(env!("CARGO_BIN_EXE_asya-connect-worker")).expect("the worker executable");
    assert_eq!(&pe[u32_at(&pe, 0x3c)..][..4], b"PE\0\0");
    let mut names = listed(&pe, 1, 20, 12);
    // What is loaded at the first use.
    names.extend(listed(&pe, 13, 32, 4));
    // The reading works: every program has this one.
    assert!(names.iter().any(|name| name == "kernel32.dll"), "{names:?}");
    for library in OF_WINDOWS {
        assert!(!names.iter().any(|name| name == library), "{names:?}");
    }
}
