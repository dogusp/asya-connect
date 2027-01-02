//! Key files that other programs wrote, for the tests: the published ones of the libraries that
//! we read keys with. No private key lies in this repository, not even one that is public for
//! years; they are read from the package of the library, which Cargo has in its own folder.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{LazyLock, Mutex};

/// What `cargo metadata` says of this crate, its dependencies and their features.
pub(crate) static METADATA: LazyLock<serde_json::Value> = LazyLock::new(|| {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
    let run = |command: &mut Command| {
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{command:?}: {error}");
        output.stdout
    };
    // Only this system's packages: those of the others may not have been downloaded.
    let version = String::from_utf8(run(Command::new(&cargo).arg("-vV"))).unwrap();
    let host = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .unwrap();
    let output = run(Command::new(&cargo)
        .args(["metadata", "--format-version=1", "--locked"])
        .args(["--filter-platform", host, "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")));
    serde_json::from_slice(&output).unwrap()
});

/// The folders of the packages, by name.
static PACKAGES: LazyLock<HashMap<&'static str, PathBuf>> = LazyLock::new(|| {
    let packages = METADATA["packages"].as_array().unwrap();
    ["pkcs1", "pkcs8", "sec1", "ssh-key"]
        .into_iter()
        .map(|name| {
            let mut found = packages.iter().filter(|package| package["name"] == name);
            let package = found.next().unwrap();
            assert!(found.next().is_none(), "two versions of {name}");
            let manifest = PathBuf::from(package["manifest_path"].as_str().unwrap());
            (name, manifest.parent().unwrap().join("tests/examples"))
        })
        .collect()
});

/// `package/file`, of the package's `tests/examples`. Each is read once and stays.
pub(crate) fn vector(name: &'static str) -> &'static [u8] {
    static READ: Mutex<Option<HashMap<&'static str, &'static [u8]>>> = Mutex::new(None);

    let (package, file) = name.split_once('/').unwrap();
    let path = PACKAGES[package].join(file);
    let mut read = READ.lock().unwrap();
    read.get_or_insert_default().entry(name).or_insert_with(|| {
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        Box::leak(bytes.into_boxed_slice())
    })
}
