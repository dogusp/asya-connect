//! Opening a database of every older schema version keeps what it holds.
//!
//! Each version has a fixture, built from **a frozen copy** of that version's statements and
//! rows written by hand, never from the crate's own (later) code: a migration that changed or
//! lost what an older version wrote fails here. When version N+1 is added, the fixture of
//! version N stays as it is and a fixture for N+1 is added.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers stop at the line that failed, as tests do"
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use asya_connect_model::{
    AllowedCredential, ConfigDigest, ConnectionId, CredentialKind, CredentialName,
    CredentialService, Host, Port, PowersDigest, SecretPlace, SentCredential, SourceId,
    UsedCredential, VaultAddress, VaultCertificate, VaultMount, VaultRole, VaultSigner,
};
use asya_connect_sources::ItemPath;
use asya_connect_state::{
    Allowance, AnnouncedKey, Bell, ConnectionKey, CursorShape, DownloadFolder, FrameLimit,
    Monitors, NameClash, Once, Picture, SCHEMA_VERSION, Store, Switch, TreeRow, VaultServer,
    VncColors, WindowState,
};
use common::folder;

const SOURCE: &str = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c01";
const CONNECTION: &str = "0193b2c4-7d1e-7a3b-9c4d-5e6f7a8b9c02";

fn key() -> ConnectionKey {
    ConnectionKey::new(
        SourceId::parse(SOURCE).unwrap(),
        ConnectionId::parse(CONNECTION).unwrap(),
    )
}

/// Version 1's statements, frozen on 2026-12-22. Never edited.
const V1_FROZEN: &str = r"
CREATE TABLE recent (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    opened_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE INDEX recent_by_seq ON recent (seq);
CREATE TABLE window (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    width INTEGER NOT NULL CHECK (width BETWEEN 1 AND 32767),
    height INTEGER NOT NULL CHECK (height BETWEEN 1 AND 32767),
    maximized INTEGER NOT NULL CHECK (maximized IN (0, 1)),
    pane_width INTEGER NOT NULL CHECK (pane_width BETWEEN 0 AND 32767)
) STRICT;
CREATE TABLE current_row (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source BLOB NOT NULL CHECK (length(source) = 16),
    path TEXT NOT NULL CHECK (length(CAST(path AS BLOB)) <= 4096)
) STRICT;
CREATE TABLE tree (
    source BLOB PRIMARY KEY CHECK (length(source) = 16)
) STRICT, WITHOUT ROWID;
CREATE TABLE tree_expanded (
    source BLOB NOT NULL REFERENCES tree (source) ON DELETE CASCADE,
    path TEXT NOT NULL CHECK (length(CAST(path AS BLOB)) <= 4096),
    PRIMARY KEY (source, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE overrides (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    font_size INTEGER CHECK (font_size BETWEEN 6 AND 72),
    color_scheme TEXT CHECK (length(color_scheme) BETWEEN 1 AND 64),
    cursor_shape TEXT CHECK (cursor_shape IN ('block', 'bar', 'underline')),
    cursor_blink INTEGER CHECK (cursor_blink IN (0, 1)),
    scrollback INTEGER CHECK (scrollback BETWEEN 0 AND 100000),
    bell TEXT CHECK (bell IN ('off', 'mark-tab', 'sound')),
    copy_on_select INTEGER CHECK (copy_on_select IN (0, 1)),
    paste_line_break_question INTEGER CHECK (paste_line_break_question IN (0, 1)),
    show_hidden_files INTEGER CHECK (show_hidden_files IN (0, 1)),
    download_to TEXT CHECK (download_to IN ('downloads', 'ask', 'folder')),
    download_folder BLOB CHECK (length(download_folder) BETWEEN 1 AND 4096),
    name_clash TEXT CHECK (name_clash IN ('ask', 'keep-both', 'skip')),
    CHECK ((download_to IS 'folder') = (download_folder IS NOT NULL)),
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE TABLE switches (
    name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    value INTEGER NOT NULL CHECK (value IN (0, 1))
) STRICT, WITHOUT ROWID;
CREATE TABLE approvals (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    approved_ms INTEGER NOT NULL,
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE TABLE credential_targets (
    credential_name TEXT NOT NULL CHECK (length(credential_name) BETWEEN 1 AND 128),
    service TEXT NOT NULL CHECK (service IN ('ssh', 'rdp', 'vnc', 'rdp-gateway')),
    host TEXT NOT NULL CHECK (length(CAST(host AS BLOB)) BETWEEN 1 AND 300),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allowed_ms INTEGER NOT NULL,
    PRIMARY KEY (credential_name, service, host, port)
) STRICT, WITHOUT ROWID;
PRAGMA application_id = 1634957667;
PRAGMA user_version = 1;
";

/// Version 1's rows, frozen with it: one of each kind of state.
const V1_ROWS: &str = r"
INSERT INTO recent VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02', 1766400000000, 1);
INSERT INTO window VALUES (1, 1280, 800, 1, 264);
INSERT INTO current_row VALUES (1, x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', 'Production/web-01.toml');
INSERT INTO tree VALUES (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01');
INSERT INTO tree_expanded VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', ''),
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', 'Production');
INSERT INTO overrides VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02',
     14, 'Production red', 'bar', 1, 20000, 'sound', 0, 0, 1, 'folder',
     CAST('/home/u/Transfers' AS BLOB), 'skip');
INSERT INTO switches VALUES ('paste-line-break-question', 0);
INSERT INTO approvals VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02',
     x'0707070707070707070707070707070707070707070707070707070707070707', 1766400000000);
INSERT INTO credential_targets VALUES
    ('team-deploy', 'ssh', 'db.example.org', 22, 1766400000000);
";

/// What version 2 added, frozen on 2027-01-02. Never edited. (The lengths of `server`, `namespace` and
/// `mount` were corrected here once, on that same day and before anything was released, when the limits
/// of `crates/model` they copy were: no file with the earlier ones exists outside a test.)
const V2_FROZEN: &str = r"
CREATE TABLE certificate_targets (
    server TEXT NOT NULL CHECK (length(server) BETWEEN 1 AND 2064),
    namespace TEXT NOT NULL CHECK (length(namespace) <= 4097),
    mount TEXT NOT NULL CHECK (length(mount) BETWEEN 1 AND 4096),
    role TEXT NOT NULL CHECK (length(role) BETWEEN 1 AND 128),
    service TEXT NOT NULL CHECK (service IN ('ssh', 'rdp', 'vnc', 'rdp-gateway')),
    host TEXT NOT NULL CHECK (length(CAST(host AS BLOB)) BETWEEN 1 AND 300),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allowed_ms INTEGER NOT NULL,
    PRIMARY KEY (server, namespace, mount, role, service, host, port)
) STRICT, WITHOUT ROWID;
PRAGMA user_version = 2;
";

/// Version 2's row, frozen with it.
const V2_ROWS: &str = r"
INSERT INTO certificate_targets VALUES
    ('https://vault.example.org:8200', '', 'ssh', 'ops', 'ssh', 'db.example.org', 22,
     1767312000000);
";

/// What version 3 added, frozen on 2027-01-02. Never edited. (`credential_places`,
/// `vault_servers`, `announced` and `config_approvals` were added here on that same day, before anything
/// was released.)
const V3_FROZEN: &str = r"
CREATE TABLE remote_overrides (
    source BLOB NOT NULL CHECK (length(source) = 16),
    connection BLOB NOT NULL CHECK (length(connection) = 16),
    picture TEXT CHECK (picture IN ('automatic', 'best', 'least-data')),
    frame_limit INTEGER CHECK (frame_limit IN (15, 30)),
    wallpaper INTEGER CHECK (wallpaper IN (0, 1)),
    window_contents INTEGER CHECK (window_contents IN (0, 1)),
    animations INTEGER CHECK (animations IN (0, 1)),
    shadows INTEGER CHECK (shadows IN (0, 1)),
    monitors TEXT CHECK (monitors IN ('one', 'all', 'chosen')),
    monitor_names TEXT CHECK (length(CAST(monitor_names AS BLOB)) BETWEEN 1 AND 8208),
    shared_folder BLOB CHECK (length(shared_folder) BETWEEN 1 AND 4096),
    shared_read_only INTEGER CHECK (shared_read_only IN (0, 1)),
    colors TEXT CHECK (colors IN ('all', '256')),
    draw_pointer INTEGER CHECK (draw_pointer IN (0, 1)),
    CHECK ((monitors IS 'chosen') = (monitor_names IS NOT NULL)),
    CHECK ((shared_folder IS NULL) = (shared_read_only IS NULL)),
    PRIMARY KEY (source, connection)
) STRICT, WITHOUT ROWID;
CREATE TABLE approved_powers (
    source BLOB NOT NULL,
    connection BLOB NOT NULL,
    powers BLOB NOT NULL CHECK (length(powers) BETWEEN 1 AND 32768),
    PRIMARY KEY (source, connection),
    FOREIGN KEY (source, connection) REFERENCES approvals (source, connection) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE TABLE credential_places (
    credential_name TEXT NOT NULL,
    service TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    place BLOB NOT NULL CHECK (length(place) BETWEEN 1 AND 60000),
    PRIMARY KEY (credential_name, service, host, port),
    FOREIGN KEY (credential_name, service, host, port)
        REFERENCES credential_targets (credential_name, service, host, port) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE TABLE vault_servers (
    server TEXT NOT NULL CHECK (length(server) BETWEEN 1 AND 2064),
    namespace TEXT NOT NULL CHECK (length(namespace) <= 4097),
    authority BLOB NOT NULL CHECK (length(authority) <= 4096),
    allowed_ms INTEGER NOT NULL,
    PRIMARY KEY (server, namespace, authority)
) STRICT, WITHOUT ROWID;
CREATE TABLE unencrypted_servers (
    host TEXT NOT NULL CHECK (length(CAST(host AS BLOB)) BETWEEN 1 AND 300),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    allowed_ms INTEGER NOT NULL,
    PRIMARY KEY (host, port)
) STRICT, WITHOUT ROWID;
CREATE TABLE allowances (
    name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    allowed_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE limits_seen (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    seen_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE asked_once (
    name TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    asked_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE agent_successes (
    host TEXT NOT NULL CHECK (length(CAST(host AS BLOB)) BETWEEN 1 AND 300),
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    used_ms INTEGER NOT NULL,
    PRIMARY KEY (host, port)
) STRICT, WITHOUT ROWID;
CREATE TABLE announced (
    target TEXT NOT NULL CHECK (length(CAST(target AS BLOB)) BETWEEN 1 AND 1100),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    known BLOB NOT NULL CHECK (length(known) = 32),
    announced_ms INTEGER NOT NULL,
    PRIMARY KEY (target, fingerprint)
) STRICT, WITHOUT ROWID;
CREATE TABLE config_approvals (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    name TEXT NOT NULL UNIQUE CHECK (length(CAST(name AS BLOB)) BETWEEN 1 AND 1100),
    approved_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
PRAGMA user_version = 3;
";

/// Version 3's rows, frozen with it. What was approved is not among them: the approval of the older
/// rows has a digest nothing can be made for.
const V3_ROWS: &str = r"
INSERT INTO remote_overrides VALUES
    (x'0193b2c47d1e7a3b9c4d5e6f7a8b9c01', x'0193b2c47d1e7a3b9c4d5e6f7a8b9c02',
     'least-data', 15, 0, 1, 0, NULL, 'chosen', 'DP-1' || char(10) || 'HDMI-A-1',
     CAST('/home/u/Transfers' AS BLOB), 1, '256', 1);
INSERT INTO credential_places VALUES
    ('team-deploy', 'ssh', 'db.example.org', 22, x'016f0707070707070707070707070707070770');
INSERT INTO vault_servers VALUES ('https://vault.example.org:8200', '', x'', 1767312000000);
INSERT INTO unencrypted_servers VALUES ('kiosk.example.org', 5901, 1767312000000);
INSERT INTO allowances VALUES ('weaker-isolation', 1767312000000);
INSERT INTO limits_seen VALUES
    (x'0808080808080808080808080808080808080808080808080808080808080808', 1767312000000);
INSERT INTO asked_once VALUES ('decoder-offer', 1767312000000);
INSERT INTO agent_successes VALUES
    ('db.example.org', 22, x'0909090909090909090909090909090909090909090909090909090909090909',
     1767312000000);
INSERT INTO announced VALUES
    ('db.example.org', x'0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a',
     x'0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 1767312000000);
INSERT INTO config_approvals VALUES
    (x'0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c', 'web', 1767312000000);
";

/// The download folder in the rows.
fn transfers() -> String {
    format!("{}home/u/Transfers", common::ROOT)
}

/// Builds a database at version `version` at `path`, with its frozen rows.
fn fixture(version: u32, path: &Path) {
    match version {
        // Version 0: an empty file, as a first start leaves before SQLite writes anything.
        0 => fs::write(path, b"").unwrap(),
        1..=3 => {
            let conn = rusqlite::Connection::open(path).unwrap();
            conn.execute_batch(V1_FROZEN).unwrap();
            // The rows are as frozen; only a full path begins in its own way on Windows.
            let rows = V1_ROWS.replace("/home/u/Transfers", &transfers());
            conn.execute_batch(&rows).unwrap();
            if version >= 2 {
                conn.execute_batch(V2_FROZEN).unwrap();
                conn.execute_batch(V2_ROWS).unwrap();
            }
            if version >= 3 {
                conn.execute_batch(V3_FROZEN).unwrap();
                let rows = V3_ROWS.replace("/home/u/Transfers", &transfers());
                conn.execute_batch(&rows).unwrap();
            }
        }
        other => panic!("no fixture for version {other}: add one with the migration"),
    }
}

fn at(millis: u64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::from_millis(millis)
}

/// What the fixture of `version` must still say after opening.
fn check(version: u32, store: &Store) {
    if version == 0 {
        assert!(store.recent().unwrap().is_empty());
        assert_eq!(store.window().unwrap(), None);
        assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
        return;
    }
    let key = key();
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].key, key);
    assert_eq!(recent[0].opened, at(1_766_400_000_000));
    assert_eq!(
        store.window().unwrap(),
        Some(WindowState {
            width: 1280,
            height: 800,
            maximized: true,
            pane_width: 264
        })
    );
    assert_eq!(
        store.current_row().unwrap(),
        Some(TreeRow {
            source: key.source,
            path: ItemPath::parse("Production/web-01.toml").unwrap()
        })
    );
    let tree = store.tree(key.source).unwrap().unwrap();
    assert!(tree.is_expanded(&ItemPath::root()));
    assert!(tree.is_expanded(&ItemPath::parse("Production").unwrap()));
    assert_eq!(tree.expanded().len(), 2);
    let overrides = store.overrides(key).unwrap();
    assert_eq!(overrides.font_size.map(|size| size.pixels()), Some(14));
    assert_eq!(
        overrides.color_scheme.as_ref().map(|name| name.as_str()),
        Some("Production red")
    );
    assert_eq!(overrides.cursor_shape, Some(CursorShape::Bar));
    assert_eq!(overrides.cursor_blink, Some(true));
    assert_eq!(
        overrides.scrollback.map(|lines| lines.lines()),
        Some(20_000)
    );
    assert_eq!(overrides.bell, Some(Bell::Sound));
    assert_eq!(overrides.copy_on_select, Some(false));
    assert_eq!(overrides.paste_line_break_question, Some(false));
    assert_eq!(overrides.show_hidden_files, Some(true));
    match &overrides.download_folder {
        Some(DownloadFolder::Folder(path)) => {
            assert_eq!(path.as_path(), Path::new(&transfers()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(overrides.name_clash, Some(NameClash::Skip));
    assert!(!store.switch(Switch::PasteLineBreakQuestion).unwrap());
    assert!(
        store
            .is_approved(key, &PowersDigest::from_bytes([7; 32]))
            .unwrap()
    );
    let to_the_database = |credential| SentCredential {
        credential,
        service: CredentialService::Ssh,
        host: Host::parse("db.example.org").unwrap(),
        port: Port::SSH,
    };
    let named = UsedCredential::Named(CredentialName::new("team-deploy").unwrap());
    let named = to_the_database(named);
    // With the secret it was allowed for, which an older version did not keep: that asks again.
    let of = |entry| {
        let kind = CredentialKind::Password;
        let secret = Some(SecretPlace::Own { entry, kind });
        AllowedCredential::new(named.clone(), secret).unwrap()
    };
    let allowed = store.is_credential_allowed(&of([7; 16])).unwrap();
    assert_eq!(allowed, version >= 3);
    assert!(!store.is_credential_allowed(&of([8; 16])).unwrap());
    let kept = store.last_allowed_for(&named).unwrap().unwrap();
    assert_eq!(kept.secret.is_some(), version >= 3);
    let certificate = to_the_database(UsedCredential::Certificate(VaultCertificate {
        signer: VaultSigner {
            server: VaultAddress::new("https://vault.example.org:8200").unwrap(),
            namespace: None,
            mount: VaultMount::new("ssh").unwrap(),
        },
        role: VaultRole::new("ops").unwrap(),
    }));
    let certificate = AllowedCredential::new(certificate, None).unwrap();
    let allowed = store.is_credential_allowed(&certificate).unwrap();
    assert_eq!(
        allowed,
        version >= 2,
        "what an older version never asked is not allowed"
    );
    // An approval of an older version goes on; what it was for is not known.
    let kept = store.approval(key).unwrap();
    assert_eq!(kept.as_approval().unwrap().what, None);

    let kiosk = Host::parse("kiosk.example.org").unwrap();
    let port = Port::new(5901).unwrap();
    let remote = store.remote_overrides(key).unwrap();
    let fingerprint = store.agent_key_that_worked(&named.host, Port::SSH).unwrap();
    let weaker = store.allowance(Allowance::WeakerIsolation).unwrap();
    let vault = VaultServer {
        address: VaultAddress::new("https://vault.example.org:8200").unwrap(),
        namespace: None,
        authority: None,
    };
    let allowed = store.allowed_vault(&vault).unwrap();
    assert_eq!(allowed.is_some(), version >= 3);
    let config = ConfigDigest::from_bytes([12; 32]);
    assert_eq!(store.is_config_approved(&config).unwrap(), version >= 3);
    let announced = store.announced("db.example.org", &[10; 32]).unwrap();
    if version < 3 {
        assert!(remote.is_empty());
        assert!(!store.is_unencrypted_allowed(&kiosk, port).unwrap());
        assert!(store.is_first_time(Once::DecoderOffer).unwrap());
        assert_eq!((fingerprint, weaker, announced), (None, None, None));
        return;
    }
    assert_eq!(remote.picture, Some(Picture::LeastData));
    assert_eq!(remote.frame_limit, Some(FrameLimit::Fifteen));
    assert_eq!(remote.wallpaper, Some(false));
    assert_eq!(remote.window_contents, Some(true));
    assert_eq!(remote.animations, Some(false));
    assert_eq!(remote.shadows, None);
    let Some(Monitors::Chosen(monitors)) = &remote.monitors else {
        panic!("{:?}", remote.monitors);
    };
    let names: Vec<_> = monitors.names().iter().map(String::as_str).collect();
    assert_eq!(names, ["DP-1", "HDMI-A-1"]);
    let shared = remote.shared_folder.as_ref().unwrap();
    assert_eq!(shared.folder.as_path(), Path::new(&transfers()));
    assert!(shared.read_only);
    assert_eq!(remote.colors, Some(VncColors::Few));
    assert_eq!(remote.draw_pointer, Some(true));
    assert!(store.is_unencrypted_allowed(&kiosk, port).unwrap());
    assert!(!store.is_first_time(Once::DecoderOffer).unwrap());
    assert!(store.is_first_time(Once::KeyboardMessage).unwrap());
    assert_eq!(fingerprint, Some([9; 32]));
    assert_eq!(weaker, Some(at(1_767_312_000_000)));
    let of_the_database = AnnouncedKey {
        target: "db.example.org".to_owned(),
        fingerprint: [10; 32],
        known: [11; 32],
        announced: at(1_767_312_000_000),
    };
    assert_eq!(announced, Some(of_the_database));
    // The connection, the credential, the certificate, the host of ~/.ssh/config, the two servers, the
    // allowance, and the question that is switched off for everything and for this connection.
    assert_eq!(store.allowed().unwrap().len(), 9);
}

/// The schema's statements, as SQLite keeps them, in order.
fn statements(path: &Path) -> Vec<(String, String)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn every_version_opens_with_what_it_held() {
    for version in 0..=SCHEMA_VERSION {
        let root = folder();
        let path = root.path().join("state.sqlite");
        fixture(version, &path);
        let opened = Store::open(&path).unwrap();
        assert!(opened.recovery.is_none(), "version {version}");
        check(version, &opened.store);
        drop(opened);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let reached: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(reached, SCHEMA_VERSION, "from version {version}");
    }
}

#[test]
fn a_migrated_database_has_the_schema_of_a_new_one() {
    let fresh_root = folder();
    let fresh: PathBuf = fresh_root.path().join("state.sqlite");
    drop(Store::open(&fresh).unwrap());
    for version in 0..=SCHEMA_VERSION {
        let root = folder();
        let path = root.path().join("state.sqlite");
        fixture(version, &path);
        drop(Store::open(&path).unwrap());
        assert_eq!(
            statements(&path),
            statements(&fresh),
            "from version {version}"
        );
    }
}
