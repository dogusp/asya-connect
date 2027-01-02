//! Unit tests of the store's behaviour, in memory, and of its schema.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asya_connect_hostkeys::{ProvenKey, PublicKey, Snapshot, Source, Target, verify_proof};
use asya_connect_model::{
    AllowedBySaving, AllowedCredential, ChosenCredential, ConfigDigest, Connection, ConnectionId,
    ConnectionIndex, CredentialKind, CredentialName, CredentialService, FieldName, Host, KvPath,
    LimitsDigest, Name, Port, PowerKind, Powers, PowersDigest, Protocol, ProxyCommand, SecretPlace,
    SentCredential, Settings, SourceId, Standing, UsedCredential, VaultAddress, VaultCertificate,
    VaultMount, VaultNamespace, VaultRole, VaultSecret, VaultSigner, WasApproved,
};
use asya_connect_sources::{ItemPath, StaysApproved};

use crate::*;

fn store() -> Store {
    Store::in_memory().unwrap()
}

fn key() -> ConnectionKey {
    ConnectionKey::new(SourceId::generate(), ConnectionId::generate())
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_766_000_000 + seconds)
}

fn path(text: &str) -> ItemPath {
    ItemPath::parse(text).unwrap()
}

/// Powers that are others for each `n`: a proxy command.
fn powers(n: u8) -> Powers {
    with_command(&format!("relay-{n} %h %p"))
}

fn with_command(command: &str) -> Powers {
    let mut connection = Connection::new(
        Name::new("web-01").unwrap(),
        Host::parse("web-01.example.org").unwrap(),
        Protocol::Ssh,
    );
    if let Settings::Ssh(ssh) = &mut connection.settings {
        ssh.proxy_command = Some(ProxyCommand::new(command).unwrap());
    }
    connection
        .effective(&[])
        .powers(SourceId::generate(), &ConnectionIndex::default())
}

fn digest(n: u8) -> PowersDigest {
    powers(n).digest()
}

/// Every table and column of the schema, with its declared type. A new column is added here in
/// the same change as its migration, after checking it cannot hold a secret.
const SCHEMA: &[(&str, &[(&str, &str)])] = &[
    (
        "agent_successes",
        &[
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("fingerprint", "BLOB"),
            ("used_ms", "INTEGER"),
        ],
    ),
    ("allowances", &[("name", "TEXT"), ("allowed_ms", "INTEGER")]),
    (
        "announced",
        &[
            ("target", "TEXT"),
            ("fingerprint", "BLOB"),
            ("known", "BLOB"),
            ("announced_ms", "INTEGER"),
        ],
    ),
    (
        "approvals",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("digest", "BLOB"),
            ("approved_ms", "INTEGER"),
        ],
    ),
    (
        "approved_powers",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("powers", "BLOB"),
        ],
    ),
    ("asked_once", &[("name", "TEXT"), ("asked_ms", "INTEGER")]),
    (
        "certificate_targets",
        &[
            ("server", "TEXT"),
            ("namespace", "TEXT"),
            ("mount", "TEXT"),
            ("role", "TEXT"),
            ("service", "TEXT"),
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("allowed_ms", "INTEGER"),
        ],
    ),
    (
        "config_approvals",
        &[
            ("digest", "BLOB"),
            ("name", "TEXT"),
            ("approved_ms", "INTEGER"),
        ],
    ),
    (
        "credential_places",
        &[
            ("credential_name", "TEXT"),
            ("service", "TEXT"),
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("place", "BLOB"),
        ],
    ),
    (
        "credential_targets",
        &[
            ("credential_name", "TEXT"),
            ("service", "TEXT"),
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("allowed_ms", "INTEGER"),
        ],
    ),
    (
        "current_row",
        &[("id", "INTEGER"), ("source", "BLOB"), ("path", "TEXT")],
    ),
    ("limits_seen", &[("digest", "BLOB"), ("seen_ms", "INTEGER")]),
    (
        "overrides",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("font_size", "INTEGER"),
            ("color_scheme", "TEXT"),
            ("cursor_shape", "TEXT"),
            ("cursor_blink", "INTEGER"),
            ("scrollback", "INTEGER"),
            ("bell", "TEXT"),
            ("copy_on_select", "INTEGER"),
            ("paste_line_break_question", "INTEGER"),
            ("show_hidden_files", "INTEGER"),
            ("download_to", "TEXT"),
            ("download_folder", "BLOB"),
            ("name_clash", "TEXT"),
        ],
    ),
    (
        "recent",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("opened_ms", "INTEGER"),
            ("seq", "INTEGER"),
        ],
    ),
    (
        "remote_overrides",
        &[
            ("source", "BLOB"),
            ("connection", "BLOB"),
            ("picture", "TEXT"),
            ("frame_limit", "INTEGER"),
            ("wallpaper", "INTEGER"),
            ("window_contents", "INTEGER"),
            ("animations", "INTEGER"),
            ("shadows", "INTEGER"),
            ("monitors", "TEXT"),
            ("monitor_names", "TEXT"),
            ("shared_folder", "BLOB"),
            ("shared_read_only", "INTEGER"),
            ("colors", "TEXT"),
            ("draw_pointer", "INTEGER"),
        ],
    ),
    ("switches", &[("name", "TEXT"), ("value", "INTEGER")]),
    ("tree", &[("source", "BLOB")]),
    ("tree_expanded", &[("source", "BLOB"), ("path", "TEXT")]),
    (
        "unencrypted_servers",
        &[
            ("host", "TEXT"),
            ("port", "INTEGER"),
            ("allowed_ms", "INTEGER"),
        ],
    ),
    (
        "vault_servers",
        &[
            ("server", "TEXT"),
            ("namespace", "TEXT"),
            ("authority", "BLOB"),
            ("allowed_ms", "INTEGER"),
        ],
    ),
    (
        "window",
        &[
            ("id", "INTEGER"),
            ("width", "INTEGER"),
            ("height", "INTEGER"),
            ("maximized", "INTEGER"),
            ("pane_width", "INTEGER"),
        ],
    ),
];

fn raw(store: &Store) -> std::sync::MutexGuard<'_, rusqlite::Connection> {
    store.conn.lock().unwrap()
}

fn schema_of(conn: &rusqlite::Connection) -> Vec<(String, Vec<(String, String)>)> {
    let mut tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables.retain(|name| !name.starts_with("sqlite_"));
    tables
        .into_iter()
        .map(|table| {
            let columns = conn
                .prepare("SELECT name, type FROM pragma_table_info(?1) ORDER BY cid")
                .unwrap()
                .query_map([&table], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (table, columns)
        })
        .collect()
}

#[test]
fn no_column_can_hold_a_secret() {
    let store = store();
    let found = schema_of(&raw(&store));
    let expected: Vec<(String, Vec<(String, String)>)> = SCHEMA
        .iter()
        .map(|(table, columns)| {
            (
                (*table).to_owned(),
                columns
                    .iter()
                    .map(|(name, kind)| ((*name).to_owned(), (*kind).to_owned()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        found, expected,
        "the schema changed: review it for secrets, then update SCHEMA"
    );
    for (table, columns) in &found {
        for name in std::iter::once(table).chain(columns.iter().map(|(name, _)| name)) {
            for word in [
                "password",
                "passphrase",
                "secret",
                "token",
                "private",
                "key",
                "pin",
                "otp",
            ] {
                assert!(
                    !name.contains(word),
                    "{table}.{name} is named like a secret"
                );
            }
        }
    }
}

#[test]
fn the_store_is_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<Store>();
}

#[test]
fn bounds_are_checked_by_the_schema_too() {
    let store = store();
    let conn = raw(&store);
    let source = [1_u8; 16];
    for sql in [
        "INSERT INTO overrides (source, connection, font_size) VALUES (?1, ?1, 5)",
        "INSERT INTO overrides (source, connection, scrollback) VALUES (?1, ?1, 100001)",
        "INSERT INTO overrides (source, connection, bell) VALUES (?1, ?1, 'loud')",
        "INSERT INTO overrides (source, connection, download_to) VALUES (?1, ?1, 'folder')",
        "INSERT INTO approvals (source, connection, digest, approved_ms) VALUES (?1, ?1, ?1, 0)",
        "INSERT INTO recent (source, connection, opened_ms, seq) VALUES (x'01', ?1, 0, 1)",
        "INSERT INTO window (id, width, height, maximized, pane_width) VALUES (1, 0, 1, 0, 0)",
        "INSERT INTO window (id, width, height, maximized, pane_width) VALUES (2, 1, 1, 0, 0)",
        "INSERT INTO switches (name, value) VALUES ('x', 2)",
        "INSERT INTO current_row (id, source, path) VALUES (1, ?1, zeroblob(10))",
        "INSERT INTO remote_overrides (source, connection, frame_limit) VALUES (?1, ?1, 60)",
        "INSERT INTO remote_overrides (source, connection, monitors) VALUES (?1, ?1, 'chosen')",
        "INSERT INTO remote_overrides (source, connection, shared_folder) VALUES (?1, ?1, ?1)",
        "INSERT INTO approved_powers (source, connection, powers) VALUES (?1, ?1, ?1)",
        "INSERT INTO unencrypted_servers (host, port, allowed_ms) VALUES ('a', 0, 0)",
        "INSERT INTO credential_places (credential_name, service, host, port, place)
         VALUES ('a', 'ssh', 'a', 22, ?1)",
        "INSERT INTO vault_servers (server, namespace, authority, allowed_ms) VALUES ('', '', ?1, 0)",
        "INSERT INTO limits_seen (digest, seen_ms) VALUES (?1, 0)",
        "INSERT INTO agent_successes (host, port, fingerprint, used_ms) VALUES ('a', 22, ?1, 0)",
        "INSERT INTO announced (target, fingerprint, known, announced_ms)
         VALUES ('a', zeroblob(32), ?1, 0)",
        "INSERT INTO announced (target, fingerprint, known, announced_ms)
         VALUES ('', zeroblob(32), zeroblob(32), 0)",
        "INSERT INTO config_approvals (digest, name, approved_ms) VALUES (?1, 'a', 0)",
        "INSERT INTO config_approvals (digest, name, approved_ms) VALUES (zeroblob(32), '', 0)",
    ] {
        let params: &[&dyn rusqlite::ToSql] = if sql.contains("?1") { &[&source] } else { &[] };
        assert!(conn.execute(sql, params).is_err(), "accepted: {sql}");
    }
    let long = "a".repeat(4097);
    assert!(
        conn.execute(
            "INSERT INTO current_row (id, source, path) VALUES (1, ?1, ?2)",
            rusqlite::params![source, long],
        )
        .is_err()
    );
}

#[test]
fn triggers_written_into_the_file_do_not_run() {
    let store = store();
    raw(&store)
        .execute_batch(
            "CREATE TRIGGER planted AFTER INSERT ON recent BEGIN
                 INSERT INTO switches (name, value) VALUES ('paste-line-break-question', 0);
             END;",
        )
        .unwrap();
    store.record_opened(key(), at(0)).unwrap();
    assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
}

#[test]
fn recent_connections_are_newest_first_and_bounded() {
    let store = store();
    let keys: Vec<ConnectionKey> = (0..MAX_RECENT + 5).map(|_| key()).collect();
    for (n, key) in keys.iter().enumerate() {
        store.record_opened(*key, at(n as u64)).unwrap();
    }
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), MAX_RECENT);
    assert_eq!(recent[0].key, keys[MAX_RECENT + 4]);
    assert_eq!(recent[0].opened, at((MAX_RECENT + 4) as u64));
    assert_eq!(recent[MAX_RECENT - 1].key, keys[5]);
    // Opening one again puts it first, once, even with an earlier clock.
    store.record_opened(keys[10], at(0)).unwrap();
    let recent = store.recent().unwrap();
    assert_eq!(recent.len(), MAX_RECENT);
    assert_eq!(recent[0].key, keys[10]);
    assert_eq!(recent[0].opened, at(0));
    assert_eq!(recent.iter().filter(|r| r.key == keys[10]).count(), 1);
    assert!(store.forget_recent(keys[10]).unwrap());
    assert!(!store.forget_recent(keys[10]).unwrap());
    assert_eq!(store.recent().unwrap().len(), MAX_RECENT - 1);
}

#[test]
fn times_before_1970_are_kept_as_1970() {
    let store = store();
    let key = key();
    store
        .record_opened(key, UNIX_EPOCH - Duration::from_secs(5))
        .unwrap();
    assert_eq!(store.recent().unwrap()[0].opened, UNIX_EPOCH);
}

#[test]
fn the_window_round_trips_and_refuses_bad_sizes() {
    let store = store();
    assert_eq!(store.window().unwrap(), None);
    let state = WindowState {
        width: 1280,
        height: 800,
        maximized: true,
        pane_width: 264,
    };
    store.save_window(&state).unwrap();
    assert_eq!(store.window().unwrap(), Some(state));
    let bad = WindowState { width: 0, ..state };
    assert!(matches!(
        store.save_window(&bad),
        Err(StateError::Invalid(InvalidValue::WindowSide))
    ));
    assert_eq!(store.window().unwrap(), Some(state));
}

#[test]
fn the_current_row_round_trips() {
    let store = store();
    assert_eq!(store.current_row().unwrap(), None);
    let row = TreeRow {
        source: SourceId::generate(),
        path: path("Production/web-01.toml"),
    };
    store.save_current_row(Some(&row)).unwrap();
    assert_eq!(store.current_row().unwrap(), Some(row.clone()));
    let section = TreeRow {
        source: row.source,
        path: ItemPath::root(),
    };
    store.save_current_row(Some(&section)).unwrap();
    assert_eq!(store.current_row().unwrap(), Some(section));
    store.save_current_row(None).unwrap();
    assert_eq!(store.current_row().unwrap(), None);
}

#[test]
fn the_tree_is_saved_per_source_and_replaced_whole() {
    let store = store();
    let (one, two) = (SourceId::generate(), SourceId::generate());
    assert_eq!(store.tree(one).unwrap(), None);
    // Saved with nothing expanded is not the same as never saved.
    store.save_tree(one, &TreeState::new()).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(TreeState::new()));
    let state =
        TreeState::from_expanded([ItemPath::root(), path("Production"), path("Production/Web")])
            .unwrap();
    store.save_tree(one, &state).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(state));
    assert_eq!(store.tree(two).unwrap(), None);
    let smaller = TreeState::from_expanded([path("Staging")]).unwrap();
    store.save_tree(one, &smaller).unwrap();
    assert_eq!(store.tree(one).unwrap(), Some(smaller));
}

fn full_overrides() -> Overrides {
    Overrides {
        font_size: Some(FontSize::new(13).unwrap()),
        color_scheme: Some(SchemeName::new("Production red").unwrap()),
        cursor_shape: Some(CursorShape::Underline),
        cursor_blink: Some(true),
        scrollback: Some(Scrollback::new(0).unwrap()),
        bell: Some(Bell::Sound),
        copy_on_select: Some(false),
        paste_line_break_question: Some(false),
        show_hidden_files: Some(true),
        download_folder: Some(DownloadFolder::Folder(
            FullPath::new(if cfg!(windows) {
                "C:\\Users\\u\\Transfers"
            } else {
                "/home/u/Transfers"
            })
            .unwrap(),
        )),
        name_clash: Some(NameClash::KeepBoth),
    }
}

#[test]
fn overrides_round_trip_and_empty_ones_are_removed() {
    let store = store();
    let key = key();
    assert_eq!(store.overrides(key).unwrap(), Overrides::default());
    let overrides = full_overrides();
    store.save_overrides(key, &overrides).unwrap();
    assert_eq!(store.overrides(key).unwrap(), overrides);
    for folder in [DownloadFolder::Downloads, DownloadFolder::AskEveryTime] {
        let changed = Overrides {
            download_folder: Some(folder),
            ..overrides.clone()
        };
        store.save_overrides(key, &changed).unwrap();
        assert_eq!(store.overrides(key).unwrap(), changed);
    }
    store.save_overrides(key, &Overrides::default()).unwrap();
    assert_eq!(store.overrides(key).unwrap(), Overrides::default());
    let rows: i64 = raw(&store)
        .query_row("SELECT count(*) FROM overrides", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn the_paste_question_is_the_connections_then_the_users_then_yes() {
    let store = store();
    let (asked, quiet) = (key(), key());
    assert!(store.switch(Switch::PasteLineBreakQuestion).unwrap());
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    let off = Overrides {
        paste_line_break_question: Some(false),
        ..Overrides::default()
    };
    store.save_overrides(quiet, &off).unwrap();
    assert!(!store.asks_before_line_break_paste(quiet).unwrap());
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    store
        .set_switch(Switch::PasteLineBreakQuestion, false)
        .unwrap();
    assert!(!store.asks_before_line_break_paste(asked).unwrap());
    let on = Overrides {
        paste_line_break_question: Some(true),
        ..Overrides::default()
    };
    store.save_overrides(asked, &on).unwrap();
    assert!(store.asks_before_line_break_paste(asked).unwrap());
    // Another override without the question follows the switch.
    let font = Overrides {
        font_size: Some(FontSize::new(20).unwrap()),
        ..Overrides::default()
    };
    store.save_overrides(quiet, &font).unwrap();
    assert!(!store.asks_before_line_break_paste(quiet).unwrap());
    store
        .set_switch(Switch::PasteLineBreakQuestion, true)
        .unwrap();
    assert!(store.asks_before_line_break_paste(quiet).unwrap());
}

#[test]
fn an_approval_answers_only_for_its_digest_and_can_be_withdrawn() {
    let store = store();
    let key = key();
    assert!(!store.is_approved(key, &digest(1)).unwrap());
    assert_eq!(store.approval(key).unwrap(), KeptApproval::Never);
    store.approve(key, &powers(1), at(7)).unwrap();
    assert!(store.is_approved(key, &digest(1)).unwrap());
    assert!(!store.is_approved(key, &digest(2)).unwrap());
    assert_eq!(
        store.approval(key).unwrap(),
        KeptApproval::Approved(Approval {
            digest: digest(1),
            what: WasApproved::from_bytes(&powers(1).to_bytes()),
            approved: at(7)
        })
    );
    // Approving other powers replaces the approval: the old digest no longer answers.
    store.approve(key, &powers(2), at(8)).unwrap();
    assert!(!store.is_approved(key, &digest(1)).unwrap());
    assert!(store.is_approved(key, &digest(2)).unwrap());
    assert!(store.withdraw(key).unwrap());
    assert!(!store.withdraw(key).unwrap());
    assert!(!store.is_approved(key, &digest(2)).unwrap());
    assert_eq!(store.approval(key).unwrap(), KeptApproval::Withdrawn);
}

/// After a Withdraw somebody takes the jump host or the list of revoked keys out of the file: what is
/// left asks for nothing, and is still asked about.
#[test]
fn a_withdrawn_approval_is_not_the_same_as_none() {
    let store = store();
    let key = key();
    let mut none = powers(1);
    none.proxy_command = None;
    let stored = || store.approval(key).unwrap().standing();
    assert!(none.approved_by(stored()), "nobody was ever asked");
    // There is nothing to withdraw.
    assert!(!store.withdraw(key).unwrap());
    assert!(none.approved_by(stored()));

    store.approve(key, &powers(1), at(1)).unwrap();
    let all = store.allowed().unwrap();
    store.withdraw(key).unwrap();
    assert_eq!(stored(), Standing::Withdrawn);
    assert!(store.approval(key).unwrap().as_approval().is_none());
    assert!(!none.approved_by(stored()));
    assert!(!powers(1).approved_by(stored()));
    assert!(!store.is_approved(key, &none.digest()).unwrap());
    // Not even by who asks for what stands in the mark's place.
    let mark = PowersDigest::from_bytes([0; 32]);
    assert!(!store.is_approved(key, &mark).unwrap());
    assert!(store.allowed().unwrap().is_empty(), "it allows nothing");
    assert_eq!(count(&store, "approved_powers"), 0);

    // Undo brings the approval back, with its time.
    store.allow_again(&all).unwrap();
    assert_eq!(store.allowed().unwrap(), all);
    // An approval takes the mark's place, one of no powers too.
    store.withdraw(key).unwrap();
    store.approve(key, &none, at(2)).unwrap();
    assert!(none.approved_by(stored()));
    // It stays when the file only vanished, and goes with a connection that was deleted here.
    store.withdraw(key).unwrap();
    store.forget_connection(key, Gone::Vanished).unwrap();
    assert_eq!(stored(), Standing::Withdrawn);
    store.forget_connection(key, Gone::DeletedHere).unwrap();
    assert_eq!(stored(), Standing::Never);
}

/// Somebody takes the file of an approved connection away and puts it back without its powers.
#[test]
fn an_approval_outlives_a_file_that_vanished() {
    let store = store();
    let key = key();
    store.approve(key, &powers(1), at(1)).unwrap();
    store.record_opened(key, at(1)).unwrap();
    store.save_overrides(key, &full_overrides()).unwrap();
    store.save_remote_overrides(key, &full_remote()).unwrap();
    store.forget_connection(key, Gone::Vanished).unwrap();
    assert!(store.recent().unwrap().is_empty());
    assert!(store.overrides(key).unwrap().is_empty());
    assert!(store.remote_overrides(key).unwrap().is_empty());
    let standing = store.approval(key).unwrap().standing();
    assert!(powers(1).approved_by(standing), "it came back as it was");
    let mut none = powers(1);
    none.proxy_command = None;
    assert!(!none.approved_by(standing), "it came back changed");
}

/// `credential` sent to a service of a host.
fn sent(
    credential: &UsedCredential,
    service: CredentialService,
    host: &str,
    port: u16,
) -> SentCredential {
    SentCredential {
        credential: credential.clone(),
        service,
        host: Host::parse(host).unwrap(),
        port: Port::new(port).unwrap(),
    }
}

/// An entry of the own vault.
fn entry(n: u8) -> SecretPlace {
    SecretPlace::Own {
        entry: [n; 16],
        kind: CredentialKind::Password,
    }
}

/// What is asked and allowed: a name leads to the first entry.
fn known(sent: &SentCredential) -> AllowedCredential {
    AllowedCredential::new(sent.clone(), Some(entry(1))).unwrap()
}

/// [`known`], as a save allows a name that was typed.
fn typed_name(sent: &SentCredential) -> ChosenCredential {
    ChosenCredential {
        allow: known(sent),
        went_on_from: None,
    }
}

fn named(name: &str) -> UsedCredential {
    UsedCredential::Named(CredentialName::new(name).unwrap())
}

fn certificate(server: &str, namespace: Option<&str>, mount: &str, role: &str) -> UsedCredential {
    UsedCredential::Certificate(VaultCertificate {
        signer: VaultSigner {
            server: VaultAddress::new(server).unwrap(),
            namespace: namespace.map(|text| VaultNamespace::new(text).unwrap()),
            mount: VaultMount::new(mount).unwrap(),
        },
        role: VaultRole::new(role).unwrap(),
    })
}

/// The table takes what the types take.
#[test]
fn the_longest_vault_is_remembered() {
    let text = |max: usize| "a".repeat(max);
    let used = certificate(
        &text(VaultAddress::MAX_CHARS),
        Some(&text(VaultNamespace::MAX_CHARS)),
        &text(VaultMount::MAX_CHARS),
        &text(VaultRole::MAX_CHARS),
    );
    let sent = sent(&used, CredentialService::Ssh, "db.example.org", 22);
    let store = store();
    assert!(!store.is_credential_allowed(&known(&sent)).unwrap());
    store.allow_credential(&known(&sent), at(1)).unwrap();
    assert!(store.is_credential_allowed(&known(&sent)).unwrap());
}

#[test]
fn credentials_are_allowed_per_service_host_and_port() {
    let ssh = CredentialService::Ssh;
    let vault = "https://vault.example.org:8200";
    // A credential, and a role of a Vault: each with others that are not the same.
    for (used, others) in [
        (
            named("team-deploy"),
            vec![
                named("team-admin"),
                certificate(vault, None, "ssh", "team-deploy"),
            ],
        ),
        (
            certificate(vault, None, "ssh", "ops"),
            vec![
                named("ops"),
                certificate(vault, None, "ssh", "admin"),
                certificate(vault, None, "ssh-prod", "ops"),
                certificate(vault, Some("team"), "ssh", "ops"),
                certificate("https://vault.example.net:8200", None, "ssh", "ops"),
            ],
        ),
        (
            certificate(vault, Some("team"), "ssh", "ops"),
            vec![
                certificate(vault, None, "ssh", "ops"),
                certificate(vault, Some("other"), "ssh", "ops"),
            ],
        ),
    ] {
        let store = store();
        let allowed = sent(&used, ssh, "DB.example.org", 22);
        assert!(!store.is_credential_allowed(&known(&allowed)).unwrap());
        store.allow_credential(&known(&allowed), at(1)).unwrap();
        // The same target, its name in another case.
        let lower = sent(&used, ssh, "db.example.org", 22);
        assert!(store.is_credential_allowed(&known(&lower)).unwrap());
        // Anything else asks again: another port of the same host (a server someone else runs
        // there), another service, another name (`db.` is not `db` under search domains), another
        // credential.
        let mut asked = vec![
            sent(&used, ssh, "db.example.org", 2222),
            sent(&used, CredentialService::Rdp, "db.example.org", 22),
            sent(&used, CredentialService::RdpGateway, "db.example.org", 22),
            sent(&used, ssh, "db.example.org.", 22),
        ];
        asked.extend(others.iter().map(|o| sent(o, ssh, "db.example.org", 22)));
        for other in &asked {
            assert!(
                !store.is_credential_allowed(&known(other)).unwrap(),
                "{other:?}"
            );
        }
        let address = sent(&used, CredentialService::Vnc, "2001:DB8::1", 5901);
        store.allow_credential(&known(&address), at(2)).unwrap();
        let other_port = sent(&used, ssh, "db.example.org", 2200);
        store.allow_credential(&known(&other_port), at(3)).unwrap();
        // Another credential's use is not in the list.
        let elsewhere = sent(&others[0], ssh, "db.example.org", 22);
        store.allow_credential(&known(&elsewhere), at(4)).unwrap();
        let of = |sent: SentCredential, second| CredentialUse {
            secret: known(&sent).secret().cloned(),
            sent,
            allowed: at(second),
        };
        assert_eq!(
            store.credential_uses(&used).unwrap(),
            [
                of(sent(&used, CredentialService::Vnc, "2001:db8::1", 5901), 2),
                of(lower.clone(), 1),
                of(other_port.clone(), 3),
            ]
        );
        // Allowed again: one row, with the later time.
        store.allow_credential(&known(&other_port), at(5)).unwrap();
        let uses = store.credential_uses(&used).unwrap();
        assert_eq!(uses.len(), 3);
        assert_eq!(uses[2], of(other_port.clone(), 5));

        assert!(store.withdraw_credential(&lower).unwrap());
        assert!(!store.is_credential_allowed(&known(&allowed)).unwrap());
        assert!(!store.withdraw_credential(&lower).unwrap());
        // The other port is still allowed, and so is the other credential: withdrawing is as narrow
        // as allowing.
        assert!(store.is_credential_allowed(&known(&other_port)).unwrap());
        assert!(store.is_credential_allowed(&known(&elsewhere)).unwrap());
    }
}

/// The name `bank` was allowed for a server, and then leads to another secret.
#[test]
fn a_permission_is_gone_when_the_name_leads_elsewhere() {
    let store = store();
    let bank = sent(&named("bank"), CredentialService::Ssh, "db.example.org", 22);
    let text = |max: usize| "\u{1F511}".repeat(max);
    let place = |address: &str, kind| {
        SecretPlace::HashiCorpVault(Box::new(VaultSecret {
            server: VaultAddress::new(address).unwrap(),
            namespace: Some(VaultNamespace::new("a".repeat(4097)).unwrap()),
            mount: VaultMount::new("a".repeat(4096)).unwrap(),
            path: KvPath::new("a".repeat(4096)).unwrap(),
            field: FieldName::new("a".repeat(256)).unwrap(),
            user_field: Some(FieldName::new("a".repeat(256)).unwrap()),
            kind,
        }))
    };
    let text_of = |user: Option<&str>| {
        let SecretPlace::HashiCorpVault(mut secret) =
            place("https://vault.example.org", CredentialKind::Password)
        else {
            panic!("a secret of a Vault");
        };
        secret.user_field = user.map(|user| FieldName::new(user).unwrap());
        SecretPlace::HashiCorpVault(secret)
    };
    // Every text as long as its type takes it, in characters of four bytes: it fits the column.
    let longest_place = SecretPlace::HashiCorpVault(Box::new(VaultSecret {
        server: VaultAddress::new(text(VaultAddress::MAX_CHARS)).unwrap(),
        namespace: Some(VaultNamespace::new(text(VaultNamespace::MAX_CHARS)).unwrap()),
        mount: VaultMount::new(text(VaultMount::MAX_CHARS)).unwrap(),
        path: KvPath::new(text(KvPath::MAX_CHARS)).unwrap(),
        field: FieldName::new(text(FieldName::MAX_CHARS)).unwrap(),
        user_field: Some(FieldName::new(text(FieldName::MAX_CHARS)).unwrap()),
        kind: CredentialKind::Password,
    }));
    let longest = VaultAddress::MAX_CHARS;
    let places = [
        entry(1),
        entry(2),
        SecretPlace::Own {
            entry: [1; 16],
            kind: CredentialKind::SshKey,
        },
        place("https://vault.example.org", CredentialKind::Password),
        place(&text(longest), CredentialKind::Password),
        place(&text(longest), CredentialKind::SshKey),
        text_of(None),
        text_of(Some("user")),
        longest_place,
    ];
    let of =
        |place: &SecretPlace| AllowedCredential::new(bank.clone(), Some(place.clone())).unwrap();
    assert_eq!(store.last_allowed_for(&bank).unwrap(), None);
    for (at_second, allowed) in (1..).zip(&places) {
        store.allow_credential(&of(allowed), at(at_second)).unwrap();
        for asked in &places {
            let counts = store.is_credential_allowed(&of(asked)).unwrap();
            assert_eq!(counts, asked == allowed);
        }
        // The question can say that it was allowed for another one, and for which.
        let kept = CredentialUse {
            sent: bank.clone(),
            secret: Some(allowed.clone()),
            allowed: at(at_second),
        };
        let permission = store.last_allowed_for(&bank).unwrap();
        assert_eq!(permission, Some(kept.clone()));
        let uses = store.credential_uses(&named("bank")).unwrap();
        assert_eq!(uses, [kept]);
        assert_eq!(count(&store, "credential_places"), 1);
    }
    // Undo brings it back for the secret it was for.
    let all = store.allowed().unwrap();
    store.withdraw_credential(&bank).unwrap();
    assert_eq!(count(&store, "credential_places"), 0);
    store.allow_again(&all).unwrap();
    assert_eq!(store.allowed().unwrap(), all);

    // One without a place, or with one nobody can read, allows nothing.
    for broken in [
        "UPDATE credential_places SET place = x'00'",
        "DELETE FROM credential_places",
    ] {
        raw(&store).execute(broken, []).unwrap();
        for place in &places {
            assert!(!store.is_credential_allowed(&of(place)).unwrap());
        }
        let kept = store.last_allowed_for(&bank).unwrap().unwrap();
        assert_eq!(kept.secret, None);
    }
}

#[test]
fn a_vault_is_allowed_by_its_address_namespace_and_authority() {
    let store = store();
    let root = if cfg!(windows) { "C:\\" } else { "/" };
    let server = |address: &str, namespace: Option<&str>, file: Option<&str>| VaultServer {
        address: VaultAddress::new(address).unwrap(),
        namespace: namespace.map(|text| VaultNamespace::new(text).unwrap()),
        authority: file.map(|file| FullPath::new(format!("{root}{file}")).unwrap()),
    };
    let servers = [
        server("https://vault.example.org", None, None),
        server("https://vault.example.org", None, Some("ca.pem")),
        server("https://vault.example.org", Some("team"), None),
        server("https://vault.example.net", None, None),
    ];
    for allowed in &servers {
        assert_eq!(store.allowed_vault(allowed).unwrap(), None);
        let open = store.allow_vault(allowed, at(1)).unwrap();
        assert_eq!(open.server(), allowed);
        for asked in &servers {
            let found = store.allowed_vault(asked).unwrap();
            let expected = (asked == allowed).then(|| open.clone());
            assert_eq!(found, expected);
        }
        let all = store.allowed().unwrap();
        let item = AllowedItem::Vault {
            server: allowed.clone(),
            allowed: at(1),
        };
        assert_eq!(all, [item]);
        let withdrawn = store.withdraw_all(&all).unwrap();
        assert_eq!(withdrawn.len(), 1);
        assert!(withdrawn[0].was_allowed() && withdrawn[0].ends(&open));
        assert_eq!(store.allowed_vault(allowed).unwrap(), None);
        store.allow_again(&all).unwrap();
        assert_eq!(store.allowed().unwrap(), all);
        // A sign-in that is open ends, also when another window withdrew it before; one to another
        // server goes on.
        for was_allowed in [true, false] {
            let withdrawn = store.withdraw_vault(allowed).unwrap();
            assert_eq!(withdrawn.was_allowed(), was_allowed);
            assert_eq!(withdrawn.server(), allowed);
            assert!(withdrawn.ends(&open));
            for other in servers.iter().filter(|other| *other != allowed) {
                assert!(!withdrawn.ends(&AllowedVault::of(other)));
            }
        }
    }
}

/// A question that is switched off is a permission like the others.
#[test]
fn questions_that_are_off_are_listed_and_can_be_asked_again() {
    let store = store();
    let (quiet, other) = (key(), key());
    store.save_overrides(other, &full_overrides()).unwrap();
    let own = Overrides {
        paste_line_break_question: Some(false),
        font_size: Some(FontSize::new(12).unwrap()),
        ..Overrides::default()
    };
    store.save_overrides(quiet, &own).unwrap();
    let asks = Overrides {
        paste_line_break_question: Some(true),
        ..own.clone()
    };
    store.save_overrides(other, &asks).unwrap();
    store.set_switch(Switch::AgentUseQuestion, false).unwrap();
    store
        .set_switch(Switch::PasteLineBreakQuestion, false)
        .unwrap();
    let off = |switch, connection| AllowedItem::QuestionOff { switch, connection };
    let all = store.allowed().unwrap();
    assert_eq!(
        all,
        [
            off(Switch::PasteLineBreakQuestion, None),
            off(Switch::AgentUseQuestion, None),
            off(Switch::PasteLineBreakQuestion, Some(quiet)),
        ]
    );
    durabilities(&store);
    store.withdraw_all(&all).unwrap();
    assert_eq!(durabilities(&store), [crate::store::Durability::OnDisk]);
    assert!(store.allowed().unwrap().is_empty());
    assert!(
        Switch::ALL
            .iter()
            .all(|switch| store.switch(*switch).unwrap())
    );
    assert!(store.asks_before_line_break_paste(quiet).unwrap());
    // Only the question: the rest of the connection's own choices stay, and Undo brings it all back.
    assert_eq!(store.overrides(quiet).unwrap(), asks);
    store.allow_again(&all).unwrap();
    assert_eq!(store.allowed().unwrap(), all);
    assert_eq!(store.overrides(quiet).unwrap(), own);
    // Also when the connection has no choices of its own any more.
    store.withdraw_all(&all).unwrap();
    store.forget_connection(quiet, Gone::DeletedHere).unwrap();
    store.allow_again(&all).unwrap();
    assert_eq!(store.allowed().unwrap(), all);
}

#[test]
fn what_a_credential_is_called_is_never_sql() {
    let store = store();
    let used = certificate(
        "https://vault.example.org/'; DROP TABLE certificate_targets; --",
        Some("a' OR '1'='1"),
        "ssh?1",
        "ops",
    );
    let allowed = sent(&used, CredentialService::Ssh, "db.example.org", 22);
    store.allow_credential(&known(&allowed), at(1)).unwrap();
    assert!(store.is_credential_allowed(&known(&allowed)).unwrap());
    assert_eq!(count(&store, "certificate_targets"), 1);
}

fn count(store: &Store, table: &str) -> i64 {
    raw(store)
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn forgetting_a_connection_keeps_its_neighbours() {
    let store = store();
    let gone = key();
    let kept = ConnectionKey::new(gone.source, ConnectionId::generate());
    let elsewhere = ConnectionKey::new(SourceId::generate(), gone.connection);
    for key in [gone, kept, elsewhere] {
        store.record_opened(key, at(1)).unwrap();
        store.save_overrides(key, &full_overrides()).unwrap();
        store.save_remote_overrides(key, &full_remote()).unwrap();
        store.approve(key, &powers(3), at(1)).unwrap();
    }
    store.forget_connection(gone, Gone::DeletedHere).unwrap();
    assert_eq!(store.overrides(gone).unwrap(), Overrides::default());
    assert!(store.remote_overrides(gone).unwrap().is_empty());
    assert_eq!(count(&store, "approved_powers"), 2);
    assert!(!store.is_approved(gone, &digest(3)).unwrap());
    for key in [kept, elsewhere] {
        assert_eq!(store.overrides(key).unwrap(), full_overrides());
        assert!(store.is_approved(key, &digest(3)).unwrap());
    }
    let recent: Vec<_> = store.recent().unwrap().into_iter().map(|r| r.key).collect();
    assert_eq!(recent.len(), 2);
    assert!(!recent.contains(&gone));
}

#[test]
fn forgetting_a_source_removes_all_it_had_and_nothing_else() {
    let store = store();
    let gone = key();
    let kept = key();
    for key in [gone, kept] {
        store.record_opened(key, at(1)).unwrap();
        store.save_overrides(key, &full_overrides()).unwrap();
        store.save_remote_overrides(key, &full_remote()).unwrap();
        store.approve(key, &powers(4), at(1)).unwrap();
        store
            .save_tree(
                key.source,
                &TreeState::from_expanded([path("A"), path("A/B")]).unwrap(),
            )
            .unwrap();
    }
    store
        .save_current_row(Some(&TreeRow {
            source: gone.source,
            path: path("A"),
        }))
        .unwrap();
    store.forget_source(gone.source).unwrap();
    assert_eq!(store.tree(gone.source).unwrap(), None);
    assert_eq!(store.current_row().unwrap(), None);
    assert_eq!(
        count(&store, "tree_expanded"),
        2,
        "the cascade removed the rows"
    );
    assert_eq!(count(&store, "recent"), 1);
    assert_eq!(count(&store, "overrides"), 1);
    assert_eq!(count(&store, "remote_overrides"), 1);
    assert_eq!(count(&store, "approvals"), 1);
    assert_eq!(count(&store, "approved_powers"), 1);
    assert!(store.is_approved(kept, &digest(4)).unwrap());
    assert!(store.tree(kept.source).unwrap().is_some());
}

#[test]
fn a_store_in_memory_has_no_file() {
    let store = store();
    assert_eq!(store.path(), None);
    assert_eq!(store.journal(), Journal::Memory);
    assert_eq!(store.damaged_copies().unwrap(), Vec::<PathBuf>::new());
}

#[test]
fn writes_that_take_a_permission_away_wait_for_the_disk() {
    let root = tempfile::Builder::new()
        .prefix("asya-connect-state-")
        .tempdir()
        .unwrap();
    let store = Store::open(&root.path().join("state.sqlite"))
        .unwrap()
        .store;
    assert_eq!(store.journal(), Journal::WriteAheadLog);
    let level = |tx: &rusqlite::Transaction<'_>| -> Result<i64, StateError> {
        Ok(tx.query_row("PRAGMA synchronous", [], |row| row.get(0))?)
    };
    // 1 is NORMAL, 2 is FULL.
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .write_with(crate::store::Durability::OnDisk, level)
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    // Restored after a failed write too.
    let failed = store.write_with(crate::store::Durability::OnDisk, |_| {
        Err::<(), _>(StateError::Invalid(InvalidValue::WindowSide))
    });
    assert!(failed.is_err());
    assert_eq!(
        store
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        1
    );
    // In memory there is no disk to wait for: FULL throughout, harmlessly.
    let memory = Store::in_memory().unwrap();
    assert_eq!(
        memory
            .write_with(crate::store::Durability::Committed, level)
            .unwrap(),
        2
    );
}

fn durabilities(store: &Store) -> Vec<crate::store::Durability> {
    std::mem::take(&mut *store.durabilities.lock().unwrap())
}

#[test]
fn writes_that_make_a_check_stricter_wait_for_the_disk() {
    use crate::store::Durability::{Committed, OnDisk};
    let store = store();
    let key = key();
    let used = named("team-deploy");
    let allowed = sent(&used, CredentialService::Ssh, "db.example.org", 22);
    store.approve(key, &powers(1), at(1)).unwrap();
    // Replacing an approval withdraws the one before.
    store.approve(key, &powers(2), at(2)).unwrap();
    store.withdraw(key).unwrap();
    assert_eq!(durabilities(&store), [OnDisk, OnDisk, OnDisk]);

    store
        .set_switch(Switch::PasteLineBreakQuestion, false)
        .unwrap();
    store
        .set_switch(Switch::PasteLineBreakQuestion, true)
        .unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk]);

    let lax = Overrides {
        paste_line_break_question: Some(false),
        ..Overrides::default()
    };
    let strict = Overrides {
        paste_line_break_question: Some(true),
        ..Overrides::default()
    };
    // Following the switch again may be stricter than "never ask".
    let follow = Overrides {
        font_size: Some(FontSize::new(12).unwrap()),
        ..Overrides::default()
    };
    store.save_overrides(key, &lax).unwrap();
    store.save_overrides(key, &strict).unwrap();
    store.save_overrides(key, &follow).unwrap();
    store.save_overrides(key, &Overrides::default()).unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk, OnDisk, OnDisk]);

    store.allow_credential(&known(&allowed), at(3)).unwrap();
    store.withdraw_credential(&allowed).unwrap();
    store.record_opened(key, at(4)).unwrap();
    store.forget_connection(key, Gone::Vanished).unwrap();
    store.forget_source(key.source).unwrap();
    assert_eq!(
        durabilities(&store),
        [Committed, OnDisk, Committed, OnDisk, OnDisk]
    );
}

#[test]
fn what_is_allowed_and_taken_away_waits_for_the_disk_as_it_should() {
    use crate::store::Durability::{Committed, OnDisk};
    let store = store();
    let host = Host::parse("kiosk.example.org").unwrap();
    let port = Port::new(5901).unwrap();
    store.allow_unencrypted(&host, port, at(1)).unwrap();
    store.withdraw_unencrypted(&host, port).unwrap();
    store.allow(Allowance::WeakerIsolation, at(1)).unwrap();
    store.disallow(Allowance::WeakerIsolation).unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk, Committed, OnDisk]);

    let sent = sent(&named("a"), CredentialService::Ssh, "db.example.org", 22);
    let mut allowed = AllowedBySaving {
        powers: None,
        credentials: vec![typed_name(&sent)],
    };
    let never = Standing::Never;
    store.keep_allowed(key(), never, &allowed, at(1)).unwrap();
    allowed.powers = Some(powers(1));
    let typed = key();
    store.keep_allowed(typed, never, &allowed, at(1)).unwrap();
    let stays = StaysApproved {
        connection: typed.connection,
        was: digest(1),
        powers: powers(2),
    };
    store.approve_all(typed.source, &[stays], at(1)).unwrap();
    store.save_remote_overrides(key(), &full_remote()).unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk, OnDisk, OnDisk]);
    // Nothing to keep is no write.
    store
        .keep_allowed(key(), never, &AllowedBySaving::default(), at(1))
        .unwrap();
    store.approve_all(typed.source, &[], at(1)).unwrap();
    assert!(durabilities(&store).is_empty());

    let all = store.allowed().unwrap();
    store.withdraw_all(&all).unwrap();
    store.allow_again(&all).unwrap();
    assert_eq!(durabilities(&store), [OnDisk, Committed]);
}

fn full_remote() -> RemoteOverrides {
    let folder = if cfg!(windows) {
        "C:\\Shared"
    } else {
        "/home/u/Shared"
    };
    let monitors = ["DP-1", "HDMI-A-1"].map(str::to_owned);
    RemoteOverrides {
        picture: Some(Picture::Best),
        frame_limit: Some(FrameLimit::Thirty),
        wallpaper: Some(true),
        window_contents: Some(false),
        animations: Some(true),
        shadows: Some(false),
        monitors: Some(Monitors::Chosen(ChosenMonitors::new(monitors).unwrap())),
        shared_folder: Some(SharedFolder {
            folder: FullPath::new(folder).unwrap(),
            read_only: false,
        }),
        colors: Some(VncColors::All),
        draw_pointer: Some(false),
    }
}

#[test]
fn choices_for_a_remote_screen_round_trip() {
    let store = store();
    let key = key();
    assert!(store.remote_overrides(key).unwrap().is_empty());
    let full = full_remote();
    store.save_remote_overrides(key, &full).unwrap();
    assert_eq!(store.remote_overrides(key).unwrap(), full);
    for monitors in [Some(Monitors::One), Some(Monitors::All), None] {
        let changed = RemoteOverrides {
            monitors,
            shared_folder: None,
            frame_limit: Some(FrameLimit::Fifteen),
            colors: Some(VncColors::Few),
            ..full.clone()
        };
        store.save_remote_overrides(key, &changed).unwrap();
        assert_eq!(store.remote_overrides(key).unwrap(), changed);
    }
    store
        .save_remote_overrides(key, &RemoteOverrides::default())
        .unwrap();
    assert_eq!(count(&store, "remote_overrides"), 0);
}

#[test]
fn connections_with_a_terminal_of_their_own_are_listed() {
    let store = store();
    let (terminal, files) = (key(), key());
    store.save_overrides(terminal, &full_overrides()).unwrap();
    let only_files = full_overrides().without_terminal();
    assert!(!only_files.has_terminal() && !only_files.is_empty());
    store.save_overrides(files, &only_files).unwrap();
    let all = store.all_overrides().unwrap();
    assert_eq!(all.len(), 2);
    let own: Vec<_> = all.iter().filter(|(_, own)| own.has_terminal()).collect();
    assert_eq!(own, [&(terminal, full_overrides())]);
}

#[test]
fn an_approval_says_what_it_was_for() {
    let store = store();
    let key = key();
    store.approve(key, &powers(1), at(1)).unwrap();
    let approval = || store.approval(key).unwrap().into_approval().unwrap();
    let was = approval().what.unwrap();
    let change = powers(2).changes_since(&was);
    assert_eq!(change.powers.len(), 1);
    assert_eq!(change.powers[0].0, PowerKind::ProxyCommand);

    // A command can have a password in it, and is not written down again: only whether it is another one
    // is known.
    let secret = with_command("sshpass -p hunter2 ssh relay -W %h:%p");
    store.approve(key, &secret, at(2)).unwrap();
    assert!(store.is_approved(key, &secret.digest()).unwrap());
    let kept: Vec<u8> = raw(&store)
        .query_row("SELECT powers FROM approved_powers", [], |row| row.get(0))
        .unwrap();
    assert!(!kept.windows(7).any(|part| part == b"hunter2"));
    assert!(!kept.windows(5).any(|part| part == b"relay"));
    let was = approval().what.unwrap();
    assert!(secret.changes_since(&was).is_empty());
    assert_eq!(powers(1).changes_since(&was).powers.len(), 1);
    let WasApproved::Powers(was) = was else {
        panic!("there was a command");
    };
    assert!(was.had_proxy_command());

    // What does not have the digest was written by somebody else.
    store.approve(key, &powers(1), at(4)).unwrap();
    raw(&store)
        .execute(
            "UPDATE approved_powers SET powers = ?1",
            [powers(2).to_bytes()],
        )
        .unwrap();
    let approval = approval();
    assert_eq!((approval.digest, approval.what), (digest(1), None));
}

#[test]
fn everything_allowed_is_listed_withdrawn_and_allowed_again() {
    let store = store();
    let host = Host::parse("Kiosk.example.org").unwrap();
    let port = Port::new(5901).unwrap();
    let ssh = CredentialService::Ssh;
    let credential = sent(&named("team-deploy"), ssh, "db.example.org", 22);
    let role = certificate(
        "https://vault.example.org:8200",
        Some("team/"),
        "ssh",
        "ops",
    );
    let role = sent(&role, ssh, "db.example.org", 22);
    let connection = key();
    store.approve(connection, &powers(1), at(1)).unwrap();
    store.allow_credential(&known(&credential), at(2)).unwrap();
    store.allow_credential(&known(&role), at(3)).unwrap();
    store.approve_config(&config(1), "web", at(6)).unwrap();
    store.allow_unencrypted(&host, port, at(4)).unwrap();
    store.allow(Allowance::WeakerIsolation, at(5)).unwrap();

    let all = store.allowed().unwrap();
    let used = |sent: SentCredential, second| {
        AllowedItem::Credential(CredentialUse {
            secret: known(&sent).secret().cloned(),
            sent,
            allowed: at(second),
        })
    };
    assert_eq!(
        all,
        [
            AllowedItem::Connection {
                key: connection,
                approval: store.approval(connection).unwrap().into_approval().unwrap(),
            },
            used(credential.clone(), 2),
            used(role.clone(), 3),
            AllowedItem::SshConfig(ConfigApproval {
                digest: config(1),
                name: "web".to_owned(),
                approved: at(6),
            }),
            AllowedItem::Unencrypted(UnencryptedServer {
                host: Host::parse("kiosk.example.org").unwrap(),
                port,
                allowed: at(4),
            }),
            AllowedItem::General {
                what: Allowance::WeakerIsolation,
                allowed: at(5),
            },
        ]
    );

    let vaults = store.withdraw_all(&all).unwrap();
    assert!(vaults.is_empty(), "no server of a Vault was among them");
    assert!(store.allowed().unwrap().is_empty());
    assert!(!store.is_config_approved(&config(1)).unwrap());
    assert!(!store.is_credential_allowed(&known(&role)).unwrap());
    assert!(!store.is_unencrypted_allowed(&host, port).unwrap());
    // Allowed anew for other powers before the Undo: that is newer and stays.
    store.approve(connection, &powers(2), at(9)).unwrap();
    store.allow_again(&all).unwrap();
    assert!(store.is_approved(connection, &digest(2)).unwrap());
    let again = store.allowed().unwrap();
    assert_eq!(again[1..], all[1..]);

    store.withdraw(connection).unwrap();
    store.allow_again(&all).unwrap();
    assert_eq!(store.allowed().unwrap(), all, "with what it was for");
}

#[test]
fn an_approval_of_no_powers_is_undone_too() {
    let store = store();
    let key = key();
    let mut none = powers(1);
    none.proxy_command = None;
    store.approve(key, &none, at(1)).unwrap();
    let all = store.allowed().unwrap();
    store.withdraw_all(&all).unwrap();
    store.allow_again(&all).unwrap();
    let what = store.approval(key).unwrap().into_approval().unwrap().what;
    assert_eq!(what, Some(WasApproved::Nothing));
}

#[test]
fn what_saving_allowed_is_kept_together() {
    let store = store();
    let key = key();
    let sent = sent(&named("a"), CredentialService::Ssh, "db.example.org", 22);
    let allowed = AllowedBySaving {
        powers: Some(powers(1)),
        credentials: vec![typed_name(&sent)],
    };
    let kept = store.keep_allowed(key, Standing::Never, &allowed, at(1));
    assert!(kept.unwrap());
    assert!(store.is_approved(key, &digest(1)).unwrap());
    assert!(store.is_credential_allowed(&known(&sent)).unwrap());
}

/// Another window withdrew the approval, or gave one, between the save and the writing down of what it
/// allowed.
#[test]
fn what_went_on_from_an_approval_that_is_gone_is_not_kept() {
    let store = store();
    let key = key();
    let sent = sent(&named("a"), CredentialService::Ssh, "db.example.org", 22);
    let allowed = AllowedBySaving {
        powers: Some(powers(2)),
        credentials: vec![typed_name(&sent)],
    };
    store.approve(key, &powers(1), at(1)).unwrap();
    store.withdraw(key).unwrap();
    for read in [Standing::Never, Standing::Approved(digest(1))] {
        let kept = store.keep_allowed(key, read, &allowed, at(2));
        assert!(!kept.unwrap());
        assert_eq!(store.approval(key).unwrap(), KeptApproval::Withdrawn);
        assert!(!store.is_credential_allowed(&known(&sent)).unwrap());
    }

    // The same for the connections below a typed folder: each by itself.
    let source = key.source;
    let same = ConnectionKey::new(source, ConnectionId::generate());
    let another = ConnectionKey::new(source, ConnectionId::generate());
    let never = ConnectionKey::new(source, ConnectionId::generate());
    store.approve(same, &powers(1), at(1)).unwrap();
    store.approve(another, &powers(3), at(1)).unwrap();
    let stays = [key, same, another, never].map(|key| StaysApproved {
        connection: key.connection,
        was: digest(1),
        powers: powers(2),
    });
    let left = store.approve_all(source, &stays, at(3)).unwrap();
    assert_eq!(left, [key.connection, another.connection, never.connection]);
    assert!(store.is_approved(same, &digest(2)).unwrap());
    assert!(store.is_approved(another, &digest(3)).unwrap());
    assert_eq!(store.approval(never).unwrap(), KeptApproval::Never);
}

/// The user moved a connection to another host with the name it had. That is allowed only while the name
/// is for the host before, and for the same secret.
#[test]
fn a_permission_goes_on_only_from_one_that_is_still_there() {
    let to = |host: &str| sent(&named("bank"), CredentialService::Ssh, host, 22);
    let (before, after) = (to("db.example.org"), to("db2.example.org"));
    let other = sent(&named("x"), CredentialService::Ssh, "db.example.org", 22);
    let allowed = AllowedBySaving {
        powers: Some(powers(1)),
        credentials: vec![
            typed_name(&other),
            ChosenCredential {
                allow: known(&after),
                went_on_from: Some(known(&before)),
            },
        ],
    };
    let changes: [(&str, &dyn Fn(&Store), bool); 4] = [
        ("still there", &|_| {}, true),
        (
            "withdrawn",
            &|store| assert!(store.withdraw_credential(&before).unwrap()),
            false,
        ),
        (
            "for another secret",
            &|store| {
                let another = AllowedCredential::new(before.clone(), Some(entry(2))).unwrap();
                store.allow_credential(&another, at(2)).unwrap();
            },
            false,
        ),
        (
            "for a secret nobody can read",
            &|store| {
                raw(store)
                    .execute("DELETE FROM credential_places", [])
                    .unwrap();
            },
            false,
        ),
    ];
    for (what, change, kept) in changes {
        let store = store();
        let key = key();
        store.allow_credential(&known(&before), at(1)).unwrap();
        change(&store);
        let answer = store.keep_allowed(key, Standing::Never, &allowed, at(3));
        assert_eq!(answer.unwrap(), kept, "{what}");
        // All of it or nothing.
        assert_eq!(store.is_approved(key, &digest(1)).unwrap(), kept, "{what}");
        for credential in [&after, &other] {
            let counts = store.is_credential_allowed(&known(credential)).unwrap();
            assert_eq!(counts, kept, "{what}");
        }
    }
}

fn config(n: u8) -> ConfigDigest {
    ConfigDigest::from_bytes([n; 32])
}

#[test]
fn a_host_of_the_own_ssh_config_is_approved_by_its_digest() {
    let store = store();
    assert!(!store.is_config_approved(&config(1)).unwrap());
    store.approve_config(&config(1), "web", at(1)).unwrap();
    store.approve_config(&config(2), "db", at(2)).unwrap();
    assert!(store.is_config_approved(&config(1)).unwrap());
    assert!(!store.is_config_approved(&config(3)).unwrap());
    // The file says something else for the name now: what it said before is asked about again.
    store.approve_config(&config(3), "web", at(3)).unwrap();
    assert!(!store.is_config_approved(&config(1)).unwrap());
    assert!(store.is_config_approved(&config(3)).unwrap());
    // Two names for the same host and powers: approved for both, and listed once.
    store.approve_config(&config(3), "web-01", at(4)).unwrap();
    assert!(store.is_config_approved(&config(3)).unwrap());
    let item = |n, name: &str, second| {
        AllowedItem::SshConfig(ConfigApproval {
            digest: config(n),
            name: name.to_owned(),
            approved: at(second),
        })
    };
    let all = store.allowed().unwrap();
    assert_eq!(all, [item(2, "db", 2), item(3, "web-01", 4)]);

    assert!(store.withdraw_config(&config(3)).unwrap());
    assert!(!store.withdraw_config(&config(3)).unwrap());
    assert!(!store.is_config_approved(&config(3)).unwrap());
    // Undo, after another approval under the same name: that one is newer and stays.
    store.approve_config(&config(4), "web-01", at(5)).unwrap();
    store.allow_again(&all).unwrap();
    let now = store.allowed().unwrap();
    assert_eq!(now, [item(2, "db", 2), item(4, "web-01", 5)]);

    for bad in ["", "a\nb", "a".repeat(1101).as_str()] {
        let refused = store.approve_config(&config(5), bad, at(6));
        assert!(matches!(
            refused,
            Err(StateError::Invalid(InvalidValue::ServerName))
        ));
    }
    let longest = "a".repeat(1100);
    store.approve_config(&config(5), &longest, at(6)).unwrap();
}

/// A key pair made for these tests from a number.
fn host_key(seed: u8) -> (ssh_key::PrivateKey, PublicKey) {
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
    let pair = ssh_key::PrivateKey::from(pair);
    let wire = pair.public_key().to_bytes().unwrap();
    (pair, PublicKey::from_wire(&wire).unwrap())
}

/// A server's proof that it holds the key of this number.
fn proven(seed: u8) -> ProvenKey {
    let (pair, key) = host_key(seed);
    let session = [6; 32];
    let mut message = Vec::new();
    for part in [
        &b"hostkeys-prove-00@openssh.com"[..],
        &session,
        &key.to_wire().unwrap(),
    ] {
        message.extend(u32::try_from(part.len()).unwrap().to_be_bytes());
        message.extend(part);
    }
    let signature = signature::Signer::<ssh_key::Signature>::sign(&pair, &message);
    let signature = Vec::<u8>::try_from(signature).unwrap();
    verify_proof(&key, &session, &signature).unwrap()
}

#[test]
fn an_announced_key_counts_while_the_one_from_then_is_saved() {
    let store = store();
    let target = Target::new("web.example.org", 2222).unwrap();
    let ((_, known), (_, new), (_, third)) = (host_key(1), host_key(2), host_key(3));
    store.announce(&target, &known, &proven(2), at(1)).unwrap();

    let line = |key: &PublicKey| {
        let name = target.lookup_name();
        format!("{name} {}\n", key.to_openssh().unwrap()).into_bytes()
    };
    // The keys saved for the server when these files have these keys.
    let saved = |files: &[(Source, &[&PublicKey])]| {
        let files = files.iter().map(|(source, keys)| {
            let text: Vec<u8> = keys.iter().flat_map(|key| line(key)).collect();
            (*source, PathBuf::from("known_hosts"), text)
        });
        let snapshot = Snapshot::from_contents(files.collect()).unwrap();
        snapshot.saved_keys(&target)
    };
    let entry = AnnouncedKey {
        target: "[web.example.org]:2222".to_owned(),
        fingerprint: *new.fingerprint().as_bytes(),
        known: *known.fingerprint().as_bytes(),
        announced: at(1),
    };
    for still in [
        saved(&[(Source::AsyaConnect, &[&known])]),
        saved(&[(Source::AsyaConnect, &[&third, &known])]),
    ] {
        assert_eq!(
            store.announced(&target, &new, &still).unwrap(),
            Some(entry.clone())
        );
        // Another key, and the same host at another port.
        assert_eq!(store.announced(&target, &third, &still).unwrap(), None);
        let other = Target::new("web.example.org", 22).unwrap();
        assert_eq!(store.announced(&other, &new, &still).unwrap(), None);
    }
    for gone in [
        saved(&[]),
        saved(&[(Source::AsyaConnect, &[&third])]),
        saved(&[(Source::User, &[&known])]),
        saved(&[
            (Source::AsyaConnect, &[&third]),
            (Source::System, &[&known]),
        ]),
    ] {
        assert_eq!(store.announced(&target, &new, &gone).unwrap(), None);
    }
    // It is still in the list, where it can be forgotten.
    assert_eq!(store.all_announced().unwrap(), [entry]);
}

#[test]
fn announced_keys_are_remembered_by_server() {
    let store = store();
    let key = |target: &str, print, known, second| AnnouncedKey {
        target: target.to_owned(),
        fingerprint: [print; 32],
        known: [known; 32],
        announced: at(second),
    };
    let (web, other) = ("web.example.org", "[web.example.org]:2222");
    assert_eq!(store.find_announced(web, &[1; 32]).unwrap(), None);
    store.remember_announced(&key(web, 1, 100, 1)).unwrap();
    store.remember_announced(&key(other, 2, 100, 2)).unwrap();
    assert_eq!(store.find_announced(web, &[2; 32]).unwrap(), None);
    assert_eq!(store.find_announced(other, &[1; 32]).unwrap(), None);
    // Announced at every connection: the first date stays.
    store.remember_announced(&key(web, 1, 100, 9)).unwrap();
    let found = store.find_announced(web, &[1; 32]).unwrap();
    assert_eq!(found, Some(key(web, 1, 100, 1)));
    // Another key was verified this time: the date is of that one.
    store.remember_announced(&key(web, 1, 101, 10)).unwrap();
    let found = store.find_announced(web, &[1; 32]).unwrap();
    assert_eq!(found, Some(key(web, 1, 101, 10)));
    let all = store.all_announced().unwrap();
    assert_eq!(all, [key(other, 2, 100, 2), key(web, 1, 101, 10)]);
    assert!(store.allowed().unwrap().is_empty(), "it allows nothing");

    store.forget_announced(web).unwrap();
    assert_eq!(store.all_announced().unwrap(), [key(other, 2, 100, 2)]);
    for bad in ["", "a\nb"] {
        let refused = store.remember_announced(&key(bad, 1, 100, 1));
        assert!(matches!(
            refused,
            Err(StateError::Invalid(InvalidValue::ServerName))
        ));
    }
}

#[test]
fn a_server_cannot_announce_without_end() {
    let store = store();
    let key = |target: &str, print: u8, announced| AnnouncedKey {
        target: target.to_owned(),
        fingerprint: [print; 32],
        known: [0; 32],
        announced,
    };
    store.remember_announced(&key("other", 1, at(0))).unwrap();
    for print in 1_u8..=16 {
        let announced = at(print.into());
        store
            .remember_announced(&key("web", print, announced))
            .unwrap();
    }
    let prints = || -> Vec<u8> {
        let all = store.all_announced().unwrap();
        let of_web = all.iter().filter(|key| key.target == "web");
        of_web.map(|key| key.fingerprint[0]).collect()
    };
    assert_eq!(prints(), (1..=16).collect::<Vec<u8>>());
    store.remember_announced(&key("web", 17, at(17))).unwrap();
    assert_eq!(prints(), (2..=17).collect::<Vec<u8>>());
    // With a clock that went back: it stays, and the oldest goes.
    store
        .remember_announced(&key("web", 18, UNIX_EPOCH))
        .unwrap();
    assert_eq!(prints()[..3], [18, 3, 4]);
    assert_eq!(prints().len(), usize::try_from(MAX_ANNOUNCED).unwrap());
    assert!(store.find_announced("other", &[1; 32]).unwrap().is_some());
}

#[test]
fn what_makes_the_alarm_come_back_waits_for_the_disk() {
    use crate::store::Durability::{Committed, OnDisk};
    let store = store();
    let key = AnnouncedKey {
        target: "web".to_owned(),
        fingerprint: [1; 32],
        known: [2; 32],
        announced: at(1),
    };
    store.remember_announced(&key).unwrap();
    store.forget_announced("web").unwrap();
    // It takes the place of what was approved under the name before.
    store.approve_config(&config(1), "web", at(1)).unwrap();
    store.withdraw_config(&config(1)).unwrap();
    assert_eq!(durabilities(&store), [Committed, OnDisk, OnDisk, OnDisk]);
}

fn limits(command: &str) -> LimitsDigest {
    let UsedCredential::Certificate(certificate) =
        certificate("https://vault.example.org:8200", None, "ssh", "ops")
    else {
        panic!("a certificate");
    };
    let limits = [("force-command".to_owned(), command.to_owned())].into();
    LimitsDigest::of(&certificate, &limits).unwrap()
}

#[test]
fn limits_are_told_once_and_the_oldest_forgotten() {
    let store = store();
    assert!(!store.were_limits_seen(&limits("a")).unwrap());
    store.limits_seen(&limits("a"), at(0)).unwrap();
    assert!(store.were_limits_seen(&limits("a")).unwrap());
    assert!(!store.were_limits_seen(&limits("b")).unwrap());
    for n in 1..u64::from(MAX_LIMITS_SEEN) {
        store.limits_seen(&limits(&n.to_string()), at(n)).unwrap();
    }
    assert!(store.were_limits_seen(&limits("a")).unwrap());
    // One more, with a clock that went back: it stays, and the oldest goes.
    store.limits_seen(&limits("new"), UNIX_EPOCH).unwrap();
    assert!(store.were_limits_seen(&limits("new")).unwrap());
    assert!(!store.were_limits_seen(&limits("a")).unwrap());
    assert_eq!(count(&store, "limits_seen"), i64::from(MAX_LIMITS_SEEN));
}

#[test]
fn what_is_asked_once_is_asked_once() {
    let store = store();
    assert!(store.is_first_time(Once::DecoderOffer).unwrap());
    store.asked(Once::DecoderOffer, at(1)).unwrap();
    store.asked(Once::DecoderOffer, at(2)).unwrap();
    assert!(!store.is_first_time(Once::DecoderOffer).unwrap());
    assert!(store.is_first_time(Once::KeyboardMessage).unwrap());
}

#[test]
fn the_agent_key_that_worked_is_known_by_server() {
    let store = store();
    let host = |name: &str| Host::parse(name).unwrap();
    let other = Port::new(2222).unwrap();
    assert_eq!(
        store
            .agent_key_that_worked(&host("a.example.org"), Port::SSH)
            .unwrap(),
        None
    );
    for (print, second) in [(1, 1), (2, 2)] {
        store
            .agent_key_worked(&host("A.example.org"), Port::SSH, &[print; 32], at(second))
            .unwrap();
    }
    let worked = |name: &str, port| store.agent_key_that_worked(&host(name), port).unwrap();
    assert_eq!(worked("a.example.org", Port::SSH), Some([2; 32]));
    assert_eq!(worked("a.example.org", other), None);
    for n in 0..MAX_AGENT_SUCCESSES {
        let name = host(&format!("h{n}.example.org"));
        store
            .agent_key_worked(&name, Port::SSH, &[3; 32], at(10 + u64::from(n)))
            .unwrap();
    }
    assert_eq!(
        worked("a.example.org", Port::SSH),
        None,
        "the longest unused"
    );
    assert_eq!(worked("h0.example.org", Port::SSH), Some([3; 32]));
    assert_eq!(
        count(&store, "agent_successes"),
        i64::from(MAX_AGENT_SUCCESSES)
    );
}

#[test]
fn safety_settings_and_limits_hold_on_every_connection() {
    let store = store();
    let conn = raw(&store);
    // A value over the length limit is refused, not allocated.
    let too_big = conn.query_row("SELECT zeroblob(?1)", [MAX_VALUE_BYTES + 1], |row| {
        row.get::<_, Vec<u8>>(0)
    });
    assert_eq!(
        too_big.unwrap_err().sqlite_error_code(),
        Some(rusqlite::ErrorCode::TooBig)
    );
    let fits: Vec<u8> = conn
        .query_row("SELECT zeroblob(?1)", [MAX_VALUE_BYTES], |row| row.get(0))
        .unwrap();
    assert_eq!(fits.len(), usize::try_from(MAX_VALUE_BYTES).unwrap());
    // No database can be attached, no extension loaded.
    assert!(conn.execute_batch("ATTACH ':memory:' AS other").is_err());
    assert!(
        conn.query_row("SELECT load_extension('libm')", [], |_| Ok(()))
            .is_err()
    );
    let mut load = -1;
    // SAFETY: as in `disable_load_extension`; a negative value only reads the setting.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_db_config(
            conn.handle(),
            rusqlite::ffi::SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION,
            -1 as std::ffi::c_int,
            &raw mut load,
        )
    };
    assert_eq!((rc, load), (rusqlite::ffi::SQLITE_OK, 0));
    for (pragma, value) in [
        ("secure_delete", 1),
        ("cell_size_check", 1),
        ("fullfsync", 1),
        ("checkpoint_fullfsync", 1),
    ] {
        let now: i64 = conn
            .pragma_query_value(None, pragma, |row| row.get(0))
            .unwrap();
        assert_eq!(now, value, "{pragma}");
    }
    assert_eq!(
        conn.limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED)
            .unwrap(),
        0
    );
    // A statement longer than the limit is not compiled.
    let long = format!("SELECT '{}'", "x".repeat(70_000));
    assert!(conn.query_row(&long, [], |_| Ok(())).is_err());
}

#[test]
fn the_recent_list_is_renumbered_at_the_end_of_the_numbers() {
    let store = store();
    let (first, second, third) = (key(), key(), key());
    store.record_opened(first, at(1)).unwrap();
    store.record_opened(second, at(2)).unwrap();
    // Something else left the order numbers at the end of the range.
    raw(&store)
        .execute_batch(&format!("UPDATE recent SET seq = seq + {}", i64::MAX - 2))
        .unwrap();
    let top: i64 = raw(&store)
        .query_row("SELECT max(seq) FROM recent", [], |row| row.get(0))
        .unwrap();
    assert_eq!(top, i64::MAX);
    store.record_opened(third, at(3)).unwrap();
    let order: Vec<ConnectionKey> = store.recent().unwrap().iter().map(|r| r.key).collect();
    assert_eq!(order, [third, second, first]);
    let top: i64 = raw(&store)
        .query_row("SELECT max(seq) FROM recent", [], |row| row.get(0))
        .unwrap();
    assert_eq!(top, 3, "renumbered from 1");
    store.record_opened(first, at(4)).unwrap();
    let order: Vec<ConnectionKey> = store.recent().unwrap().iter().map(|r| r.key).collect();
    assert_eq!(order, [first, third, second]);
}

#[test]
fn a_tree_longer_than_any_saved_gives_its_first_rows() {
    let store = store();
    let source = SourceId::generate();
    store.save_tree(source, &TreeState::new()).unwrap();
    let extra = 7;
    {
        // Written by something else: more rows than Asya Connect saves, inserted out of order.
        let mut conn = raw(&store);
        let tx = conn.transaction().unwrap();
        let bytes = source.as_uuid().into_bytes();
        let mut insert = tx
            .prepare("INSERT INTO tree_expanded (source, path) VALUES (?1, ?2)")
            .unwrap();
        for n in (0..MAX_EXPANDED + extra).rev() {
            insert
                .execute(rusqlite::params![bytes.as_slice(), format!("f{n:06}")])
                .unwrap();
        }
        drop(insert);
        tx.commit().unwrap();
    }
    let tree = store.tree(source).unwrap().unwrap();
    assert_eq!(tree.expanded().len(), MAX_EXPANDED);
    assert!(tree.is_expanded(&path("f000000")));
    assert!(tree.is_expanded(&path(&format!("f{:06}", MAX_EXPANDED - 1))));
    assert!(!tree.is_expanded(&path(&format!("f{MAX_EXPANDED:06}"))));
    // The same rows every time.
    assert_eq!(store.tree(source).unwrap().unwrap(), tree);
}
