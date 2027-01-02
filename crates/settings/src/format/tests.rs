//! Reading a file somebody wrote, and writing one value without touching the rest.

use asya_connect_model::{CredentialKind, FieldName, FieldProblem, KeyPath, KvPath, Name};
use proptest::collection::{btree_map, vec};
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;

use super::*;
use crate::error::InvalidValue;
use crate::places::KvPlace;
use crate::values::LockAfter;

const ROOT: &str = if cfg!(windows) { "C:/" } else { "/" };

fn read(text: &str) -> (Settings, Vec<Problem>) {
    parse(text.as_bytes()).unwrap()
}

/// The text after `change`, which has to read back as what was asked for.
fn changed(text: &str, change: impl FnOnce(&mut Settings)) -> String {
    let (was, _) = read(text);
    let mut now = was.clone();
    change(&mut now);
    let new = render(text, &was, &now, &[]).unwrap().unwrap();
    assert_eq!(read(&new).0, now, "{new}");
    new
}

fn credential(name: &str) -> CredentialName {
    CredentialName::new(name).unwrap()
}

fn kv(path: &str) -> CredentialPlace {
    CredentialPlace::HashiCorpVault(Box::new(KvPlace::new(
        KvPath::new(path).unwrap(),
        CredentialKind::Password,
        FieldName::new("password").unwrap(),
    )))
}

#[test]
fn nothing_written_is_the_defaults() {
    for text in ["", "format = 1\n", "# mine\n[sessions]\n", "source = []"] {
        assert_eq!(read(text), (Settings::default(), vec![]), "{text}");
    }
    let settings = Settings::default();
    assert_eq!(settings.sessions.connect_timeout.seconds(), 15);
    assert_eq!(
        settings.security.lock_after,
        LockAfter::minutes(15).unwrap()
    );
    assert!(settings.security.lock_with_screen && settings.sessions.reconnect);
    assert!(settings.sessions.share_jump_hosts);
    assert_eq!(settings.terminal.scrollback.lines(), 10_000);
    assert_eq!(settings.hashicorp_vault.certificate_minutes.minutes(), 10);
    assert_eq!(settings.hashicorp_vault.kv_mount(), Ok("kv"));
    assert_eq!(settings.hashicorp_vault.server(), Ok(None));
    assert_eq!(settings.source_for_new(), None);
}

/// The example of `docs/SETTINGS-FORMAT.md`, so that the two stay one.
#[test]
fn the_example_of_the_specification_is_read() {
    let document = include_str!("../../../../docs/SETTINGS-FORMAT.md");
    let example = document
        .split("```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    let example = if cfg!(windows) {
        example.replace("\"/", "\"C:/")
    } else {
        example.to_owned()
    };
    let (settings, problems) = read(&example);
    assert_eq!(problems, vec![]);
    assert_eq!(settings.sources.len(), 2);
    assert_eq!(
        settings.source_for_new().map(|source| source.name.as_str()),
        Some("Team")
    );
    assert_eq!(settings.credentials.len(), 2);
    assert_eq!(settings.sessions.connect_timeout.seconds(), 30);
}

#[test]
fn a_value_that_cannot_be_used_is_named_and_the_others_hold() {
    let (settings, problems) = read(
        "[sessions]\nconnect_timeout = 3\nreconnect = false\npicture = \"sharp\"\n\n\
         [terminal]\nfont_size = \"13\"\nbell = \"off\"\n",
    );
    assert!(!settings.sessions.reconnect);
    assert_eq!(settings.terminal.bell, Bell::Off);
    assert_eq!(settings.sessions.connect_timeout, ConnectTimeout::default());
    let told: Vec<_> = problems
        .iter()
        .map(|problem| (problem.key.as_str(), problem.line))
        .collect();
    assert_eq!(
        told,
        [
            ("sessions.connect_timeout", Some(2)),
            ("sessions.picture", Some(4)),
            ("terminal.font_size", Some(7)),
        ]
    );
    assert_eq!(
        problems[0].kind,
        ProblemKind::Invalid(InvalidValue::ConnectTimeout)
    );
    assert_eq!(
        problems[1].to_string(),
        "sessions.picture (line 4): Use one of: \"automatic\", \"best\", \"least-data\"."
    );
    // A number too large for its type is out of bounds too, and a section that is no table is told.
    let (_, problems) = read("sessions = 5\nfiles = []\n[terminal]\nscrollback = 99999999999\n");
    assert_eq!(problems.len(), 3);
}

#[test]
fn files_that_cannot_be_used_as_a_whole() {
    let syntax = parse(b"[sessions]\nreconnect = maybe\n").unwrap_err();
    assert!(
        matches!(syntax, Unusable::Syntax { line: 2, .. }),
        "{syntax:?}"
    );
    assert_eq!(parse(b"\xff").unwrap_err(), Unusable::NotText);
    assert_eq!(parse(b"format = 2").unwrap_err(), Unusable::Newer);
    for bad in ["format = 0", "format = \"1\""] {
        assert_eq!(parse(bad.as_bytes()).unwrap_err(), Unusable::Format);
    }
    let large = vec![b'#'; usize::try_from(MAX_FILE_BYTES).unwrap() + 1];
    assert_eq!(parse(&large).unwrap_err(), Unusable::TooLarge);
}

#[test]
fn one_value_is_written_and_the_rest_stays_as_it_was() {
    let text = "# My settings\nformat = 1\n\n[sessions]\n# slow line\nconnect_timeout = 60 # seconds\n\
                from_the_future = [1, 2]\n\n[new_section]\nx = 1\n";
    let new = changed(text, |settings| {
        settings.sessions.connect_timeout = ConnectTimeout::new(30).unwrap();
        settings.files.show_hidden = true;
    });
    let expected = text.replace("= 60 #", "= 30 #") + "\n[files]\nshow_hidden = true\n";
    assert_eq!(new, expected);
    // Back to the default: the key goes, the rest stays.
    let back = changed(&new, |settings| {
        settings.sessions.connect_timeout = ConnectTimeout::default();
    });
    assert!(!back.contains("connect_timeout"));
    assert!(back.contains("from_the_future = [1, 2]") && back.contains("[new_section]"));
}

#[test]
fn tables_written_another_way_are_changed_too() {
    for text in [
        "sessions = { reconnect = false, later = 1 }\n",
        "sessions.reconnect = false\nsessions.later = 1\n",
        "sessions.later = 1\n",
    ] {
        let new = changed(text, |settings| {
            settings.sessions.ask_before_closing = false
        });
        assert!(new.contains("later = 1"), "{new}");
    }
    // One in one line stays in one line, also one within another.
    let text = "format = 1\nsessions = { reconnect = false, later = 1 }\n\
                credentials = { guest = { from = \"ask\" } } # mine\n";
    let new = changed(text, |settings| {
        settings.sessions.ask_before_closing = false;
        settings
            .credentials
            .insert(credential("other"), CredentialPlace::Ask);
    });
    assert_eq!(
        new,
        "format = 1\nsessions = { reconnect = false, later = 1, ask_before_closing = false }\n\
         credentials = { guest = { from = \"ask\" }, other = { from = \"ask\" } } # mine\n"
    );
    let new = changed(&new, |settings| {
        settings.sessions.ask_before_closing = true;
        settings
            .credentials
            .insert(credential("guest"), kv("ops/x"));
    });
    assert!(new.contains("guest = { from = \"hashicorp-vault\", path = \"ops/x\","));
    // But for the sources: once one is written they are [[source]].
    let text = format!("source = [{{ id = \"{FIRST}\", name = \"A\", folder = \"{ROOT}a\" }}]\n");
    let new = changed(&text, |settings| {
        settings.sources[0].name = Name::new("B").unwrap();
    });
    assert!(new.contains("[[source]]"), "{new}");
    // What is no table was told as a problem; setting something takes its place.
    changed("sessions = 5\n", |settings| {
        settings.sessions.reconnect = false
    });
}

#[test]
fn nothing_different_writes_nothing() {
    let (settings, _) = read("[sessions]\nconnect_timeout = 15\n");
    assert_eq!(render("", &settings, &settings, &[]).unwrap(), None);
}

fn source(id: &str, name: &str, folder: &str) -> SourceEntry {
    SourceEntry {
        id: SourceId::parse(id).unwrap(),
        name: Name::new(name).unwrap(),
        folder: FullPath::new(format!("{ROOT}{folder}")).unwrap(),
    }
}

const FIRST: &str = "0193b2c4-0000-7000-8000-000000000001";
const SECOND: &str = "0193b2c4-0000-7000-8000-000000000002";

#[test]
fn sources_are_added_changed_and_removed_by_their_id() {
    let (mine, team) = (
        source(FIRST, "Mine", "mine"),
        source(SECOND, "Team", "team"),
    );
    let text = changed("", |settings| settings.sources = vec![mine.clone()]);
    let text = changed(&text, |settings| {
        settings.sources.push(team.clone());
        settings.connections.new_in = Some(team.id);
    });
    assert_eq!(read(&text).0.source_for_new(), Some(&team));
    let text = text.replace("name = \"Mine\"", "name = \"Mine\" # home\nlater = true");
    let text = changed(&text, |settings| {
        settings.sources[0].name = Name::new("My connections").unwrap();
    });
    assert!(
        text.contains("\"My connections\" # home\nlater = true"),
        "{text}"
    );
    let text = changed(&text, |settings| settings.sources.truncate(1));
    // The one for new connections is gone: the first is taken.
    assert_eq!(
        read(&text).0.source_for_new().map(|source| source.id),
        Some(mine.id)
    );
    let text = changed(&text, |settings| settings.sources.clear());
    assert!(!text.contains("source]]"), "{text}");
}

#[test]
fn a_source_that_cannot_be_read_is_told_and_kept() {
    let text = format!(
        "[[source]]\nid = \"{FIRST}\"\nname = \"Mine\"\nfolder = \"{ROOT}mine\"\n\n\
         [[source]]\nid = \"{SECOND}\"\nname = \"Team\"\nfolder = \"team\"\n\n\
         [[source]]\nname = \"No id\"\n\n\
         [[source]]\nid = \"{FIRST}\"\nname = \"Again\"\nfolder = \"{ROOT}again\"\n"
    );
    let (settings, problems) = read(&text);
    assert_eq!(settings.sources, [source(FIRST, "Mine", "mine")]);
    let kinds: Vec<_> = problems.into_iter().map(|problem| problem.kind).collect();
    assert_eq!(
        kinds,
        [
            ProblemKind::Invalid(InvalidValue::Path),
            ProblemKind::Missing { key: "id" },
            ProblemKind::Missing { key: "folder" },
            ProblemKind::SameId,
        ]
    );
    let other = source("0193b2c4-0000-7000-8000-000000000003", "Other", "other");
    let new = changed(&text, |settings| settings.sources.push(other.clone()));
    for kept in ["folder = \"team\"", "\"No id\"", "\"Again\""] {
        assert!(new.contains(kept), "{new}");
    }
}

#[test]
fn credentials_lead_where_the_file_says_or_nowhere() {
    let text = "[credentials.\"prod admin\"]\nfrom = \"hashicorp-vault\"\npath = \"ops/prod\"\n\
                kind = \"password\"\nfield = \"password\"\nuser_field = \"username\"\n\
                [credentials.guest]\nfrom = \"ask\"\n\
                [credentials.later]\nfrom = \"keychain\"\n\
                [credentials.broken]\nfrom = \"hashicorp-vault\"\npath = \"../x\"\nkind = \"password\"\n\
                field = \"password\"\n\
                [credentials.odd]\nfrom = \"hashicorp-vault\"\npath = \"x\"\nkind = \"password\"\n\
                field = \"password\"\nmount = 3\n";
    let (settings, problems) = read(text);
    assert_eq!(problems.len(), 3);
    assert!(matches!(
        problems[1].kind,
        ProblemKind::Field(FieldProblem::InvalidCharacter { .. })
    ));
    let CredentialPlace::HashiCorpVault(place) = &settings.credentials[&credential("prod admin")]
    else {
        panic!("not read");
    };
    assert_eq!(place.user_field.as_ref().unwrap().as_str(), "username");
    assert_eq!(
        settings.credentials[&credential("guest")],
        CredentialPlace::Ask
    );
    for unknown in ["later", "broken", "odd"] {
        let place = &settings.credentials[&credential(unknown)];
        assert_eq!(place, &CredentialPlace::NotUnderstood, "{unknown}");
    }

    // Set again, turned into a question, taken out: the others stay.
    let new = changed(text, |settings| {
        settings
            .credentials
            .insert(credential("broken"), kv("ops/x"));
        settings
            .credentials
            .insert(credential("prod admin"), CredentialPlace::Ask);
        settings.credentials.remove(&credential("guest"));
    });
    assert!(new.contains("\"keychain\"") && !new.contains("ops/prod"));
    // What was not understood has no form to write.
    let (was, _) = read(text);
    let mut now = was.clone();
    now.credentials
        .insert(credential("new"), CredentialPlace::NotUnderstood);
    assert!(matches!(
        render(text, &was, &now, &[]),
        Err(SettingsError::NotWritable { .. })
    ));
}

/// A `credentials` that is no table may be about any name.
#[test]
fn credentials_that_are_no_table_leave_every_name_unknown() {
    for text in [
        "credentials = []",
        "credentials = 5",
        "[[credentials]]\nfrom = \"ask\"",
    ] {
        let (settings, problems) = read(text);
        assert!(settings.credentials_unknown, "{text}");
        assert_eq!(problems.len(), 1, "{text}");
        // Another setting is written beside it.
        let new = changed(text, |settings| settings.sessions.reconnect = false);
        assert!(read(&new).0.credentials_unknown);
        // A name is not, until what is there is given up.
        let mut now = settings.clone();
        now.credentials
            .insert(credential("guest"), CredentialPlace::Ask);
        assert!(matches!(
            render(text, &settings, &now, &[]),
            Err(SettingsError::CredentialsUnknown)
        ));
        let given_up = changed(text, |settings| settings.credentials_unknown = false);
        assert_eq!(given_up.trim(), "format = 1");
        changed(text, |settings| {
            settings.credentials_unknown = false;
            settings
                .credentials
                .insert(credential("guest"), CredentialPlace::Ask);
        });
    }
    for known in ["", "[credentials]\n", "credentials = {}\n"] {
        assert!(!read(known).0.credentials_unknown, "{known}");
    }
    let (was, _) = read("");
    let mut now = was.clone();
    now.credentials_unknown = true;
    assert!(render("", &was, &now, &[]).is_err());
}

#[test]
fn the_names_in_a_damaged_file_are_found_where_they_can_be() {
    use crate::places::names_in_damaged;
    let text = "[sessions]\nreconnect = \n[credentials.\"prod admin\"]\nfrom = \"ask\"\n\
                [credentials]\nguest = { from = \"ask\" }\nhalf = { from = \n\
                other.from = \"ask\"\n[later]\nno = 1\n\
                [credentials.'web']  # mine\n";
    let (names, more) = names_in_damaged(text);
    let names: Vec<_> = names.iter().map(CredentialName::as_str).collect();
    assert_eq!(names, ["prod admin", "guest", "half", "other", "web"]);
    assert!(more);
    // One that can be read and is of a newer format, or has nothing of the kind.
    let (names, more) = names_in_damaged("format = 2\n[credentials.a]\nfrom = \"new\"\n");
    assert_eq!((names, more), (vec![credential("a")], false));
    assert_eq!(
        names_in_damaged("format = 2\ncredentials = 1"),
        (vec![], true)
    );
    assert_eq!(names_in_damaged("format = 2"), (vec![], false));
}

#[test]
fn a_server_with_a_setting_that_cannot_be_read_is_not_used() {
    let text = "[hashicorp_vault]\naddress = \"https://vault.example.org\"\nnamespace = \"team\"\n";
    let (settings, _) = read(text);
    let server = settings.hashicorp_vault.server().unwrap().unwrap();
    assert_eq!(server.address.as_str(), "https://vault.example.org");
    assert_eq!(server.namespace.unwrap().as_str(), "team");
    assert_eq!(server.authority, None);
    for key in ["namespace", "kv_mount", "ssh_mount", "sign_in_mount"] {
        let text =
            format!("[hashicorp_vault]\naddress = \"https://vault.example.org\"\n{key} = 5\n");
        let (settings, problems) = read(&text);
        assert_eq!(problems.len(), 1, "{key}");
        let vault = &settings.hashicorp_vault;
        assert_eq!(vault.server(), Err(ServerNotUnderstood), "{key}");
        assert_eq!(vault.kv_mount().is_err(), key == "kv_mount");
        assert_eq!(vault.ssh_mount().is_err(), key == "ssh_mount");
        // Written anew it has no server, rather than one in another place.
        let kept = settings.writable();
        assert_eq!(kept.hashicorp_vault, HashiCorpVault::default());
        // The user chooses the usual place.
        let mended = render(
            &text,
            &settings,
            &{
                let mut now = settings.clone();
                let vault = &mut now.hashicorp_vault;
                vault.namespace = Choice::Default;
                vault.kv_mount = Choice::Default;
                vault.ssh_mount = Choice::Default;
                vault.sign_in_mount = Choice::Default;
                now
            },
            &[],
        );
        assert!(!mended.unwrap().unwrap().contains(key));
    }
}

/// A bad value counts as the default, so choosing the default is no difference, and still has to
/// take it out.
#[test]
fn a_touched_setting_is_written_also_for_its_default() {
    let text = "format = 1\n[sessions]\nconnect_timeout = 3\npicture = \"sharp\"\n";
    let (settings, _) = read(text);
    let touch = |text: &str, keys: &[&str]| {
        let (settings, _) = read(text);
        render(text, &settings, &settings, keys).unwrap()
    };
    let new = touch(text, &["sessions.connect_timeout"]).unwrap();
    assert_eq!(new, text.replace("connect_timeout = 3\n", ""));
    // With another value it is replaced.
    let mut now = settings.clone();
    now.sessions.picture = Picture::Best;
    let new = render(text, &settings, &now, &["sessions.picture"]);
    assert!(new.unwrap().unwrap().contains("picture = \"best\""));
    // A section that is none, and a list of sources that is none.
    let odd = "format = 1\nsessions = 5\nsource = 1\n";
    let new = touch(odd, &["sessions.reconnect", "source"]).unwrap();
    assert_eq!(new, "format = 1\n");
    // Nothing was there: nothing is written.
    for text in ["", "format = 1\n[sessions]\n"] {
        assert_eq!(touch(text, &["sessions.reconnect", "source"]), None);
    }
}

#[test]
fn at_most_so_many_problems_are_told_each_with_its_line() {
    let text = "[[source]]\nname = 1\n".repeat(5_000);
    let (_, problems) = read(&text);
    assert_eq!(problems.len(), MAX_PROBLEMS);
    // Three for each source: no id, no folder, and the name.
    assert_eq!(problems[5].line, Some(4));
    let lines = Lines::of("a\nb\n\nc");
    let at: Vec<_> = (0..7).map(|offset| lines.at(offset)).collect();
    assert_eq!(at, [1, 1, 2, 2, 3, 4, 4]);
}

#[test]
fn a_certificate_setting_that_cannot_be_read_trusts_nobody() {
    let text = "[hashicorp_vault]\naddress = \"https://vault.example.org\"\n\
                server_certificate = \"ca.pem\"\n";
    let (settings, problems) = read(text);
    assert_eq!(problems.len(), 1);
    assert_eq!(
        settings.hashicorp_vault.server_certificate,
        ServerCertificate::NotUnderstood
    );
    let kept = settings.writable();
    assert_eq!(kept.hashicorp_vault.address, None);
    changed(text, |settings| {
        settings.hashicorp_vault.server_certificate = ServerCertificate::System;
    });
}

fn path() -> impl Strategy<Value = FullPath> {
    "[a-zA-Z0-9 ._\"'#=\\[\\]-]{1,30}"
        .prop_map(|rest| FullPath::new(format!("{ROOT}{rest}")).unwrap())
}

fn place() -> impl Strategy<Value = CredentialPlace> {
    let field = || "[a-zA-Z_ .\"\\\\-]{1,20}".prop_map(|name| FieldName::new(name).unwrap());
    let kv = (
        "[a-z]{1,8}(/[a-z\"# ]{1,8}){0,3}",
        select(CredentialKind::ALL),
        field(),
        option::of(field()),
        option::of(asya_connect_model::strategies::user_name()),
        option::of(Just(KeyPath::new("~/.ssh/id_ed25519").unwrap())),
        option::of(Just(VaultMount::new("team/kv").unwrap())),
    )
        .prop_map(|(path, kind, field, user_field, user, key_file, mount)| {
            CredentialPlace::HashiCorpVault(Box::new(KvPlace {
                mount,
                user_field,
                user,
                key_file,
                ..KvPlace::new(KvPath::new(path).unwrap(), kind, field)
            }))
        });
    prop_oneof![Just(CredentialPlace::Ask), kv]
}

prop_compose! {
    fn settings()(
        seconds in 5_u8..=120,
        picture in select(Picture::ALL),
        downloads in prop_oneof![
            Just(DownloadFolder::Downloads),
            Just(DownloadFolder::AskEveryTime),
            path().prop_map(DownloadFolder::Folder)
        ],
        pixels in 6_u8..=72,
        scheme in "[a-zA-Z\"'\\\\]{1,20}",
        size in select(UiSize::ALL),
        release_key in select(ReleaseKey::OFFERED),
        lock_after in option::of(1_u16..=1440),
        switches in any::<[bool; 5]>(),
        ca_file in option::of(path()),
        sources in vec(
            (asya_connect_model::strategies::source_id(), asya_connect_model::strategies::name(), path()),
            0..4
        ),
        namespace in option::of(Just(VaultNamespace::new("team").unwrap())),
        credentials in btree_map(asya_connect_model::strategies::credential_name(), place(), 0..5),
    ) -> Settings {
        let mut settings = Settings::default();
        settings.sessions.connect_timeout = ConnectTimeout::new(seconds).unwrap();
        settings.sessions.picture = picture;
        settings.sessions.reconnect = switches[0];
        settings.sessions.share_jump_hosts = switches[4];
        settings.files.downloads = downloads;
        settings.files.show_hidden = switches[1];
        settings.terminal.font_size = FontSize::new(pixels).unwrap();
        settings.terminal.dark_colors = SchemeName::new(scheme).unwrap();
        settings.terminal.cursor_blink = switches[2];
        settings.appearance.size = size;
        settings.keyboard.release_key = release_key;
        settings.security.lock_after = lock_after
            .map_or(LockAfter::Never, |minutes| LockAfter::minutes(minutes).unwrap());
        settings.security.lock_with_screen = switches[3];
        if let Some(file) = ca_file {
            settings.hashicorp_vault.server_certificate = ServerCertificate::File(file);
        }
        settings.hashicorp_vault.namespace = namespace.map_or(Choice::Default, Choice::Set);
        for (id, name, folder) in sources {
            if settings.sources.iter().all(|source| source.id != id) {
                settings.sources.push(SourceEntry { id, name, folder });
            }
        }
        settings.credentials = credentials;
        settings
    }
}

/// Lines of a file somebody wrote, with keys of a later version and values out of bounds among them.
fn lines() -> impl Strategy<Value = String> {
    vec(
        select(vec![
            "[sessions]",
            "[terminal]",
            "[later]",
            "[credentials.a]",
            "[[source]]",
            "# a comment",
            "connect_timeout = 20",
            "connect_timeout = -1",
            "reconnect = false # yes",
            "font_size = 20",
            "later = { a = 1 }",
            "from = \"ask\"",
            "name = \"x\"",
            "sessions = 1",
            "credentials = []",
            "source = [{ name = \"x\" }]",
        ]),
        0..12,
    )
    .prop_map(|lines| lines.join("\n"))
}

proptest! {
    /// Settings written into an empty file, or over others, are read as they were.
    #[test]
    fn what_is_written_is_read(one in settings(), other in settings()) {
        let first = render("", &Settings::default(), &one, &[]).unwrap().unwrap_or_default();
        prop_assert_eq!(&parse(first.as_bytes()).unwrap(), &(one.clone(), vec![]));
        let second = render(&first, &one, &other, &[]).unwrap().unwrap_or(first);
        let (read, problems) = parse(second.as_bytes()).unwrap();
        prop_assert_eq!(problems, vec![]);
        // The sources keep their order in the file.
        let sorted = |mut settings: Settings| {
            settings.sources.sort_by_key(|source| source.id);
            settings
        };
        prop_assert_eq!(sorted(read), sorted(other));
    }

    /// Two changes of different settings, each made to what the other wrote, are both there.
    #[test]
    fn changes_of_two_writers_are_both_kept(text in lines(), pixels in 6_u8..=72) {
        let Ok((was, _)) = parse(text.as_bytes()) else {
            return Ok(());
        };
        let mut one = was.clone();
        one.appearance.theme = Theme::Dark;
        let text = render(&text, &was, &one, &[]).unwrap().unwrap();
        let (then, _) = parse(text.as_bytes()).unwrap();
        let mut two = then.clone();
        two.terminal.font_size = FontSize::new(pixels).unwrap();
        let text = render(&text, &then, &two, &[]).unwrap().unwrap_or(text);
        let (read, _) = parse(text.as_bytes()).unwrap();
        one.terminal.font_size = two.terminal.font_size;
        prop_assert_eq!(read, one);
    }

    /// Whatever is in the file: no panic, and what a later version wrote stays.
    #[test]
    fn nothing_in_the_file_makes_it_stop(bytes in vec(any::<u8>(), 0..300), text in lines()) {
        let _ = parse(&bytes);
        if let Ok((was, _)) = parse(text.as_bytes()) {
            let mut now = was.clone();
            now.sessions.ask_before_closing = false;
            now.credentials_unknown = false;
            now.credentials.insert(credential("new"), CredentialPlace::Ask);
            let new = render(&text, &was, &now, &[]).unwrap().unwrap();
            prop_assert_eq!(parse(new.as_bytes()).unwrap().0, now);
            prop_assert_eq!(new.matches("later = {").count(), text.matches("later = {").count());
            prop_assert_eq!(new.matches("# a comment").count(), text.matches("# a comment").count());
        }
    }
}
