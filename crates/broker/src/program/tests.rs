//! Reading a command, its environment and its lines. That a program runs and ends is in
//! `tests/program.rs`.

use proptest::prelude::*;
use tokio::io::{AsyncWriteExt, duplex};

use super::*;

const TOKENS: Tokens<'static> = Tokens {
    host: "web-01.example.internal",
    typed: "web-01",
    port: 2222,
    user: "maria",
    alias: None,
};

/// The words of a command, without looking for its program.
fn read(command: &str, tokens: &Tokens<'_>) -> Result<Vec<String>, ProxyCommandError> {
    let written = Written::read(command)?;
    let mut words = vec![written.program.clone()];
    words.extend(written.arguments(tokens)?);
    Ok(words)
}

fn words_are(command: &str, wanted: &[&str]) {
    let wanted: Vec<String> = wanted.iter().map(ToString::to_string).collect();
    assert_eq!(read(command, &TOKENS), Ok(wanted), "{command:?}");
}

fn fails(command: &str, error: ProxyCommandError) {
    assert_eq!(read(command, &TOKENS), Err(error.clone()), "{command:?}");
    assert_eq!(ProxyCommand::check(command), Err(error), "{command:?}");
}

#[test]
fn words_are_split_as_in_ssh_config() {
    words_are("nc %h %p", &["nc", "web-01.example.internal", "2222"]);
    words_are("  nc \t -X  5 ", &["nc", "-X", "5"]);
    words_are("nc 'a b' \"c d\" e'f 'g", &["nc", "a b", "c d", "ef g"]);
    words_are("nc '' \"\"", &["nc", "", ""]);
    words_are(r#"nc "a\"b" 'c\'d' "e\\f""#, &["nc", "a\"b", "c'd", r"e\f"]);
    // Before any other sign it is itself, also inside quotes.
    words_are(
        r#""C:\Program Files\nc.exe" x"#,
        &[r"C:\Program Files\nc.exe", "x"],
    );
    words_are("nc 100%% a%%h", &["nc", "100%", "a%h"]);
    words_are("nc * a#b a~ $", &["nc", "*", "a#b", "a~", "$"]);
}

#[cfg(unix)]
#[test]
fn a_backslash_outside_quotes_escapes() {
    words_are(r"nc a\ b c\\d \'e \n", &["nc", "a b", r"c\d", "'e", r"\n"]);
}

#[cfg(windows)]
#[test]
fn a_backslash_outside_quotes_divides_folders() {
    words_are(
        r"C:\tools\nc.exe a\ b \\files\x",
        &[r"C:\tools\nc.exe", r"a\", "b", r"\\files\x"],
    );
}

#[test]
fn every_token_is_replaced_inside_its_word() {
    words_are(
        "x [%h]:%p %r@%n %k",
        &[
            "x",
            "[web-01.example.internal]:2222",
            "maria@web-01",
            "web-01",
        ],
    );
    words_are("x '%h' \"%p\"", &["x", "web-01.example.internal", "2222"]);
    let alias = Tokens {
        alias: Some("cluster"),
        ..TOKENS
    };
    assert_eq!(read("x %k", &alias).unwrap(), ["x", "cluster"]);
}

/// A value is never read again: not split, not unquoted, not expanded.
#[test]
fn a_value_stays_one_word() {
    let odd = Tokens {
        user: "a b'c\"d %h $(x) | y\\",
        ..TOKENS
    };
    assert_eq!(read("x %r z", &odd).unwrap(), ["x", odd.user, "z"]);
}

#[test]
fn a_value_that_could_be_an_option_is_refused_wherever_it_stands() {
    let bad = |text: &'static str| {
        [
            (
                Tokens {
                    host: text,
                    ..TOKENS
                },
                "h",
                TokenValue::Host,
            ),
            (
                Tokens {
                    typed: text,
                    ..TOKENS
                },
                "n",
                TokenValue::Typed,
            ),
            (
                Tokens {
                    typed: text,
                    ..TOKENS
                },
                "k",
                TokenValue::Typed,
            ),
            (
                Tokens {
                    user: text,
                    ..TOKENS
                },
                "r",
                TokenValue::User,
            ),
            (
                Tokens {
                    alias: Some(text),
                    ..TOKENS
                },
                "k",
                TokenValue::Alias,
            ),
        ]
    };
    for (tokens, letter, what) in bad("-oProxyCommand=x") {
        for command in [format!("x %{letter}"), format!("x a%{letter}")] {
            let wanted = Err(ProxyCommandError::LooksLikeAnOption(what));
            assert_eq!(read(&command, &tokens), wanted, "{command}");
        }
        // What is not used does no harm.
        assert!(read("x %p", &tokens).is_ok());
    }
    for (tokens, letter, what) in bad("") {
        let wanted = Err(ProxyCommandError::EmptyValue(what));
        assert_eq!(read(&format!("x %{letter}-v"), &tokens), wanted);
    }
    for text in ["a\nb", "a\0", "\u{1b}[2J", "a\u{85}"] {
        for (tokens, letter, what) in bad(text) {
            let wanted = Err(ProxyCommandError::ControlInValue(what));
            assert_eq!(read(&format!("x %{letter}"), &tokens), wanted);
        }
    }
}

#[test]
fn what_needs_a_shell_is_said() {
    for (command, sign) in [
        ("nc %h %p | tee log", "|"),
        ("nc %h %p 2>/dev/null", ">"),
        ("nc <x", "<"),
        ("a && b", "&"),
        ("a; b", ";"),
        ("(a)", "( )"),
        ("a `b`", "`"),
        ("a \"`b`\"", "`"),
        ("a $(b)", "$("),
        ("a \"$(b)\"", "$("),
        ("a $HOME/x", "$"),
        ("a \"${HOME}\"", "$"),
        ("a $1", "$"),
        ("~/bin/proxy %h", "~"),
        ("a ~/key", "~"),
        ("a # b", "#"),
        ("exec nc %h %p", "exec"),
        ("LANG=C nc %h %p", "="),
    ] {
        fails(command, ProxyCommandError::NeedsShell { sign });
    }
    // In single quotes a shell would do nothing with them either.
    words_are("x '| $(a) `b` ~ ; &'", &["x", "| $(a) `b` ~ ; &"]);
    words_are("x \"a | b; ~\" k=v", &["x", "a | b; ~", "k=v"]);
}

#[test]
fn a_command_that_cannot_be_read_is_refused() {
    for empty in ["", "  \t", "''", "\"\" x"] {
        fails(empty, ProxyCommandError::Empty);
    }
    for open in ["nc 'a", "nc \"a b", "nc 'a\"", "'"] {
        fails(open, ProxyCommandError::UnclosedQuote);
    }
    for control in ["nc a\nb", "nc \0", "nc '\r'", "nc \u{9b}"] {
        fails(control, ProxyCommandError::ControlCharacter);
    }
    for (command, token) in [
        ("x %u", "%u"),
        ("x %", "%"),
        ("x %C", "%C"),
        ("x '% h'", "% "),
    ] {
        let token = token.to_owned();
        fails(command, ProxyCommandError::UnknownToken { token });
    }
    for command in ["%h", "/opt/%r/proxy %h", "'%n'"] {
        fails(command, ProxyCommandError::TokenInProgram);
    }
}

/// It can be done before the approval: whether there is such a program only `run_proxy` says.
#[test]
fn a_command_is_read_without_looking_for_its_program() {
    for program in [
        "no-such-program-anywhere",
        "/no/such/program",
        "relative/program",
        r#""\\\\files.example.org\\tools\\proxy.exe""#,
    ] {
        let command = ProxyCommand::new(&format!("{program} %h"), &TOKENS).unwrap();
        assert_eq!(command.arguments, [TOKENS.host], "{program}");
    }
}

/// What a log may hold: neither the command, which can have a password in it, nor a path.
#[test]
fn nothing_of_the_command_is_in_a_log() {
    let command = ProxyCommand {
        program: "/opt/hidden".to_owned(),
        arguments: vec!["hidden".into()],
    };
    assert!(!format!("{command:?} {TOKENS:?}").contains("hidden"));
    let error = ProxyCommandError::NotFound {
        program: ProgramName("hidden".to_owned()),
        in_flatpak: true,
    };
    assert!(!format!("{error:?} {error}").contains("hidden"));
    assert!(error.to_string().contains("Flatpak"));
    let ProxyCommandError::NotFound { program, .. } = error else {
        panic!("it was made above");
    };
    assert_eq!(program.as_str(), "hidden");
}

#[test]
fn the_program_gets_the_environment_without_ours() {
    let of = |name: &str| (OsString::from(name), OsString::from("value"));
    let kept = [
        "PATH",
        "HOME",
        "SSH_AUTH_SOCK",
        "https_proxy",
        "MY_ASYA_CONNECT_X",
    ];
    let ours = [
        "ASYA_CONNECT_ON_SCREEN",
        "asya_connect_x",
        "XDG_ACTIVATION_TOKEN",
        "DESKTOP_STARTUP_ID",
        "APPIMAGE",
        "APPDIR",
        "ARGV0",
        "OWD",
        "QT_WAYLAND_TEXT_INPUT_PROTOCOL",
        "=C:",
        "",
    ];
    let all = kept.iter().chain(&ours).map(|name| of(name));
    assert_eq!(environment(all), kept.map(of));
}

async fn lines_of(said: &[u8]) -> Vec<String> {
    let (mut program, errors) = duplex(64);
    let lines = Lines::default();
    let writing = async {
        program.write_all(said).await.unwrap();
        drop(program);
    };
    let reading = async {
        read_lines(errors, &lines).await;
        lines.close();
    };
    tokio::join!(writing, reading);
    let mut all = Vec::new();
    while let Some(line) = lines.next().await {
        all.push(line);
    }
    all
}

#[tokio::test]
async fn lines_are_short_and_plain() {
    assert_eq!(
        lines_of(b"one\r\ntwo\n\n  \n10%\r20%\rlast").await,
        ["one", "two", "10%", "20%", "last"]
    );
    assert_eq!(
        lines_of("a\u{1b}[31m\u{202e}b\0\n".as_bytes()).await,
        ["a\u{241b}[31mb\u{2400}"]
    );
    assert_eq!(lines_of(b"\xff\xfe\n").await, ["\u{fffd}\u{fffd}"]);
    // No character is cut in two: 167 of three bytes would be 501.
    let long = "\u{20ac}".repeat(4000);
    assert_eq!(lines_of(long.as_bytes()).await, ["\u{20ac}".repeat(166)]);
}

#[tokio::test]
async fn the_newest_lines_wait_for_a_slow_reader() {
    let all: String = (0..MAX_LINES + 50).map(|n| format!("{n}\n")).collect();
    let lines = lines_of(all.as_bytes()).await;
    assert_eq!(lines.len(), MAX_LINES);
    assert_eq!(lines[0], "50");
    assert_eq!(lines[MAX_LINES - 1], (MAX_LINES + 49).to_string());
}

#[tokio::test]
async fn a_reader_is_woken_by_a_line_and_by_the_end() {
    let lines = Arc::new(Lines::default());
    let reading = tokio::spawn({
        let lines = lines.clone();
        async move { (lines.next().await, lines.next().await) }
    });
    tokio::task::yield_now().await;
    lines.push("one".to_owned());
    tokio::task::yield_now().await;
    lines.close();
    let read = tokio::time::timeout(Duration::from_secs(10), reading).await;
    assert_eq!(read.unwrap().unwrap(), (Some("one".to_owned()), None));
}

proptest! {
    /// Any text is read or refused, and values change no word but their own.
    #[test]
    fn values_make_no_words_and_no_options(
        command in "[a-z%hnprk'\"\\\\ \t$|=-]{0,40}",
        value in ".{0,12}",
    ) {
        let odd = Tokens { host: &value, typed: &value, port: 1, user: &value, alias: Some(&value) };
        if let Ok(words) = read(&command, &odd) {
            let plain = Tokens { host: "x", typed: "x", port: 1, user: "x", alias: Some("x") };
            let written = read(&command, &plain).unwrap();
            prop_assert_eq!(words.len(), written.len());
            prop_assert_eq!(&words[0], &written[0]);
            for (word, written) in words.iter().zip(&written) {
                prop_assert_eq!(word.starts_with('-'), written.starts_with('-'));
            }
        }
    }

    /// A word in single quotes comes back as it was, if it has neither these nor a backslash nor a token.
    #[test]
    fn quoted_words_come_back(words in prop::collection::vec("[^'\\\\%\\p{Cc}]{0,12}", 0..5)) {
        let command = words.iter().fold("x".to_owned(), |all, word| format!("{all} '{word}'"));
        let mut wanted = vec!["x".to_owned()];
        wanted.extend(words);
        prop_assert_eq!(read(&command, &TOKENS), Ok(wanted));
    }
}
