//! The command line.
//!
//! ```text
//! asya-connect [--color-scheme light|dark] [--] [LINK...]
//! asya-connect --check-isolation | --help | --version
//! ```
//!
//! `--check-isolation` starts a session's process as for a connection, says how it is locked in, and stops
//! (`view::isolation`). It opens no window, source or vault, and asks nothing of the desktop.
//!
//! A link (`ssh://…`) comes from a browser or another program, through the desktop: it is untrusted. It
//! opens the connect dialog filled in and never connects by itself. What the desktop starts us with has
//! `--` before the links, so that no link can be taken for an option.
//!
//! Qt's own command-line options (`-platform`, `-style`…) are not accepted: the window looks
//! the same everywhere, and the platform is chosen by Qt from the session (`QT_QPA_PLATFORM`
//! still works for testing). Qt does not see the command line at all (`crate::new_application`).

use std::ffi::OsString;

use asya_connect_platform::instance::{MAX_URIS, UntrustedLink};

use crate::view::appearance::Theme;

/// What the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Open the window.
    Run(Options),
    /// Say how sessions are locked in on this computer and stop.
    CheckIsolation,
    /// Print the usage and stop.
    Help,
    /// Print the version and stop.
    Version,
}

/// Options for running the window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Draw with this scheme instead of following the desktop.
    pub color_scheme: Option<Theme>,
    /// What to open in the connect dialog.
    pub links: Vec<UntrustedLink>,
}

/// A command line that cannot be run.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CliError {
    /// An option this program does not have: its name, without what was given with it, which may be
    /// anything.
    #[error("unknown option {0:?}")]
    UnknownOption(String),
    /// An option given without the value it needs.
    #[error("{0} needs a value")]
    MissingValue(&'static str),
    /// A value the option does not accept.
    #[error("{option} accepts {accepted}, not {value:?}")]
    BadValue {
        /// The option.
        option: &'static str,
        /// What it accepts.
        accepted: &'static str,
        /// What was given.
        value: String,
    },
    /// The same option twice.
    #[error("{0} is given more than once")]
    Repeated(&'static str),
    /// An argument that is no link. It is not repeated: what was meant as one may hold a password, and
    /// this goes to the desktop's log when a browser started us.
    #[error(
        "an argument is not a link: one starts with a name and a colon, as ssh://, and has no spaces"
    )]
    NotALink,
    /// More links than a running Asya Connect takes at once.
    #[error("at most {MAX_URIS} links can be opened at once")]
    TooManyLinks,
    /// An argument that is not UTF-8 text; not repeated either.
    #[error("an argument is not UTF-8 text")]
    NotUnicode,
}

/// The usage text for `--help` and after an error.
pub const USAGE: &str = "\
Usage: asya-connect [--color-scheme light|dark] [--] [LINK...]
       asya-connect --check-isolation | --help | --version

A link (ssh://, rdp://, vnc://) fills in the connect dialog. Nothing connects by itself.

Options:
  --color-scheme light|dark  Draw light or dark instead of following the desktop
  --check-isolation          Start a session's process without a connection and say how it
                             is locked in. Exit status: 0 fully, 3 partly, 1 not at all
  --help                     Print this text
  --version                  Print the version
";

const COLOR_SCHEME: &str = "--color-scheme";
const CHECK_ISOLATION: &str = "--check-isolation";

/// How much of an unknown option is said again.
const MAX_OPTION_NAME: usize = 32;

/// Reads the arguments that follow the program's name.
///
/// # Errors
///
/// [`CliError`] for an argument that is not UTF-8, an unknown option, a missing or wrong
/// value, a repeated option, something that is no link, or too many links.
pub fn parse<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut options = Options::default();
    let mut args = args
        .into_iter()
        .map(|arg| arg.into().into_string().map_err(|_| CliError::NotUnicode));
    let mut only_links = false;
    while let Some(arg) = args.next() {
        let arg = arg?;
        if only_links || !arg.starts_with('-') {
            options.links.push(link(&arg)?);
            if options.links.len() > MAX_URIS {
                return Err(CliError::TooManyLinks);
            }
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => {
                (name.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        match name.as_str() {
            CHECK_ISOLATION if inline.is_none() => return Ok(Command::CheckIsolation),
            "--help" | "-h" if inline.is_none() => return Ok(Command::Help),
            "--version" if inline.is_none() => return Ok(Command::Version),
            COLOR_SCHEME => {
                let value = match inline {
                    Some(value) => value,
                    None => args.next().ok_or(CliError::MissingValue(COLOR_SCHEME))??,
                };
                if options.color_scheme.is_some() {
                    return Err(CliError::Repeated(COLOR_SCHEME));
                }
                options.color_scheme = Some(match value.as_str() {
                    "light" => Theme::Light,
                    "dark" => Theme::Dark,
                    _ => {
                        return Err(CliError::BadValue {
                            option: COLOR_SCHEME,
                            accepted: "light or dark",
                            value,
                        });
                    }
                });
            }
            "--" if inline.is_none() => only_links = true,
            _ => return Err(CliError::UnknownOption(option_name(&arg))),
        }
    }
    Ok(Command::Run(options))
}

/// The start of `arg` that looks like an option's name.
fn option_name(arg: &str) -> String {
    arg.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(MAX_OPTION_NAME)
        .collect()
}

/// `arg` as a link: text with a scheme (RFC 3986). Which schemes Asya Connect knows is the connect
/// dialog's to say.
fn link(arg: &str) -> Result<UntrustedLink, CliError> {
    let scheme = arg.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    });
    match UntrustedLink::new(arg) {
        Ok(link) if scheme => Ok(link),
        _ => Err(CliError::NotALink),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(unix, path = "unix.rs")]
    #[cfg_attr(windows, path = "windows.rs")]
    mod sys;

    fn run(scheme: Option<Theme>) -> Result<Command, CliError> {
        Ok(Command::Run(Options {
            color_scheme: scheme,
            links: Vec::new(),
        }))
    }

    #[test]
    fn no_arguments_follow_the_desktop() {
        assert_eq!(parse(Vec::<String>::new()), run(None));
    }

    #[test]
    fn color_scheme_in_both_spellings() {
        assert_eq!(parse(["--color-scheme", "dark"]), run(Some(Theme::Dark)));
        assert_eq!(parse(["--color-scheme=light"]), run(Some(Theme::Light)));
    }

    #[test]
    fn questions_that_open_no_window() {
        assert_eq!(parse(["--check-isolation"]), Ok(Command::CheckIsolation));
        assert_eq!(
            parse(["--check-isolation=full"]),
            Err(CliError::UnknownOption("--check-isolation".to_owned()))
        );
        assert_eq!(parse(["--help"]), Ok(Command::Help));
        assert_eq!(parse(["-h"]), Ok(Command::Help));
        assert_eq!(parse(["--version"]), Ok(Command::Version));
        assert_eq!(
            parse(["--version=1"]),
            Err(CliError::UnknownOption("--version".to_owned()))
        );
    }

    #[test]
    fn wrong_values_are_refused() {
        assert_eq!(
            parse(["--color-scheme"]),
            Err(CliError::MissingValue(COLOR_SCHEME))
        );
        assert_eq!(
            parse(["--color-scheme", "Dark"]),
            Err(CliError::BadValue {
                option: COLOR_SCHEME,
                accepted: "light or dark",
                value: "Dark".to_owned()
            })
        );
        assert_eq!(
            parse(["--color-scheme=dark", "--color-scheme=light"]),
            Err(CliError::Repeated(COLOR_SCHEME))
        );
    }

    #[test]
    fn unknown_options_and_qt_options_are_refused() {
        assert_eq!(
            parse(["-platform", "xcb"]),
            Err(CliError::UnknownOption("-platform".to_owned()))
        );
        // What comes with one is not said again.
        for arg in [
            "--password=secret",
            "--password:secret",
            "--password secret",
        ] {
            assert_eq!(
                parse([arg]),
                Err(CliError::UnknownOption("--password".to_owned())),
                "{arg}"
            );
        }
    }

    fn links(text: &[&str]) -> Vec<UntrustedLink> {
        text.iter()
            .map(|link| UntrustedLink::new(*link).unwrap())
            .collect()
    }

    #[test]
    fn links_are_taken_with_and_without_the_mark_before_them() {
        let two = ["ssh://host.example", "rdp://192.0.2.7:3390"];
        let Ok(Command::Run(options)) = parse(two) else {
            panic!("two links");
        };
        assert_eq!(options.links, links(&two));
        let Ok(Command::Run(options)) = parse(["--color-scheme=dark", "--", two[0]]) else {
            panic!("a link after the mark");
        };
        assert_eq!(options.color_scheme, Some(Theme::Dark));
        assert_eq!(options.links, links(&two[..1]));
    }

    /// What a page puts into a link must not become an option of ours.
    #[test]
    fn nothing_after_the_mark_is_an_option() {
        for arg in [
            "--version",
            "--check-isolation",
            "--color-scheme=dark",
            "-platform",
            "--",
        ] {
            assert_eq!(parse(["--", arg]), Err(CliError::NotALink), "{arg}");
        }
    }

    #[test]
    fn what_is_no_link_is_refused() {
        for arg in [
            "host",
            "",
            "://host",
            "1ssh://host",
            "ssh://a b",
            "ssh://host\n",
            "ssh://h\u{f6}st",
        ] {
            assert_eq!(parse(["--", arg]), Err(CliError::NotALink), "{arg:?}");
        }
        assert_eq!(
            parse(vec!["ssh://host"; MAX_URIS + 1]),
            Err(CliError::TooManyLinks)
        );
        assert!(parse(vec!["ssh://host"; MAX_URIS]).is_ok());
    }

    #[test]
    fn errors_read_as_sentences() {
        assert_eq!(
            CliError::BadValue {
                option: COLOR_SCHEME,
                accepted: "light or dark",
                value: "blue".to_owned()
            }
            .to_string(),
            "--color-scheme accepts light or dark, not \"blue\""
        );
    }

    #[test]
    fn arguments_that_are_not_utf8_are_refused_not_a_panic() {
        let bad = sys::bad_option();
        assert_eq!(parse([bad.clone()]), Err(CliError::NotUnicode));
        assert_eq!(
            parse([OsString::from("--color-scheme"), bad]),
            Err(CliError::NotUnicode)
        );
    }
}
