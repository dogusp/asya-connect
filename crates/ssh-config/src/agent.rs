//! Which ssh-agent a configuration names (`IdentityAgent`, and the path of a `ForwardAgent`), read as
//! `ssh.c` reads it, and never one of another computer.
//!
//! On Windows an agent is a named pipe, and the name of one may lead to a server
//! (`\\server\pipe\x`, and by way of `..` also one that starts with `\\.\pipe\`): opening it signs in
//! there with the user's account, before anybody has looked at what answers. So a path counts only if
//! [`AgentPath`] takes it, on every system, and one that does not is reported.

use asya_connect_model::{AgentPath, FieldProblem};

use crate::expand::Tokens;
use crate::{ConfigError, LocalContext};

/// The word for the agent of `SSH_AUTH_SOCK` (`SSH_AUTHSOCKET_ENV_NAME`).
const OF_THE_USER: &str = "SSH_AUTH_SOCK";

/// `IdentityAgent` as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityAgent {
    /// `none`, or a variable that is not set: no agent is asked.
    None,
    /// `SSH_AUTH_SOCK`: the user's own, as without the setting.
    OfTheUser,
    /// The one at this socket or pipe, and no other.
    At(AgentPath),
}

/// An agent's path that was left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedAgent {
    /// The setting, in lower case: `identityagent` or `forwardagent`.
    pub keyword: &'static str,
    /// The path as written. It is the configuration's text: to be shown as plain text only.
    pub written: String,
    /// What is wrong with it, in words for the user.
    pub problem: FieldProblem,
}

/// Reads the value of `keyword`. One that is refused is put into `refused`, and names no agent.
///
/// # Errors
/// [`ConfigError::Expansion`] where `ssh` stops too, in the user's own configuration. In one that
/// somebody else wrote no variable has a value: a path with one names no agent, and is looked at as
/// it is written.
pub(crate) fn read(
    keyword: &'static str,
    written: &str,
    tokens: &Tokens,
    local: &LocalContext,
    trusted: bool,
    refused: &mut Vec<RefusedAgent>,
) -> Result<Option<IdentityAgent>, ConfigError> {
    let path = match written.strip_prefix('$') {
        // The older form, a variable's name alone.
        Some(name) if !name.starts_with('{') => local.variable(name).unwrap_or_default(),
        _ => match local.file(written, tokens) {
            Ok(path) => path,
            Err(error) if trusted => return Err(error),
            Err(_) => match AgentPath::new(written) {
                Err(
                    FieldProblem::NetworkPath | FieldProblem::PipeName | FieldProblem::ParentFolder,
                ) => written.to_owned(),
                _ => String::new(),
            },
        },
    };
    Ok(match path.as_str() {
        "" | "none" => Some(IdentityAgent::None),
        OF_THE_USER => Some(IdentityAgent::OfTheUser),
        _ => match AgentPath::new(path.as_str()) {
            Ok(agent) => Some(IdentityAgent::At(agent)),
            Err(problem) => {
                refused.push(RefusedAgent {
                    keyword,
                    written: written.to_owned(),
                    problem,
                });
                None
            }
        },
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use super::*;
    use crate::{MemoryFiles, Power, Query, ResolvedHost, SshConfig};

    fn at(path: &str) -> Option<IdentityAgent> {
        Some(IdentityAgent::At(AgentPath::new(path).unwrap()))
    }

    fn local() -> LocalContext {
        LocalContext::new("alice", 1000, "/h", "desk")
            .with_variable("AGENT", "/run/agent")
            .with_variable("EMPTY", "")
            .with_variable("AWAY", r"\\server.example.com\pipe\x")
    }

    /// The user's own configuration.
    fn own(text: &str) -> Result<ResolvedHost, ConfigError> {
        let files = MemoryFiles::new().with_file("/h/.ssh/config", text, 1000, 0o600);
        SshConfig::load_from(Arc::new(files), Path::new("/h/.ssh/config"), local())?
            .resolve(&Query::new("a"))
    }

    /// The same text from somebody else.
    fn imported(text: &str) -> ResolvedHost {
        SshConfig::from_text(text, local())
            .unwrap()
            .resolve(&Query::new("a"))
            .unwrap()
    }

    #[test]
    fn an_agent_is_read_as_ssh_reads_it() {
        for (value, expected) in [
            ("none", Some(IdentityAgent::None)),
            ("SSH_AUTH_SOCK", Some(IdentityAgent::OfTheUser)),
            ("$AGENT", at("/run/agent")),
            ("$NOT_SET", Some(IdentityAgent::None)),
            ("$EMPTY", Some(IdentityAgent::None)),
            ("${AGENT}", at("/run/agent")),
            ("${AGENT}/%n", at("/run/agent/a")),
            ("~/.ssh/agent", at("/h/.ssh/agent")),
            ("%d/agent", at("/h/agent")),
            (
                r#""\\\\.\\pipe\\openssh-ssh-agent""#,
                at(r"\\.\pipe\openssh-ssh-agent"),
            ),
            (
                "//./pipe/openssh-ssh-agent",
                at("//./pipe/openssh-ssh-agent"),
            ),
        ] {
            let host = own(&format!("IdentityAgent {value}\nIdentityAgent /later\n")).unwrap();
            assert_eq!(host.identity_agent, expected, "{value}");
            assert!(host.refused_agents.is_empty(), "{value}");
            // Another agent than the user's own is for the user to allow.
            let is_power = host
                .powers()
                .iter()
                .any(|power| matches!(power, Power::IdentityAgent(_)));
            let has_path = matches!(expected, Some(IdentityAgent::At(_)));
            assert_eq!(is_power, has_path, "{value}");
        }
        assert_eq!(own("Port 2\n").unwrap().identity_agent, None);
        // `ssh` stops at these.
        for value in ["${NOT_SET}/agent", "%Z", "~bob/agent"] {
            assert!(
                matches!(
                    own(&format!("IdentityAgent {value}\n")),
                    Err(ConfigError::Expansion { .. })
                ),
                "{value}"
            );
        }
    }

    /// Paths that Windows follows to another computer, or to no agent of this one.
    const HOSTILE: [(&str, FieldProblem); 8] = [
        (
            r#""\\\\server.example.com\\pipe\\x""#,
            FieldProblem::NetworkPath,
        ),
        ("//server.example.com/pipe/x", FieldProblem::NetworkPath),
        (
            r#""\\\\.\\pipe\\..\\UNC\\server.example.com\\pipe\\x""#,
            FieldProblem::PipeName,
        ),
        (
            "//./pipe/../UNC/server.example.com/pipe/x",
            FieldProblem::PipeName,
        ),
        (
            "//?/UNC/server.example.com/pipe/x",
            FieldProblem::NetworkPath,
        ),
        (
            "//./UNC/server.example.com/pipe/x",
            FieldProblem::NetworkPath,
        ),
        ("//./pipe/", FieldProblem::PipeName),
        ("/run/../agent", FieldProblem::ParentFolder),
    ];

    #[test]
    fn an_agent_of_another_computer_is_left_out_and_reported() {
        for (value, problem) in HOSTILE {
            for (setting, keyword) in [
                ("IdentityAgent", "identityagent"),
                ("ForwardAgent", "forwardagent"),
            ] {
                let text = format!("{setting} {value}\n");
                for host in [own(&text).unwrap(), imported(&text)] {
                    assert_eq!(host.identity_agent, None, "{text}");
                    let [refused] = host.refused_agents.as_slice() else {
                        panic!("{text}: {:?}", host.refused_agents);
                    };
                    assert_eq!(refused.keyword, keyword, "{text}");
                    assert_eq!(refused.problem, problem, "{text}");
                    assert!(host.powers().is_empty(), "{text}");
                    assert!(host.unsupported.iter().any(|k| k == keyword), "{text}");
                }
            }
        }
        // What a variable or a token holds counts as well.
        for value in ["$AWAY", "${AWAY}", "//%n/pipe/x"] {
            let host = own(&format!("IdentityAgent {value}\n")).unwrap();
            assert_eq!(host.identity_agent, None, "{value}");
            assert_eq!(host.refused_agents[0].problem, FieldProblem::NetworkPath);
            assert_eq!(host.refused_agents[0].written, value);
        }
    }

    #[test]
    fn a_variable_in_what_somebody_else_wrote_names_no_agent() {
        for value in ["$AGENT", "${AGENT}", "${AGENT}/x", "$AWAY"] {
            let host = imported(&format!("IdentityAgent {value}\n"));
            assert_eq!(host.identity_agent, Some(IdentityAgent::None), "{value}");
            assert!(host.refused_agents.is_empty(), "{value}");
        }
        // And hides no other computer.
        let host = imported("IdentityAgent //server.example.com/pipe/${X}\n");
        assert_eq!(host.refused_agents.len(), 1);
    }
}
