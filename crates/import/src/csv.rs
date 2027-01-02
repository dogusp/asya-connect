//! CSV files of connections (RFC 4180), for lists kept in a spreadsheet or exported by tools
//! Asya Connect has no reader for. The format is documented in `docs/import-csv.md`.
//!
//! The first line names the columns, in any order and case: `host` is required; `name`,
//! `protocol` (`ssh`, `rdp` or `vnc`; SSH when empty), `port`, `user`, `folder` (a path, its
//! parts split by `/`), `domain` (RDP), `key_file` (SSH: the path of a private key),
//! `credential` (the name of a credential in the user's vault), `notes`, `jump` or `jump_host`
//! (the name of another row, an SSH connection to go through) and `password` are read. Any other
//! column is reported and passed over; but a row that says in one of them that it goes through a
//! proxy, a gateway, a tunnel or the like (`is_way`) is skipped. Fields are separated by commas,
//! or by semicolons or tabs when the first line has no comma; a field in double quotes may hold
//! separators, line breaks and
//! doubled quotes. A UTF-8 or UTF-16 byte order mark is read.
//!
//! A `password` column is read as a found secret, never as part of a connection, and the
//! report says that the file holds passwords in clear text. It is taken exactly as written,
//! spaces at its ends included. A row that also names a `credential` or a `key_file` signs in
//! with that, and the report says that its password was not used.
//!
//! The file is read row by row: a row's fields are parts of the file's text, and only one with a
//! doubled quote is copied (and wiped), so the reading takes no memory in proportion to the file.

use std::rc::Rc;

use asya_connect_model::{
    CredentialName, Domain, Field, KeyPath, OrFolder, Protocol, Settings, SshSignIn,
};
use zeroize::Zeroizing;

use crate::Import;
use crate::build::{Builder, JumpRef};
use crate::error::ImportError;
use crate::limits::{MAX_ITEMS, MAX_VALUE_BYTES};
use crate::report::{
    CredentialProblem, CredentialRole, FileNote, Label, NotCarriedReason, SkipReason,
};
use crate::secret::{RawSecret, SecretKind};
use crate::text::{CleanNotes, Piece, check_size, decode, uses_way};

/// The most columns a row may have.
const MAX_COLUMNS: usize = 256;

/// The columns read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Column {
    Name,
    Protocol,
    Host,
    Port,
    User,
    Folder,
    Domain,
    KeyFile,
    Credential,
    Notes,
    Jump,
    Password,
}

impl Column {
    fn from_header(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase().replace([' ', '-'], "_");
        Some(match text.as_str() {
            "name" => Self::Name,
            "protocol" => Self::Protocol,
            "host" => Self::Host,
            "port" => Self::Port,
            "user" => Self::User,
            "folder" => Self::Folder,
            "domain" => Self::Domain,
            "key_file" => Self::KeyFile,
            "credential" => Self::Credential,
            "notes" => Self::Notes,
            "jump" | "jump_host" | "jumphost" => Self::Jump,
            "password" => Self::Password,
            _ => return None,
        })
    }
}

/// Whether a column that is not read says how the server is reached (`proxyjump`,
/// `proxy_command`, `gateway`): by any of these words in its name, unless it says only how to sign in
/// there or on which port.
fn is_way(title: &str) -> bool {
    let title = title.to_ascii_lowercase();
    let title = title.trim();
    let has = ["proxy", "gateway", "jump", "tunnel", "vpn", "bastion"]
        .iter()
        .any(|word| title.contains(word));
    let detail = ["port", "user", "username", "domain", "password"]
        .iter()
        .any(|end| title.ends_with(end));
    has && !detail
}

/// Whether a field of such a column says that the row goes that way.
fn says_way(field: &str) -> bool {
    uses_way(field)
        && !["no", "none", "off", "never", "direct"]
            .iter()
            .any(|off| field.trim().eq_ignore_ascii_case(off))
}

/// The rows of a CSV text (RFC 4180, with LF line ends allowed too), read one at a time.
struct Rows<'t> {
    text: &'t str,
    /// Where the next row starts: always at a character's start, as separators, quotes and line
    /// ends are ASCII.
    at: usize,
    /// Its line, from 1.
    line: usize,
    separator: u8,
}

impl<'t> Rows<'t> {
    fn new(text: &'t str, separator: u8) -> Self {
        Self {
            text,
            at: 0,
            line: 1,
            separator,
        }
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.text.as_bytes().get(at).copied()
    }

    /// Reads the next row into `row`, whose old fields are dropped (and wiped); `false` at the
    /// end of the text.
    fn next_into(&mut self, row: &mut Vec<Piece<'t>>) -> Result<bool, ImportError> {
        row.clear();
        if self.at >= self.text.len() {
            return Ok(false);
        }
        loop {
            let field = if self.byte(self.at) == Some(b'"') {
                self.quoted()?
            } else {
                self.unquoted()
            };
            if field.len() > MAX_VALUE_BYTES || row.len() >= MAX_COLUMNS {
                return Err(ImportError::TooLarge);
            }
            row.push(field);
            match self.byte(self.at) {
                None => return Ok(true),
                Some(b'\r' | b'\n') => {
                    self.at += if self.text.as_bytes()[self.at..].starts_with(b"\r\n") {
                        2
                    } else {
                        1
                    };
                    self.line += 1;
                    return Ok(true);
                }
                // The separator: both kinds of field end at one, a line end or the text's end.
                Some(_) => self.at += 1,
            }
        }
    }

    /// The field at `at`, which does not start with a quote.
    fn unquoted(&mut self) -> Piece<'t> {
        let rest = &self.text[self.at..];
        let separator = self.separator;
        let len = rest
            .bytes()
            .position(|b| b == separator || b == b'\r' || b == b'\n')
            .unwrap_or(rest.len());
        self.at += len;
        Piece::Borrowed(&rest[..len])
    }

    /// The field at `at`, which starts with a quote: the text up to the quote that ends it, a
    /// doubled quote being one.
    fn quoted(&mut self) -> Result<Piece<'t>, ImportError> {
        let unclosed = ImportError::Csv { line: self.line };
        let inner = &self.text[self.at + 1..];
        let mut end = 0;
        let mut doubled = 0;
        loop {
            let Some(quote) = inner[end..].find('"') else {
                return Err(unclosed);
            };
            end += quote;
            if inner[end + 1..].starts_with('"') {
                doubled += 1;
                end += 2;
            } else {
                break;
            }
        }
        let inner = &inner[..end];
        self.line += inner.bytes().filter(|&b| b == b'\n').count();
        self.at += end + 2;
        match self.byte(self.at) {
            None | Some(b'\r' | b'\n') => {}
            Some(b) if b == self.separator => {}
            Some(_) => return Err(ImportError::Csv { line: self.line }),
        }
        if doubled == 0 {
            return Ok(Piece::Borrowed(inner));
        }
        // Built at its final size: nothing of a password is left in an outgrown buffer.
        let mut field = Zeroizing::new(String::with_capacity(inner.len() - doubled));
        for (nth, part) in inner.split("\"\"").enumerate() {
            if nth > 0 {
                field.push('"');
            }
            field.push_str(part);
        }
        Ok(Piece::Owned(field))
    }
}

/// Whether a row holds anything; blank lines are passed over and not counted.
fn is_blank(row: &[Piece<'_>]) -> bool {
    row.iter().all(|field| field.trim().is_empty())
}

/// Reads a CSV file of connections.
///
/// # Errors
/// [`ImportError`] for a file that is too large, not text, not CSV, or without a `host`
/// column; rows that cannot be imported are reported in [`Import::skipped`].
pub fn import(bytes: &[u8]) -> Result<Import, ImportError> {
    check_size(bytes)?;
    let text = decode(bytes)?;
    let first_line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let separator = if first_line.contains(',') {
        b','
    } else if first_line.contains(';') {
        b';'
    } else if first_line.contains('\t') {
        b'\t'
    } else {
        b','
    };
    let mut rows = Rows::new(&text, separator);
    let mut row = Vec::new();
    while rows.next_into(&mut row)? && is_blank(&row) {}
    if is_blank(&row) {
        return Err(ImportError::Empty);
    }
    let mut columns: Vec<Option<Column>> = Vec::with_capacity(row.len());
    let mut builder = Builder::new();
    // First, so that no number of unknown columns leaves it out.
    if row
        .iter()
        .any(|title| Column::from_header(title) == Some(Column::Password))
    {
        builder.file_note(FileNote::PasswordsInClearText);
    }
    let mut ways: Vec<(usize, Label)> = Vec::new();
    for (at, title) in row.iter().enumerate() {
        let column = Column::from_header(title);
        if column.is_some() && columns.contains(&column) {
            return Err(ImportError::DuplicateColumn);
        }
        if column.is_none() && is_way(title) {
            ways.push((at, Label::new(title.trim())));
        }
        if column.is_none() && !title.trim().is_empty() {
            builder.file_note(FileNote::NotRead {
                setting: Label::new(title.trim()),
            });
        }
        columns.push(column);
    }
    if !columns.contains(&Some(Column::Host)) {
        return Err(ImportError::MissingColumn { column: "host" });
    }
    let mut count = 0usize;
    while rows.next_into(&mut row)? {
        if is_blank(&row) {
            continue;
        }
        count += 1;
        if count > MAX_ITEMS {
            return Err(ImportError::TooLarge);
        }
        let get = |column: Column| -> &str {
            columns
                .iter()
                .position(|c| *c == Some(column))
                .and_then(|at| row.get(at))
                .map_or("", |field| &**field)
        };
        let way = ways
            .iter()
            .find(|(at, _)| row.get(*at).is_some_and(|field| says_way(field)));
        let added = match way {
            Some((_, setting)) => Err(SkipReason::RouteNotSupported {
                setting: setting.clone(),
            }),
            None => add_row(&mut builder, &get),
        };
        if let Err(reason) = added {
            builder.skip_connection(get(Column::Name).trim(), get(Column::Host).trim(), reason);
        }
    }
    Ok(builder.finish())
}

/// Adds one row as a connection; `exact` gives its fields as written.
fn add_row<'r>(builder: &mut Builder, exact: &dyn Fn(Column) -> &'r str) -> Result<(), SkipReason> {
    let get = |column: Column| exact(column).trim();
    let protocol_text = get(Column::Protocol);
    let protocol = match protocol_text {
        "" => Protocol::Ssh,
        text => Protocol::from_name(&text.to_ascii_lowercase()).ok_or_else(|| {
            SkipReason::UnsupportedProtocol {
                protocol: Label::new(text),
            }
        })?,
    };
    let folder = builder.folder_path(get(Column::Folder).split('/'))?;
    let mut draft = builder.draft(protocol, folder, get(Column::Name), get(Column::Host))?;
    draft.set_port_text(get(Column::Port))?;
    draft.set_user(get(Column::User));
    draft.set_notes(&CleanNotes::new(get(Column::Notes)));
    let credential = draft.typed(
        Field::SshCredential,
        get(Column::Credential),
        CredentialName::new,
    );
    let key_file = get(Column::KeyFile);
    let domain = get(Column::Domain);
    match &mut draft.settings {
        Settings::Ssh(ssh) => {
            if let Some(credential) = credential {
                ssh.sign_in = OrFolder::Own(SshSignIn::Credential(credential));
            }
        }
        Settings::Rdp(rdp) => rdp.credential = OrFolder::from_option(credential),
        Settings::Vnc(vnc) => vnc.credential = OrFolder::from_option(credential),
    }
    if !key_file.is_empty() {
        if protocol == Protocol::Ssh {
            let path = draft.typed(Field::KeyFile, key_file, KeyPath::new);
            let mut beside = false;
            if let (Some(path), Settings::Ssh(ssh)) = (path, &mut draft.settings) {
                if ssh.sign_in == OrFolder::Folder {
                    ssh.sign_in = OrFolder::Own(SshSignIn::KeyFile(path));
                } else {
                    beside = true;
                }
            }
            if beside {
                draft.not_carried("key_file", NotCarriedReason::OtherSignIn);
            }
        } else {
            draft.not_carried("key_file", NotCarriedReason::NotSupported);
        }
    }
    if !domain.is_empty() {
        if protocol == Protocol::Rdp {
            let domain = draft.typed(Field::RdpDomain, domain, Domain::new);
            if let Settings::Rdp(rdp) = &mut draft.settings {
                rdp.domain = domain;
            }
        } else {
            draft.not_carried("domain", NotCarriedReason::NotSupported);
        }
    }
    let password = exact(Column::Password);
    if !password.trim().is_empty() {
        let says_nothing = match &draft.settings {
            Settings::Ssh(ssh) => ssh.sign_in == OrFolder::Folder,
            Settings::Rdp(rdp) => rdp.credential == OrFolder::Folder,
            Settings::Vnc(vnc) => vnc.credential == OrFolder::Folder,
        };
        if says_nothing {
            let user = draft.user.clone();
            draft.secret(
                SecretKind::Password { user },
                Rc::new(RawSecret::new(password)),
                CredentialRole::SignIn,
                None,
            );
        } else {
            draft.credential_not_imported(CredentialRole::SignIn, CredentialProblem::OtherSignIn);
        }
    }
    let jump = get(Column::Jump);
    if !jump.is_empty() {
        draft.jump = Some(JumpRef::named(jump));
    }
    builder.add(draft);
    Ok(())
}

#[cfg(test)]
mod tests {
    use asya_connect_model::{Host, Port};
    use proptest::prelude::*;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::{Note, Skipped};

    #[test]
    fn rows_become_connections_in_folders() {
        let import = import(
            b"\xEF\xBB\xBFName,Protocol,Host,Port,User,Folder,Domain,Key_File,Notes,Colour\r\n\
              web-01,ssh,web.example.com,2222,alice,Prod/Web,,~/.ssh/id_ed25519,\"first, \"\"quoted\"\"\nsecond\",red\r\n\
              desk,RDP,192.0.2.10,3389,alice,Prod,EXAMPLE,,,\r\n\
              ,vnc,[2001:db8::5],5901,,,,,,\r\n",
        )
        .unwrap();
        assert_eq!(import.folders.len(), 2);
        assert_eq!(import.folders[0].folder.name.as_str(), "Prod");
        assert_eq!(import.folders[1].parent, Some(0));
        let [web, desk, vnc] = &import.connections[..] else {
            panic!("three connections: {:?}", import.connections);
        };
        assert_eq!(web.folder, Some(1));
        assert_eq!(web.connection.port, Some(Port::new(2222).unwrap()));
        assert_eq!(web.connection.user.named().unwrap().as_str(), "alice");
        assert_eq!(
            web.connection.notes.as_ref().unwrap().as_str(),
            "first, \"quoted\"\nsecond"
        );
        assert!(matches!(&web.connection.settings, Settings::Ssh(s)
            if matches!(&s.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == "~/.ssh/id_ed25519")));
        assert_eq!(desk.connection.port, None, "the default port is no port");
        assert!(matches!(&desk.connection.settings, Settings::Rdp(r)
            if r.domain.as_ref().unwrap().as_str() == "EXAMPLE"));
        assert_eq!(vnc.connection.name.as_str(), "[2001:db8::5]");
        assert_eq!(vnc.connection.port, Some(Port::new(5901).unwrap()));
        assert_eq!(vnc.connection.host, Host::parse("2001:db8::5").unwrap());
        assert_eq!(
            import.file_notes,
            [FileNote::NotRead {
                setting: Label::new("Colour")
            }]
        );
    }

    #[test]
    fn semicolons_separate_when_the_header_has_no_comma() {
        let import = import(b"name;host;notes\nweb;192.0.2.1;a, b\n").unwrap();
        assert_eq!(
            import.connections[0]
                .connection
                .notes
                .as_ref()
                .unwrap()
                .as_str(),
            "a, b"
        );
    }

    #[test]
    fn a_vnc_host_with_a_port_in_the_host_column_is_refused() {
        // The host column is a host: a port belongs in its own column.
        let import = import(b"host\n192.0.2.1:5901\n").unwrap();
        assert!(import.connections.is_empty());
        assert!(matches!(import.skipped[0].reason, SkipReason::Host { .. }));
    }

    #[test]
    fn bad_rows_are_skipped_with_their_reason() {
        let import = import(
            b"name,protocol,host,port,user,jump\n\
              a,telnet,192.0.2.1,,,\n\
              b,ssh,,,,\n\
              c,ssh,bad host,,,\n\
              d,ssh,192.0.2.4,99999,,\n\
              e,ssh,192.0.2.5,,-oProxyCommand=x,\n\
              f,ssh,192.0.2.6,,,nowhere\n\
              g,ssh,192.0.2.7,,,f\n",
        )
        .unwrap();
        let reasons: Vec<&SkipReason> = import.skipped.iter().map(|s| &s.reason).collect();
        assert!(matches!(reasons[0], SkipReason::UnsupportedProtocol { .. }));
        assert_eq!(reasons[1], &SkipReason::NoHost);
        assert!(matches!(reasons[2], SkipReason::Host { .. }));
        assert!(matches!(reasons[3], SkipReason::Port { .. }));
        assert!(matches!(reasons[4], SkipReason::JumpNotFound { .. }));
        assert!(matches!(reasons[5], SkipReason::JumpNotImported { .. }));
        let [e] = &import.connections[..] else {
            panic!("only e is imported");
        };
        assert_eq!(
            e.connection.user,
            OrFolder::Folder,
            "an unsafe user name is dropped"
        );
        assert!(matches!(
            &e.notes[0],
            Note::Dropped {
                field: Field::User,
                ..
            }
        ));
    }

    #[test]
    fn jumps_name_other_rows() {
        let import = import(
            b"name,host,jump\nweb,192.0.2.2,Bastion\nbastion,192.0.2.1,\ndesk,192.0.2.3,web\n",
        )
        .unwrap();
        let id = |n: &str| {
            import
                .connections
                .iter()
                .find(|c| c.connection.name.as_str() == n)
                .map(|c| c.connection.id)
        };
        assert_eq!(
            import.connections[0].connection.jump.named().copied(),
            id("bastion")
        );
        assert_eq!(
            import.connections[2].connection.jump.named().copied(),
            id("web")
        );
    }

    #[test]
    fn a_jump_host_may_be_called_one() {
        for title in ["jump_host", "Jump Host", "jump-host", "JumpHost"] {
            let text = format!("name,host,{title}\nweb,192.0.2.2,bastion\nbastion,192.0.2.1,\n");
            let import = import(text.as_bytes()).unwrap();
            assert_eq!(
                import.connections[0].connection.jump.named(),
                Some(&import.connections[1].connection.id),
                "{title}"
            );
        }
        assert_eq!(
            import(b"host,jump,jump_host\n192.0.2.1,,\n").unwrap_err(),
            ImportError::DuplicateColumn
        );
    }

    #[test]
    fn a_row_that_goes_a_way_that_is_not_read_is_skipped() {
        for title in [
            "proxyjump",
            "Proxy Jump",
            "proxy_command",
            "gateway",
            "RD Gateway Host",
            "proxy",
            "ssh tunnel",
            "VPN",
            "bastion",
        ] {
            let text =
                format!("name,host,{title}\na,192.0.2.1,x\nb,192.0.2.2,\nc,192.0.2.3,none\n");
            let import = import(text.as_bytes()).unwrap();
            assert_eq!(import.connections.len(), 2, "{title}");
            assert_eq!(
                import.skipped,
                [Skipped {
                    item: Label::new("a"),
                    reason: SkipReason::RouteNotSupported {
                        setting: Label::new(title)
                    },
                }]
            );
        }
        // How to sign in there says nothing when no gateway is named.
        let import = import(b"host,gateway,gateway_port\n192.0.2.1,,443\n").unwrap();
        assert_eq!(import.connections.len(), 1);
    }

    #[test]
    fn key_files_of_windows_are_carried_and_those_of_other_computers_are_not() {
        let import = import(
            b"host,key_file\n192.0.2.1,C:\\Users\\alice\\.ssh\\id\n\
              192.0.2.2,\\\\server.example.com\\share\\id\n",
        )
        .unwrap();
        let Settings::Ssh(ssh) = &import.connections[0].connection.settings else {
            panic!("SSH")
        };
        assert!(
            matches!(&ssh.sign_in, OrFolder::Own(SshSignIn::KeyFile(p)) if p.as_str() == r"C:\Users\alice\.ssh\id")
        );
        let Settings::Ssh(ssh) = &import.connections[1].connection.settings else {
            panic!("SSH")
        };
        assert_eq!(ssh.sign_in, OrFolder::Folder);
        assert!(matches!(
            &import.connections[1].notes[0],
            Note::Dropped {
                field: Field::KeyFile,
                ..
            }
        ));
    }

    #[test]
    fn a_key_file_beside_a_credential_is_said() {
        let import =
            import(b"host,credential,key_file\n192.0.2.1,office,~/.ssh/id\n192.0.2.2,,~/.ssh/id\n")
                .unwrap();
        let note = Note::NotCarried {
            setting: Label::new("key_file"),
            reason: NotCarriedReason::OtherSignIn,
        };
        assert!(import.connections[0].notes.contains(&note));
        assert!(!import.connections[1].notes.contains(&note));
    }

    #[test]
    fn jump_loops_and_non_ssh_jumps_are_skipped() {
        let import = import(
            b"name,protocol,host,jump\na,ssh,192.0.2.1,b\nb,ssh,192.0.2.2,a\n\
              r,rdp,192.0.2.3,\nx,ssh,192.0.2.4,r\nself,ssh,192.0.2.5,self\n",
        )
        .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["r"]);
        let reasons: Vec<(&str, &SkipReason)> = import
            .skipped
            .iter()
            .map(|s| (s.item.as_str(), &s.reason))
            .collect();
        assert!(reasons.contains(&("a", &SkipReason::JumpChain)));
        assert!(reasons.contains(&("b", &SkipReason::JumpChain)));
        assert!(reasons.contains(&(
            "x",
            &SkipReason::JumpNotSsh {
                jump: Label::new("r")
            }
        )));
        assert!(reasons.contains(&(
            "self",
            &SkipReason::JumpNotFound {
                jump: Label::new("self")
            }
        )));
    }

    #[test]
    fn passwords_are_found_secrets_and_noted() {
        let import =
            import(b"name,host,user,password\nweb,192.0.2.1,alice,\"pa,ss\"\"word\"\n").unwrap();
        assert_eq!(import.secrets.len(), 1);
        assert_eq!(import.secrets[0].value.expose_secret(), "pa,ss\"word");
        assert_eq!(import.secrets[0].suggested_name.as_str(), "web");
        assert!(import.file_notes.contains(&FileNote::PasswordsInClearText));
        assert_eq!(import.connections[0].credentials.len(), 1);
        let shown = format!("{import:?}");
        assert!(!shown.contains("pa,ss"), "the import never prints a secret");
    }

    #[test]
    fn passwords_are_taken_exactly_as_written() {
        let import = import(b"host,password\n192.0.2.1,\" spaced \"\n192.0.2.2,   \n").unwrap();
        assert_eq!(import.secrets.len(), 1, "only spaces are no password");
        assert_eq!(import.secrets[0].value.expose_secret(), " spaced ");
    }

    #[test]
    fn a_named_credential_is_marked_for_the_question() {
        let import = import(b"host,credential\n192.0.2.1,office\n").unwrap();
        let name = CredentialName::new("office").unwrap();
        assert!(
            import.connections[0]
                .notes
                .contains(&Note::NamesCredential {
                    role: CredentialRole::SignIn,
                    name: name.clone()
                })
        );
        assert_eq!(
            import.connections[0].approvals().credentials,
            [(CredentialRole::SignIn, name)]
        );
    }

    #[test]
    fn a_jump_host_that_was_skipped_is_not_another_of_its_name() {
        let import = import(
            b"name,host,port,jump\nbastion,192.0.2.1,99999,\nBastion,192.0.2.2,,\n\
              gone,192.0.2.3,0,\na,192.0.2.4,,bastion\nb,192.0.2.5,,gone\nc,192.0.2.6,,x:y@gone\n",
        )
        .unwrap();
        let reason = |item: &str| {
            import
                .skipped
                .iter()
                .find(|s| s.item.as_str() == item)
                .map(|s| s.reason.clone())
        };
        let jump = |name: &str| Label::new(name);
        assert_eq!(
            reason("a"),
            Some(SkipReason::JumpAmbiguous {
                jump: jump("bastion")
            })
        );
        assert_eq!(
            reason("b"),
            Some(SkipReason::JumpNotImported { jump: jump("gone") })
        );
        assert_eq!(
            reason("c"),
            Some(SkipReason::JumpNotFound { jump: jump("gone") }),
            "and a password written into the address is not quoted"
        );
    }

    #[test]
    fn a_password_in_the_host_is_not_quoted() {
        let import = import(b"host\nalice:hunter2@web.example.com\n").unwrap();
        assert_eq!(import.skipped[0].item.as_str(), "web.example.com");
        assert!(!format!("{import:?}").contains("hunter2"));
    }

    #[test]
    fn notes_that_may_hold_a_secret_are_marked() {
        let import = import(b"host,notes\n192.0.2.1,password=hunter2\n").unwrap();
        assert!(import.connections[0].notes.contains(&Note::MayHoldSecret {
            field: Field::Notes
        }));
    }

    #[test]
    fn fields_are_read_as_rfc_4180_writes_them() {
        let read = |text: &str| -> Vec<Vec<String>> {
            let mut rows = Rows::new(text, b',');
            let mut row = Vec::new();
            let mut all = Vec::new();
            while rows.next_into(&mut row).unwrap() {
                all.push(row.iter().map(|f| f.to_string()).collect());
            }
            all
        };
        assert_eq!(read("a,b\r\nc,d"), [["a", "b"], ["c", "d"]]);
        assert_eq!(read("a,\n,b\n"), [["a", ""], ["", "b"]]);
        assert_eq!(read("a\rb\n"), [["a"], ["b"]]);
        assert_eq!(
            read("\"\"\"\",\"x\"\"y\"\n\"\",\"1\n2\""),
            [["\"", "x\"y"], ["", "1\n2"]]
        );
        assert_eq!(read("a\"b,c"), [["a\"b", "c"]]);
        assert_eq!(read("\u{e9},\"\u{1F600}\"\n"), [["\u{e9}", "\u{1F600}"]]);
        assert!(read("").is_empty());
    }

    #[test]
    fn rows_columns_and_fields_are_bounded() {
        let columns = |n: usize| format!("host{}\n192.0.2.1\n", ",x".repeat(n - 1));
        assert!(import(columns(MAX_COLUMNS).as_bytes()).is_ok());
        assert_eq!(
            import(columns(MAX_COLUMNS + 1).as_bytes()).unwrap_err(),
            ImportError::TooLarge
        );
        for quote in ["", "\""] {
            let long = "x".repeat(MAX_VALUE_BYTES + 1);
            assert_eq!(
                import(format!("host\n{quote}{long}{quote}\n").as_bytes()).unwrap_err(),
                ImportError::TooLarge
            );
        }
        let rows = |n: usize| format!("host\n{}", "-\n\n".repeat(n));
        let full = import(rows(MAX_ITEMS).as_bytes()).unwrap();
        assert_eq!(
            full.skipped.len() + full.skipped_unlisted,
            MAX_ITEMS,
            "blank lines are not rows"
        );
        assert_eq!(
            import(rows(MAX_ITEMS + 1).as_bytes()).unwrap_err(),
            ImportError::TooLarge
        );
    }

    #[test]
    fn names_are_unique_per_folder() {
        let import =
            import(b"name,host,folder\nweb,192.0.2.1,a\nWEB,192.0.2.2,a\nweb,192.0.2.3,b\n")
                .unwrap();
        let names: Vec<&str> = import
            .connections
            .iter()
            .map(|c| c.connection.name.as_str())
            .collect();
        assert_eq!(names, ["web", "WEB (2)", "web"]);
    }

    #[test]
    fn hostile_text_is_kept_as_data() {
        let import = import(
            "name,host,notes\n\"web\u{202e}lmth.exe\",192.0.2.1,\"\u{1b}]52;c;eA==\u{7}\"\n"
                .as_bytes(),
        )
        .unwrap();
        let web = &import.connections[0];
        assert_eq!(web.connection.name.as_str(), "web\u{FFFD}lmth.exe");
        assert_eq!(
            web.connection.notes.as_ref().unwrap().as_str(),
            "\u{FFFD}]52;c;eA==\u{FFFD}"
        );
    }

    #[test]
    fn the_file_must_be_csv_with_a_host_column() {
        assert_eq!(import(b"").unwrap_err(), ImportError::Empty);
        assert_eq!(
            import(b"name,user\nx,y\n").unwrap_err(),
            ImportError::MissingColumn { column: "host" }
        );
        assert_eq!(
            import(b"host,HOST\nx,y\n").unwrap_err(),
            ImportError::DuplicateColumn
        );
        assert_eq!(
            import(b"host\n\"open\n").unwrap_err(),
            ImportError::Csv { line: 2 }
        );
        assert_eq!(
            import(b"host\n\"a\"b\n").unwrap_err(),
            ImportError::Csv { line: 2 }
        );
        assert_eq!(import(b"\xFF\xFE\x00").unwrap_err(), ImportError::NotText);
    }

    #[test]
    fn skipped_items_are_capped() {
        let mut text = String::from("host\n");
        for _ in 0..(crate::limits::MAX_SKIPPED_LISTED + 5) {
            text.push_str("-bad\n");
        }
        let import = import(text.as_bytes()).unwrap();
        assert_eq!(import.skipped.len(), crate::limits::MAX_SKIPPED_LISTED);
        assert_eq!(import.skipped_unlisted, 5);
        let _: &[Skipped] = &import.skipped;
    }

    proptest! {
        #[test]
        fn what_is_quoted_is_read_back(fields in proptest::collection::vec(
            proptest::collection::vec("[a-z\"',;\n\r \u{e9}]{0,8}", 3), 1..6)) {
            let text: String = fields.iter().map(|row| {
                let quoted: Vec<String> = row.iter()
                    .map(|f| format!("\"{}\"", f.replace('"', "\"\"")))
                    .collect();
                format!("{}\r\n", quoted.join(","))
            }).collect();
            let mut rows = Rows::new(&text, b',');
            let mut row = Vec::new();
            for expected in &fields {
                prop_assert!(rows.next_into(&mut row).unwrap());
                let read: Vec<&str> = row.iter().map(|f| &**f).collect();
                prop_assert_eq!(&read, expected);
            }
            prop_assert!(!rows.next_into(&mut row).unwrap());
        }

        #[test]
        fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = import(&bytes);
        }

        #[test]
        fn csv_like_text_is_read_or_refused(text in "(name|host|user|jump|folder|protocol|[a-z\"]{0,3})([,;\n\"]{1,2}[a-z0-9./ \"-]{0,8}){0,24}") {
            if let Ok(import) = import(text.as_bytes()) {
                prop_assert_eq!(import.check(), Ok(()));
            }
        }
    }
}
