//! What an import says about itself: for every connection and folder, what was carried, changed
//! or left out and why ([`Note`]); every item not imported and why ([`Skipped`]); and what holds
//! for the whole file ([`FileNote`]). The interface turns each into a sentence (DESIGN principle
//! 5); everything quoted from the file is a [`Label`], plain text that cannot hide or fake
//! anything (DESIGN principle 7).

use std::fmt;

use asya_connect_model::{ConnectionRef, CredentialName, Field, FieldProblem, sanitize_line};

use crate::limits::{MAX_LABEL_CHARS, MAX_RAW_NAME_BYTES};

/// Text quoted from an imported file for a report: every character a one-line field refuses
/// (control, direction-changing and invisible characters) replaced with U+FFFD, and cut at
/// [`MAX_LABEL_CHARS`] characters with "…". The characters are kept as data, never acted on: a
/// label is shown as plain text, never as markup.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Label(String);

impl Label {
    /// The label of `text`.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let cut: String = text.chars().take(MAX_LABEL_CHARS).collect();
        let mut label = sanitize_line(&cut);
        if text.chars().nth(MAX_LABEL_CHARS).is_some() {
            label.push('…');
        }
        Self(label)
    }

    /// The label of an address (a host, a port, a gateway) as a file writes it. Some programs'
    /// users write `user:password@host` there, so everything up to the last `@` is left out: a
    /// report never quotes it.
    #[must_use]
    pub fn address(text: &str) -> Self {
        // Many connections may share one value of 64 KiB, which is no address: nothing of it is
        // quoted, and it is not looked through for each of them.
        if text.len() > MAX_RAW_NAME_BYTES {
            return Self("…".to_owned());
        }
        Self::new(without_sign_in(text))
    }

    /// The label of a jump host's name. A name may hold an `@` of its own; only one written as
    /// an address with a password (`user:password@host`) is cut as [`Label::address`] cuts it.
    #[must_use]
    pub fn jump(text: &str) -> Self {
        if text.len() > MAX_RAW_NAME_BYTES {
            return Self("…".to_owned());
        }
        match text.rsplit_once('@') {
            Some((sign_in, host)) if sign_in.contains(':') => Self::new(host),
            _ => Self::new(text),
        }
    }

    /// How many bytes it holds.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The text, safe to show on one line.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `text` after its last `@`: an address without the user and password written before it.
pub(crate) fn without_sign_in(text: &str) -> &str {
    text.rsplit_once('@').map_or(text, |(_, host)| host)
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

/// What a connection signs in to with a found credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialRole {
    /// The connection itself.
    SignIn,
    /// Its Remote Desktop Gateway.
    Gateway,
    /// The passphrase of the key file it signs in with: kept in the vault with the key file's
    /// path and found by it, so the connection does not name it.
    KeyPassphrase,
}

/// A setting of an imported connection that acts on the user's own computer (a "power",
/// ARCHITECTURE 10.3; `asya_connect_model::Effective::powers` has their full contents). The
/// file's writer chose it, not the user, so it is used only after the user allowed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ImportedPower {
    /// It goes through another of the connections.
    Jump,
    /// It looks the server's key up under another name or in files the import names.
    HostKeyLookup,
    /// It takes a server that has only an `ssh-rsa` host key, which is proven with SHA-1.
    OlderHostKeys,
    /// It lets the server use the user's SSH agent.
    AgentForwarding,
    /// It opens windows of the server on the user's display.
    X11Forwarding,
    /// It gives the programs of those windows full access to the screen and the keyboard.
    FullX11,
    /// It reads a private key file of the user's.
    KeyFile,
    /// It runs a command on the user's computer.
    ProxyCommand,
    /// It opens tunnels.
    Tunnels,
    /// It shares a folder with the remote computer.
    ShareFolder,
    /// It shares the printers.
    SharePrinters,
    /// It shares the smart cards.
    ShareSmartCards,
    /// It lets the remote computer hear the microphone.
    ShareMicrophone,
    /// It shares the clipboard with a VNC server.
    VncClipboard,
    /// It takes a VNC server that the authorities of a file it names vouch for.
    VncAuthorities,
}

/// Something said about one imported connection or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Note {
    /// A setting of the file that the connection does not carry.
    NotCarried {
        /// The setting, as the file names it.
        setting: Label,
        /// Why.
        reason: NotCarriedReason,
    },
    /// The item has another name than in the file.
    Renamed {
        /// The name in the file.
        from: Label,
        /// Why.
        reason: RenameReason,
    },
    /// A value of the file that Asya Connect refuses, left out; the connection asks for it or uses
    /// the default instead.
    Dropped {
        /// The field it was for.
        field: Field,
        /// What is wrong with it.
        problem: FieldProblem,
        /// The value.
        value: Label,
    },
    /// The file has a credential for this connection that was not imported.
    CredentialNotImported {
        /// What it was for.
        role: CredentialRole,
        /// Why.
        problem: CredentialProblem,
    },
    /// A `ProxyCommand` was imported. It is switched off: it runs only after the user allowed
    /// it in that connection on this computer (ARCHITECTURE 10.3).
    ProxyCommandOff,
    /// A token of its `ProxyCommand` does not say here what it said in the file. The user looks at the
    /// command before allowing it.
    CommandToken {
        /// The token, with its `%`.
        token: Label,
        /// What is different.
        problem: TokenProblem,
    },
    /// The file switches this power on: it is used only after the user allowed it in that
    /// connection on this computer (ARCHITECTURE 10.3). A jump host, a `ProxyCommand` and a
    /// shared folder have no such note: the connection's row shows the first, and
    /// [`Note::ProxyCommandOff`] and [`Adjustment::DrivesAsFolder`] say the others.
    PowerOn(ImportedPower),
    /// The file names a credential for this connection to sign in with. The name may be one the
    /// user has: it is used with this server only after the user said so (ARCHITECTURE 10.3).
    NamesCredential {
        /// What it is for.
        role: CredentialRole,
        /// The name.
        name: CredentialName,
    },
    /// Text that goes into the connection, and so into its source, looks as if it holds a
    /// password or a key (`asya_connect_model::looks_like_secret`). Everybody who reads the
    /// source reads it.
    MayHoldSecret {
        /// Where: the notes or the proxy command.
        field: Field,
    },
    /// This connection was not ticked, and was taken because a ticked one goes through it
    /// ([`crate::Import::take_only`]).
    TakenAsJumpHost {
        /// The first connection that goes through it.
        of: Label,
    },
    /// This connection was added as the jump host (or SSH tunnel) of another one, because the
    /// file names a host that is not one of its own connections.
    AddedAsJumpHost {
        /// The first connection that goes through it.
        of: Label,
    },
    /// A setting was carried with a change of meaning.
    Adjusted(Adjustment),
    /// A `Match` criterion of an `ssh_config` that was not evaluated (`exec`, `localnetwork`,
    /// `version`, an unmatched `Include`…): the block it decides was taken as not applying.
    Unevaluated {
        /// The criterion (`exec`).
        criterion: Label,
        /// Its argument as written (a command for `exec`: never run); empty when it looks as if
        /// it holds a password.
        argument: Label,
    },
    /// A `%` token, `${VAR}` or `~` of an `ssh_config` was expanded with this computer's values.
    Expanded {
        /// The keyword (`hostname`, `identityfile`…).
        keyword: Label,
        /// As written.
        written: Label,
        /// As expanded.
        result: Label,
    },
    /// The file sets this setting more than once; the last value is used, as FreeRDP and GLib
    /// read it.
    Repeated {
        /// The setting.
        setting: Label,
    },
    /// More notes than [`crate::limits::MAX_NOTES_PER_ITEM`]; this many were left out.
    More {
        /// How many.
        count: usize,
    },
}

/// How much a note matters, from the most to the least. Notes are kept to
/// [`crate::limits::MAX_NOTES_PER_ITEM`]; the ones left out come from the end of this order, so
/// that no number of unknown settings hides what the user has to decide or has lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Weight {
    /// What the user is asked about, or has to do by hand: powers, credentials, jump hosts,
    /// where a route may be kept elsewhere.
    Decide,
    /// What changed the connection: a value left out or changed, a command not imported.
    Changed,
    /// What decided its values.
    Explained,
    /// What Asya Connect has no use for.
    Rest,
}

impl Weight {
    /// How many there are.
    pub(crate) const COUNT: usize = 4;
}

impl Note {
    /// How much it matters.
    pub(crate) fn weight(&self) -> Weight {
        match self {
            Self::PowerOn(_)
            | Self::NamesCredential { .. }
            | Self::MayHoldSecret { .. }
            | Self::TakenAsJumpHost { .. }
            | Self::AddedAsJumpHost { .. }
            | Self::ProxyCommandOff
            | Self::CommandToken { .. }
            | Self::CredentialNotImported { .. } => Weight::Decide,
            Self::NotCarried { reason, .. } => reason.weight(),
            Self::Renamed { .. } | Self::Dropped { .. } | Self::Adjusted(_) => Weight::Changed,
            // What was not read or looked up may have held a jump host.
            Self::Unevaluated { criterion, .. }
                if matches!(criterion.as_str(), "include" | "canonicalizehostname") =>
            {
                Weight::Decide
            }
            Self::Unevaluated { .. } | Self::Expanded { .. } => Weight::Explained,
            Self::Repeated { .. } | Self::More { .. } => Weight::Rest,
        }
    }

    /// How many bytes of text it holds.
    pub(crate) fn text_len(&self) -> usize {
        match self {
            Self::NotCarried { setting, .. } | Self::Repeated { setting } => setting.len(),
            Self::Renamed { from, .. } => from.len(),
            Self::CommandToken { token, .. } => token.len(),
            Self::Dropped { value, .. } => value.len(),
            Self::NamesCredential { name, .. } => name.as_str().len(),
            Self::AddedAsJumpHost { of } | Self::TakenAsJumpHost { of } => of.len(),
            Self::Unevaluated {
                criterion,
                argument,
            } => criterion.len() + argument.len(),
            Self::Expanded {
                keyword,
                written,
                result,
            } => keyword.len() + written.len() + result.len(),
            Self::CredentialNotImported { .. }
            | Self::ProxyCommandOff
            | Self::PowerOn(_)
            | Self::MayHoldSecret { .. }
            | Self::Adjusted(_)
            | Self::More { .. } => 0,
        }
    }
}

/// Why a setting is not carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotCarriedReason {
    /// Asya Connect has no such setting.
    NotSupported,
    /// Asya Connect does not carry it from this format yet: SSH certificate files, and the agent,
    /// X11 and port forwardings of an `ssh_config`.
    NotYet,
    /// A command run on this computer or the server (pre-connection scripts, start programs):
    /// never imported.
    Command,
    /// The setting is not one the format's documentation or the reader knows.
    Unknown,
    /// Asya Connect always checks host keys; `StrictHostKeyChecking` and `ignore certificate`
    /// settings cannot switch that off.
    AlwaysChecked,
    /// Shown only by the program that wrote the file (its window, colours, icons, tabs).
    Appearance,
    /// The file only names a place where the program keeps more settings (a PuTTY session, the
    /// system's own gateway settings), which the import cannot see: a proxy or a gateway may be
    /// among them.
    KeptElsewhere,
    /// The file also names a credential to sign in with, and that is what the connection does.
    OtherSignIn,
    /// The path of an ssh-agent that is not on this computer, or is no full path. On Windows the
    /// user's account would be used to sign in to the computer it names.
    NotHere,
    /// The file has it switched off (a gateway's address without the setting that uses it).
    Off,
}

impl NotCarriedReason {
    fn weight(self) -> Weight {
        match self {
            Self::KeptElsewhere => Weight::Decide,
            Self::Command | Self::AlwaysChecked | Self::OtherSignIn | Self::NotHere => {
                Weight::Changed
            }
            Self::NotYet => Weight::Explained,
            Self::NotSupported | Self::Unknown | Self::Appearance | Self::Off => Weight::Rest,
        }
    }
}

/// What is different about a token of a `ProxyCommand` ([`Note::CommandToken`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenProblem {
    /// `ssh` puts the name that was typed in its place, Asya Connect the connection's host: an approval
    /// does not cover a connection's name, so a command never gets it. The host's full name differs
    /// from the name in the file.
    NameAsTyped,
    /// No token of a proxy command (`%u`): the command does not run until it is taken out.
    Unknown,
}

/// Why an item was renamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RenameReason {
    /// Another item of the folder, or of the folder imported into, has the name (DESIGN
    /// "Names"): " (2)" and on were added.
    Taken,
    /// The name had characters a name cannot hold (control, direction-changing or invisible
    /// characters); each was replaced with U+FFFD.
    Characters,
    /// The name was longer than a name can be, and was cut.
    TooLong,
    /// The name was empty or only spaces; the host is used instead.
    Empty,
    /// The name had spaces at its ends, which were removed.
    Spaces,
}

/// A setting carried with a change of meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Adjustment {
    /// The file uses its gateway only when a direct connection fails (or as the program's
    /// default says); Asya Connect always goes through it.
    GatewayAlways,
    /// The file shares drives; Asya Connect shares a folder the user chooses when connecting.
    DrivesAsFolder,
    /// The file plays sound on the remote computer; Asya Connect plays it here or not at all, and
    /// has it off.
    SoundOnRemoteOff,
    /// The file sizes the screen as this computer's screen; Asya Connect fits it to the window.
    ScreenFitsWindow,
    /// A Remmina SFTP connection is an SSH connection in Asya Connect, which has files too.
    SftpAsSsh,
    /// A Remmina tunnel to the tunnel host's own loopback address: the connection's host is
    /// `127.0.0.1` as the tunnel host sees it.
    TunnelLoopback,
    /// A VNC port below 100 is a display number: 5900 was added.
    VncDisplayNumber,
    /// "Public key (automatic)" signs in with the SSH agent's keys.
    AgentKeys,
    /// A RemoteApp connection opens the whole desktop.
    RemoteAppAsDesktop,
    /// Several key files are named; the first is used.
    FirstKeyFile,
}

/// Why a credential found in the file was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CredentialProblem {
    /// It is encrypted and its key was not given (an mRemoteNG file protected with a password,
    /// a Remmina file without `remmina.pref`).
    NoKey,
    /// It is encrypted and the key given does not open it.
    WrongKey,
    /// It is encrypted with Windows DPAPI for one Windows account (`.rdp` `password 51`,
    /// mRemoteNG's Windows key protection): only that account can open it.
    WindowsAccount,
    /// The program keeps it in the desktop's keyring (Remmina's `.`), not in the file.
    Keyring,
    /// Remote Desktop Manager encrypts it in a way it does not document.
    Undocumented,
    /// An mRemoteNG file older than version 1.75 (format 2.6), whose encryption Asya Connect does
    /// not read.
    OldEncryption,
    /// An mRemoteNG cipher other than AES-GCM (Serpent, Twofish, CCM, EAX).
    UnsupportedCipher,
    /// Opening it would pass the work an import spends on key derivation
    /// ([`crate::limits::MAX_KDF_ITERATIONS`]).
    WorkLimit,
    /// It was opened, but is not usable: empty, longer than a vault holds, or not text.
    Unusable,
    /// A key passphrase for a connection that names no key file.
    NoKeyFile,
    /// A smart card PIN: Asya Connect asks for it when the card is used.
    SmartCardPin,
    /// The file also says to sign in with a named credential or a key file, and that is what
    /// the connection does; the password beside it is not used.
    OtherSignIn,
    /// It is kept in a field whose meaning is not documented, so what it opens is not known.
    UnknownUse,
    /// The import already carries as many secrets as a vault holds
    /// ([`crate::limits::MAX_SECRETS`], [`crate::limits::MAX_SECRETS_BYTES`]).
    TooMany,
}

/// An item that was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The item, as the file names it.
    pub item: Label,
    /// Why.
    pub reason: SkipReason,
}

/// Why an item was not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// A protocol Asya Connect does not have (Telnet, SPICE, a web page…).
    UnsupportedProtocol {
        /// The protocol as the file names it.
        protocol: Label,
    },
    /// No host is set.
    NoHost,
    /// The server is a local socket (Remmina's `unix://` for VNC), which Asya Connect does not
    /// connect to.
    LocalSocket,
    /// The host is not a host name or an address Asya Connect takes.
    Host {
        /// What is wrong.
        problem: FieldProblem,
        /// The host as written.
        value: Label,
    },
    /// The port is not a number from 1 to 65535.
    Port {
        /// The port as written.
        value: Label,
    },
    /// The jump host or SSH tunnel it goes through is not in the file (or not once): a jump is
    /// never skipped, so the connection is not imported (ARCHITECTURE 3.1).
    JumpNotFound {
        /// The jump host as the file names it.
        jump: Label,
    },
    /// More than one connection of the file has the name of the jump host it goes through.
    JumpAmbiguous {
        /// The jump host as the file names it.
        jump: Label,
    },
    /// The jump host it goes through was not imported itself.
    JumpNotImported {
        /// The jump host.
        jump: Label,
    },
    /// The connection it goes through is not an SSH connection.
    JumpNotSsh {
        /// The jump host.
        jump: Label,
    },
    /// Its jump hosts go round in a circle, or are more than
    /// [`asya_connect_model::MAX_JUMP_HOPS`] deep.
    JumpChain,
    /// It goes through a gateway, and the file does not say which: never connected to without
    /// it.
    GatewayMissing,
    /// It goes through a gateway whose address Asya Connect does not take.
    Gateway {
        /// What is wrong with the address.
        problem: FieldProblem,
        /// The address as written.
        value: Label,
    },
    /// Whether it goes through its gateway cannot be told: the setting that says so has a value
    /// the program does not document.
    GatewayUse {
        /// The value.
        value: Label,
    },
    /// It (or its SSH tunnel) goes through a `ProxyCommand` that a connection cannot hold. The
    /// command is not quoted: it may hold a password.
    ProxyCommand {
        /// What is wrong with it.
        problem: FieldProblem,
    },
    /// It names a list of revoked host keys that a connection cannot hold: without the list, a key
    /// that was taken back would be trusted.
    RevokedHostKeys {
        /// What is wrong with it.
        problem: FieldProblem,
    },
    /// An `ssh_config` sets its jump host, its `ProxyCommand` or its list of revoked keys (or the
    /// name that decides them) in a block that was not decided: whether `ssh` would use it
    /// cannot be told, and a connection without it may go another way than the file says.
    Undecided {
        /// The setting (`proxyjump`).
        setting: Label,
        /// The criterion the block hangs on (`exec`).
        criterion: Label,
    },
    /// It goes through a proxy or a gateway of a kind Asya Connect does not have or does not read
    /// from this format.
    RouteNotSupported {
        /// The setting that says so, as the file names it.
        setting: Label,
    },
    /// The entry has more fields than [`crate::limits::MAX_ENTRY_FIELDS`].
    TooManyFields,
    /// The `ssh_config` reader refused the host (a bad value, a loop, a bound passed); the
    /// message quotes nothing from the file.
    SshConfig {
        /// The reader's message.
        message: Label,
    },
    /// A file of the import that could not be read.
    File {
        /// Why.
        problem: FileProblem,
    },
    /// Asya Connect already has this connection ([`crate::Import::skip_present`]).
    AlreadyPresent {
        /// The connection Asya Connect has, and the source it is in.
        existing: ConnectionRef,
    },
    /// The import already holds [`crate::limits::MAX_ITEMS`] items.
    TooMany,
    /// The import already takes [`crate::limits::MAX_KEPT_BYTES`].
    TooMuchText,
    /// The folder it is in is more than [`crate::limits::MAX_FOLDER_DEPTH`] deep.
    TooDeep,
}

/// Why one file of a multi-file import could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileProblem {
    /// Larger than [`crate::limits::MAX_FILE_BYTES`].
    TooLarge,
    /// Empty.
    Empty,
    /// Not UTF-8 or UTF-16 text.
    NotText,
    /// Not a file of the format (a Remmina file without its `[remmina]` group or `name`, a
    /// `.rdp` file without a single setting).
    NotTheFormat,
    /// More keys than [`crate::limits::MAX_KEYS`], or a value longer than
    /// [`crate::limits::MAX_VALUE_BYTES`].
    TooBig,
}

/// Something that holds for the whole import.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileNote {
    /// Lines that are not settings of the format were passed over, in all the files together.
    UnreadableLines {
        /// How many.
        count: usize,
    },
    /// The file holds passwords in clear text (a CSV `password` column, a Remote Desktop
    /// Manager `Password`): whoever can read the file can read them. The interface suggests
    /// deleting it once the import is done.
    PasswordsInClearText,
    /// The file's passwords (or, encrypted as a whole, the file) open with mRemoteNG's built-in
    /// password, which everybody has: whoever can read the file can read them. The interface
    /// suggests deleting it once the import is done.
    BuiltInPassword,
    /// The `.rdp` file is signed; Asya Connect does not check the signature, and reads it as any
    /// other file.
    SignatureNotChecked,
    /// The file's passwords could not be opened (the reason is on each connection).
    CredentialsNotOpened {
        /// Why.
        problem: CredentialProblem,
    },
    /// An `ssh_config` includes files that did not come with it: the hosts they name are missing,
    /// and what they say about the others is noted there ([`Note::Unevaluated`]).
    IncludesNotRead {
        /// How many `Include` paths.
        count: usize,
    },
    /// Columns or settings of the whole file that are not read.
    NotRead {
        /// The column or setting.
        setting: Label,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_quoted_without_its_sign_in() {
        for (written, shown) in [
            ("alice:hunter2@host.example.com", "host.example.com"),
            ("alice:p@ss@host.example.com", "host.example.com"),
            ("bad host", "bad host"),
            ("hunter2@", ""),
        ] {
            assert_eq!(Label::address(written).as_str(), shown);
        }
        assert_eq!(Label::jump("alice:hunter2@bastion").as_str(), "bastion");
        assert_eq!(Label::jump("bastion @ work").as_str(), "bastion @ work");
    }

    #[test]
    fn what_needs_the_user_matters_most() {
        let role = CredentialRole::SignIn;
        assert!(
            Note::CredentialNotImported {
                role,
                problem: CredentialProblem::NoKey
            }
            .weight()
                < Note::Adjusted(Adjustment::DrivesAsFolder).weight()
        );
        let not_carried = |reason| {
            Note::NotCarried {
                setting: Label::new("x"),
                reason,
            }
            .weight()
        };
        assert!(not_carried(NotCarriedReason::Command) < not_carried(NotCarriedReason::Unknown));
        assert!(
            not_carried(NotCarriedReason::KeptElsewhere) < not_carried(NotCarriedReason::Command)
        );
    }
}
