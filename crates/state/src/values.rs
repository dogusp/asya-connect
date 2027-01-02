//! The typed values the store keeps: keys, window and tree state, per-user overrides, approvals,
//! recent connections and switches. Each checks its bounds when it is made, and the schema checks
//! them again (`CHECK` constraints), so nothing out of bounds is stored either way.
//!
//! What a connection can have a choice of its own of has the type and bounds it has in the settings
//! (`asya-connect-settings`).

use std::collections::BTreeSet;
use std::time::SystemTime;

use asya_connect_model::{
    ConfigDigest, ConnectionId, Host, Port, PowersDigest, SecretPlace, SentCredential, SourceId,
    Standing, WasApproved, is_plain_line,
};
use asya_connect_settings::{
    Bell, CursorShape, DownloadFolder, FontSize, FullPath, NameClash, Picture, SchemeName,
    Scrollback, VaultServer,
};
use asya_connect_sources::ItemPath;

use crate::error::InvalidValue;

/// The longest window side and pane width kept, in logical pixels (Qt's own limit on a window's
/// size is 16,777,215; no screen comes near this one).
pub const MAX_WINDOW_SIDE: u32 = 32_767;
/// The most rows of one source kept expanded: the most items a source may hold (ARCHITECTURE
/// section 3.1).
pub const MAX_EXPANDED: usize = 100_000;
/// The most recent connections kept; older ones are dropped as new ones are recorded.
pub const MAX_RECENT: usize = 50;
/// The most monitors a remote screen is spread over (RDP's own limit).
pub const MAX_MONITORS: usize = 16;
/// The longest name of a monitor, in characters.
pub const MAX_MONITOR_NAME: usize = 128;

/// A connection on this computer: its source's local id and its own id. All state about one
/// connection is keyed by both, never by the connection id alone (ARCHITECTURE section 10.3):
/// ids are unique only inside a source, and a copy of a source holds the same ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionKey {
    /// The source's local id.
    pub source: SourceId,
    /// The connection's id in it.
    pub connection: ConnectionId,
}

impl ConnectionKey {
    /// The key of `connection` in `source`.
    pub fn new(source: SourceId, connection: ConnectionId) -> Self {
        Self { source, connection }
    }
}

/// The main window's size and the connection pane's width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowState {
    /// Width of the window when it is not maximised, in logical pixels.
    pub width: u32,
    /// Height of the window when it is not maximised, in logical pixels.
    pub height: u32,
    /// Whether it was maximised.
    pub maximized: bool,
    /// Width of the connection pane, in logical pixels (0 when it was hidden).
    pub pane_width: u32,
}

impl WindowState {
    /// Checks the bounds: sides 1 to [`MAX_WINDOW_SIDE`], the pane at most that.
    pub fn check(&self) -> Result<(), InvalidValue> {
        let side = 1..=MAX_WINDOW_SIDE;
        if !side.contains(&self.width) || !side.contains(&self.height) {
            return Err(InvalidValue::WindowSide);
        }
        if self.pane_width > MAX_WINDOW_SIDE {
            return Err(InvalidValue::PaneWidth);
        }
        Ok(())
    }
}

/// A row of the connection tree: a source's section ([`ItemPath::root`]), a folder or a
/// connection, by its place in the source.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TreeRow {
    /// The source's local id.
    pub source: SourceId,
    /// The row's place inside it.
    pub path: ItemPath,
}

/// What is expanded in one source's part of the tree. Rows are kept by their place in the source
/// ([`ItemPath`]), as file managers keep a tree, because a folder has an id only once its
/// properties were saved (`docs/source-format.md`); a renamed folder is shown collapsed. The
/// source's own section is the root path. At most [`MAX_EXPANDED`] rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TreeState {
    expanded: BTreeSet<ItemPath>,
}

impl TreeState {
    /// Nothing expanded.
    pub fn new() -> Self {
        Self::default()
    }

    /// These rows expanded; more than [`MAX_EXPANDED`] is refused.
    pub fn from_expanded(rows: impl IntoIterator<Item = ItemPath>) -> Result<Self, InvalidValue> {
        let mut state = Self::new();
        for row in rows {
            state.set_expanded(row, true)?;
        }
        Ok(state)
    }

    /// The expanded rows.
    pub fn expanded(&self) -> &BTreeSet<ItemPath> {
        &self.expanded
    }

    /// Whether `row` is expanded.
    pub fn is_expanded(&self, row: &ItemPath) -> bool {
        self.expanded.contains(row)
    }

    /// Expands or collapses `row`. Expanding a row beyond [`MAX_EXPANDED`] is refused.
    pub fn set_expanded(&mut self, row: ItemPath, expanded: bool) -> Result<(), InvalidValue> {
        if !expanded {
            self.expanded.remove(&row);
            return Ok(());
        }
        if self.expanded.len() >= MAX_EXPANDED && !self.expanded.contains(&row) {
            return Err(InvalidValue::TooManyExpanded);
        }
        self.expanded.insert(row);
        Ok(())
    }
}

/// One user's own settings for one connection, kept on this computer, never in the connection's
/// file (DESIGN "The M2 screens", "Settings of a connection have two owners"). `None` means "as
/// in Settings": the setting follows the user's Settings until it is changed here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Overrides {
    /// The terminal's font size.
    pub font_size: Option<FontSize>,
    /// The terminal's colour scheme.
    pub color_scheme: Option<SchemeName>,
    /// The cursor's shape.
    pub cursor_shape: Option<CursorShape>,
    /// Whether the cursor blinks.
    pub cursor_blink: Option<bool>,
    /// Lines kept above the screen.
    pub scrollback: Option<Scrollback>,
    /// What the bell does.
    pub bell: Option<Bell>,
    /// Whether selecting copies.
    pub copy_on_select: Option<bool>,
    /// Whether to ask before a paste whose line breaks would run at once (bracketed paste off).
    /// Only this question can be switched off; the other paste reviews cannot (ARCHITECTURE
    /// section 4.4).
    pub paste_line_break_question: Option<bool>,
    /// Whether the Files pane shows hidden files.
    pub show_hidden_files: Option<bool>,
    /// Where downloads go.
    pub download_folder: Option<DownloadFolder>,
    /// What a download does when its name is taken.
    pub name_clash: Option<NameClash>,
}

impl Overrides {
    /// Whether every setting is "as in Settings".
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the terminal has a choice of its own (Settings, "Connections with their own choice").
    pub fn has_terminal(&self) -> bool {
        self.without_terminal() != *self
    }

    /// The same with the terminal as in Settings ("Use these settings"); the files keep theirs.
    #[must_use]
    pub fn without_terminal(&self) -> Self {
        Self {
            show_hidden_files: self.show_hidden_files,
            download_folder: self.download_folder.clone(),
            name_clash: self.name_clash,
            ..Self::default()
        }
    }
}

/// One user's own settings for one connection to a remote screen (RDP or VNC), kept as
/// [`Overrides`] are. `None` is what stands beside each.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RemoteOverrides {
    /// How good the picture is; as in Settings.
    pub picture: Option<Picture>,
    /// The most pictures a second; as the server sends them.
    pub frame_limit: Option<FrameLimit>,
    /// Whether the remote desktop draws its wallpaper; yes.
    pub wallpaper: Option<bool>,
    /// Whether windows show their contents while they are dragged; yes.
    pub window_contents: Option<bool>,
    /// Whether things move; no.
    pub animations: Option<bool>,
    /// Whether windows have shadows and are see-through; no.
    pub shadows: Option<bool>,
    /// The monitors it is spread over; the one it is opened on.
    pub monitors: Option<Monitors>,
    /// The folder it shares, once sharing one was allowed; none, and nothing is shared.
    pub shared_folder: Option<SharedFolder>,
    /// How many colours are asked of a VNC server; all.
    pub colors: Option<VncColors>,
    /// Whether the mouse pointer of a VNC server is drawn here; yes.
    pub draw_pointer: Option<bool>,
}

impl RemoteOverrides {
    /// Whether the connection has no choice of its own.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// The most pictures a second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameLimit {
    /// 30.
    Thirty,
    /// 15.
    Fifteen,
}

impl FrameLimit {
    /// The number.
    pub const fn per_second(self) -> u8 {
        match self {
            Self::Thirty => 30,
            Self::Fifteen => 15,
        }
    }
}

/// How many colours a VNC server is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VncColors {
    /// All.
    All,
    /// 256.
    Few,
}

/// The monitors a remote screen is spread over.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Monitors {
    /// The one it is opened on.
    One,
    /// All there are.
    All,
    /// These.
    Chosen(ChosenMonitors),
}

/// Some monitors by the names the system gives them (`DP-1`): 1 to [`MAX_MONITORS`], each once. One
/// that is not connected any more is for the session to say and to leave out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChosenMonitors(BTreeSet<String>);

impl ChosenMonitors {
    /// These monitors, checked: each name 1 to [`MAX_MONITOR_NAME`] characters on one line.
    pub fn new(names: impl IntoIterator<Item = String>) -> Result<Self, InvalidValue> {
        let names: BTreeSet<String> = names.into_iter().take(MAX_MONITORS + 1).collect();
        let good = |name: &String| {
            !name.is_empty() && name.chars().count() <= MAX_MONITOR_NAME && is_plain_line(name)
        };
        if names.is_empty() || names.len() > MAX_MONITORS || !names.iter().all(good) {
            return Err(InvalidValue::Monitors);
        }
        Ok(Self(names))
    }

    /// The names.
    pub fn names(&self) -> &BTreeSet<String> {
        &self.0
    }
}

/// The folder of this computer a remote one is given.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedFolder {
    /// The folder.
    pub folder: FullPath,
    /// Whether the other side may only read it.
    pub read_only: bool,
}

/// A setting of the user's that holds for every connection, kept in local state so no source
/// can change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Switch {
    /// Ask before a paste whose line breaks would run at once, for every connection without an
    /// override of its own (ARCHITECTURE section 4.4; on until the user switches it off).
    PasteLineBreakQuestion,
    /// Ask each time a server uses the user's SSH agent through a connection that forwards it
    /// (docs/SSH.md section 10.5; on until the user switches it off).
    AgentUseQuestion,
}

impl Switch {
    /// Every switch.
    pub const ALL: [Self; 2] = [Self::PasteLineBreakQuestion, Self::AgentUseQuestion];

    /// Its value until the user changes it.
    pub const fn default_value(self) -> bool {
        match self {
            Self::PasteLineBreakQuestion | Self::AgentUseQuestion => true,
        }
    }

    /// The value that asks or refuses more: setting it is a write that takes a permission away,
    /// committed to the disk before the call returns ([`crate::Store::set_switch`]).
    pub const fn safe_value(self) -> bool {
        match self {
            Self::PasteLineBreakQuestion | Self::AgentUseQuestion => true,
        }
    }

    /// Its name in the database.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::PasteLineBreakQuestion => "paste-line-break-question",
            Self::AgentUseQuestion => "agent-use-question",
        }
    }
}

/// The user's approval of a connection's powers on this computer (ARCHITECTURE section 10.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// The digest of the powers approved. It alone says whether the connection's powers are approved.
    pub digest: PowersDigest,
    /// What they were, to show what changed since ([`asya_connect_model::Powers::changes_since`]).
    /// `None` when that was not kept: an approval of an older Asya Connect, or powers too long to keep.
    /// Of a proxy command it says only whether there was one.
    pub what: Option<WasApproved>,
    /// When ("Allowed on this computer on 22 December").
    pub approved: SystemTime,
}

/// What is kept of a connection's approval ([`crate::Store::approval`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptApproval {
    /// The user was never asked about it.
    Never,
    /// The user took their approval back. Whatever the connection asks for now is asked about, also
    /// when it asks for nothing: what made it safer may be what was taken out since.
    Withdrawn,
    /// The user approved some.
    Approved(Approval),
}

impl KeptApproval {
    /// What everything that decides about the connection is asked with
    /// ([`asya_connect_model::Powers::approved_by`], [`asya_connect_model::ConnectApprovals::missing`],
    /// [`asya_connect_model::TypedChange::allowed`], [`crate::Store::keep_allowed`]).
    pub fn standing(&self) -> Standing {
        match self {
            Self::Never => Standing::Never,
            Self::Withdrawn => Standing::Withdrawn,
            Self::Approved(approval) => Standing::Approved(approval.digest),
        }
    }

    /// The approval that stands, for the editor's card. It decides nothing: that there is none is two
    /// things ([`KeptApproval::standing`]).
    pub fn as_approval(&self) -> Option<&Approval> {
        match self {
            Self::Approved(approval) => Some(approval),
            Self::Never | Self::Withdrawn => None,
        }
    }

    pub(crate) fn into_approval(self) -> Option<Approval> {
        match self {
            Self::Approved(approval) => Some(approval),
            Self::Never | Self::Withdrawn => None,
        }
    }
}

/// Why what is kept of a connection is forgotten ([`crate::Store::forget_connection`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// The user deleted it here, and its Undo is over. A file with this id that comes later is a new
    /// connection.
    DeletedHere,
    /// Its file is not there any more, and nobody said why: another computer deleted it, or somebody
    /// took it away to put it back changed.
    Vanished,
}

/// A server of HashiCorp Vault or OpenBao that the user allowed Asya Connect to sign in to. Local state
/// alone makes one ([`crate::Store::allow_vault`], [`crate::Store::allowed_vault`]), so whoever signs in
/// takes this and not a [`VaultServer`], and cannot forget to ask.
///
/// It says what was so when it was made. Another window can withdraw it, so it is looked up again before
/// each sign-in and each renewal, and never kept in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedVault(VaultServer);

impl AllowedVault {
    /// Only for what the database answered.
    pub(crate) fn of(server: &VaultServer) -> Self {
        Self(server.clone())
    }

    /// Where to sign in: this address, this namespace, this authority.
    pub fn server(&self) -> &VaultServer {
        &self.0
    }
}

/// A server of HashiCorp Vault or OpenBao that the user signs in to no more. If they are signed in there,
/// that ends now: the token is revoked and taken out of the credential store, and what was read with it is
/// wiped.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a sign-in to this server that is open has to end"]
pub struct WithdrawnVault {
    server: VaultServer,
    was_allowed: bool,
}

impl WithdrawnVault {
    pub(crate) fn new(server: &VaultServer, was_allowed: bool) -> Self {
        Self {
            server: server.clone(),
            was_allowed,
        }
    }

    /// Which.
    pub fn server(&self) -> &VaultServer {
        &self.server
    }

    /// Whether it was allowed until now. A sign-in to it ends also when it was not: another window may
    /// have withdrawn it before.
    pub fn was_allowed(&self) -> bool {
        self.was_allowed
    }

    /// Whether the sign-in that was made with `open` has to end.
    pub fn ends(&self, open: &AllowedVault) -> bool {
        self.server == open.0
    }
}

/// A host key that a server announced while its known key was verified (docs/SSH.md section 4.4), as it is
/// remembered ([`Store::announce`](crate::Store::announce)). It is not trusted for that: when the server
/// shows it later, the question is a milder one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnouncedKey {
    /// The name the server's keys are saved under (`asya_connect_hostkeys::Target::lookup_name`).
    pub target: String,
    /// The SHA-256 fingerprint of the announced key.
    pub fingerprint: [u8; 32],
    /// The fingerprint of the key that was verified when it was announced. The entry counts only while
    /// that one is still saved for the target, which [`Store::announced`](crate::Store::announced) sees to.
    pub known: [u8; 32],
    /// When it was announced first.
    pub announced: SystemTime,
}

/// A host of the user's own `~/.ssh/config` that they approved with all it does on this computer
/// (docs/SSH.md section 7.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigApproval {
    /// The digest of the whole way and its powers. It alone says what is approved.
    pub digest: ConfigDigest,
    /// What the user typed for it in quick connect, to show in the list.
    pub name: String,
    /// When it was approved.
    pub approved: SystemTime,
}

/// A connection opened recently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecentConnection {
    /// Which.
    pub key: ConnectionKey,
    /// When it was last opened.
    pub opened: SystemTime,
}

/// A credential, or a certificate of HashiCorp Vault, that the user allowed to be sent somewhere
/// (ARCHITECTURE section 10.3: the first time a connection uses one with a service, host and port it
/// has not been used with, Asya Connect asks). The port is part of it because another user of the
/// same computer, or anyone who can open a port on it, may run a server of their own beside the one
/// it was allowed for: a password allowed for `host:22` is not sent to whatever answers on
/// `host:2222`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialUse {
    /// What may be sent where; its host as [`asya_connect_model::canonical_host`] writes it.
    pub sent: SentCredential,
    /// The secret its name led to when it was allowed. It is allowed only while the name leads there.
    /// `None` for a certificate, and for a name that an Asya Connect allowed which did not keep it: that
    /// one is asked about again.
    pub secret: Option<SecretPlace>,
    /// When it was allowed.
    pub allowed: SystemTime,
}

/// A VNC server the user connects to although nothing is encrypted (DESIGN: asked once per server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnencryptedServer {
    /// Its host as [`asya_connect_model::canonical_host`] writes it.
    pub host: Host,
    /// Its port.
    pub port: Port,
    /// When it was allowed.
    pub allowed: SystemTime,
}

/// Something the user allowed for everything on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Allowance {
    /// Sessions start although this system can lock them in only partly (ARCHITECTURE section 2).
    WeakerIsolation,
}

impl Allowance {
    /// Every one.
    pub const ALL: &'static [Self] = &[Self::WeakerIsolation];

    /// Its name in the database.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::WeakerIsolation => "weaker-isolation",
        }
    }
}

/// Something that is asked or said once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Once {
    /// The offer of Cisco's video decoder.
    DecoderOffer,
    /// "Keys now go to win-jump".
    KeyboardMessage,
}

impl Once {
    /// Its name in the database.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::DecoderOffer => "decoder-offer",
            Self::KeyboardMessage => "keyboard-message",
        }
    }
}

/// One thing that is allowed on this computer, as the list of them shows it
/// ([`crate::Store::allowed`]) and as an Undo brings it back ([`crate::Store::allow_again`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowedItem {
    /// The powers of a connection.
    Connection {
        /// Which. It may not be there any more.
        key: ConnectionKey,
        /// The approval.
        approval: Approval,
    },
    /// A credential or a certificate for a service, host and port.
    Credential(CredentialUse),
    /// A host of the user's own `~/.ssh/config`.
    SshConfig(ConfigApproval),
    /// A server of HashiCorp Vault or OpenBao the user signs in to.
    Vault {
        /// Which.
        server: VaultServer,
        /// When it was allowed.
        allowed: SystemTime,
    },
    /// A VNC server without encryption.
    Unencrypted(UnencryptedServer),
    /// Something for everything.
    General {
        /// What.
        what: Allowance,
        /// When it was allowed.
        allowed: SystemTime,
    },
    /// A question that is not asked any more. When it was switched off is not kept.
    QuestionOff {
        /// Which.
        switch: Switch,
        /// The connection it is switched off for; `None` for all that have no choice of their own.
        connection: Option<ConnectionKey>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_bounds() {
        let ok = WindowState {
            width: 1,
            height: MAX_WINDOW_SIDE,
            maximized: false,
            pane_width: 0,
        };
        assert_eq!(ok.check(), Ok(()));
        for (width, height) in [(0, 1), (1, 0), (MAX_WINDOW_SIDE + 1, 1), (1, u32::MAX)] {
            let state = WindowState {
                width,
                height,
                ..ok
            };
            assert_eq!(state.check(), Err(InvalidValue::WindowSide));
        }
        let state = WindowState {
            pane_width: MAX_WINDOW_SIDE + 1,
            ..ok
        };
        assert_eq!(state.check(), Err(InvalidValue::PaneWidth));
    }

    #[test]
    fn monitors_are_some_and_not_too_many() {
        let names = |count: usize| (0..count).map(|n| format!("DP-{n}"));
        assert!(ChosenMonitors::new(names(1)).is_ok());
        assert!(ChosenMonitors::new(names(MAX_MONITORS)).is_ok());
        for bad in [
            names(0).collect::<Vec<_>>(),
            names(MAX_MONITORS + 1).collect(),
            vec![String::new()],
            vec!["a\nb".to_owned()],
            vec!["a".repeat(MAX_MONITOR_NAME + 1)],
        ] {
            assert_eq!(ChosenMonitors::new(bad), Err(InvalidValue::Monitors));
        }
        // The longest list fits its column.
        assert!(MAX_MONITORS * (MAX_MONITOR_NAME * 4 + 1) <= crate::schema::MAX_MONITORS_BYTES);
    }

    #[test]
    fn the_tree_state_is_bounded() {
        let row = |n: usize| ItemPath::parse(&format!("f{n}")).unwrap_or_else(ItemPath::root);
        let mut state = TreeState::from_expanded((0..MAX_EXPANDED).map(row)).unwrap();
        assert_eq!(state.expanded().len(), MAX_EXPANDED);
        assert_eq!(
            state.set_expanded(row(MAX_EXPANDED), true),
            Err(InvalidValue::TooManyExpanded)
        );
        // Expanding one already expanded, or collapsing, is always fine.
        assert_eq!(state.set_expanded(row(0), true), Ok(()));
        assert_eq!(state.set_expanded(row(0), false), Ok(()));
        assert_eq!(state.set_expanded(row(MAX_EXPANDED), true), Ok(()));
        assert!(state.is_expanded(&row(MAX_EXPANDED)));
    }
}
