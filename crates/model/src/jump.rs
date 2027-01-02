//! Jump-host chains: the hops a connection goes through, outermost first, and the checks that
//! need the other connections (a cycle, a missing or non-SSH hop, too many hops).
//!
//! # Which connection a jump host is
//!
//! A connection names its jump host by id alone. Ids are unique only inside a source (a source
//! copied to another folder holds the same ids), and a file cannot say which source it means: a
//! source's id is this computer's own ([`SourceId`]), and its name and folder differ from user to
//! user. So the id is looked up ([`ConnectionIndex::resolve`]):
//!
//! 1. in the connection's **own source**; what is there is the jump host;
//! 2. only if it is not there, in the user's other sources: if exactly one connection has the id,
//!    it is the jump host;
//! 3. if several have it, none is taken ([`JumpError::Ambiguous`]); if none has,
//!    it is not found ([`JumpError::Missing`]).
//!
//! **What a source did not load is not absent.** A source may know of a connection and not have it: a
//! second file with the id, a file with a mistake in it ([`NotLoaded`]). Then its own connections
//! do not get a jump host of that id from elsewhere ([`JumpError::NotLoaded`]); nor do they while
//! the source has connection files whose ids are not known at all ([`JumpError::NotAllRead`]), as
//! the jump host may be one of them. A mistake in one file never sends a connection through a
//! copy of its bastion that lies in another source.
//!
//! What a connection leaves to its folder is looked up the same way, from the same source: the
//! index is made of [`Effective`] connections, so a folder's jump host counts like one's own.
//!
//! Nothing is guessed, neither by name nor by order. A copied source keeps going through its own
//! bastions, a shared source can go through a bastion each user keeps in a source of their own, and
//! since the source and the id found are in the digest of the connection's powers
//! ([`crate::Powers`]), a jump host that starts to mean another connection (somebody adds one with
//! its id to a shared source) is asked about again.
//!
//! **What is known to have changed is not used.** A source keeps what it cannot read now in the version
//! read before ([`crate::Unread`]). Whether all that a connection uses is good to connect with is
//! [`ConnectionIndex::current`]'s answer, for it and every jump host on its way.

use std::collections::{HashMap, HashSet};

use crate::connection::Protocol;
use crate::effective::{Effective, Origin};
use crate::id::{ConnectionId, SourceId};
use crate::unread::{NotCurrent, Unread};

/// The most hops before the target. OpenSSH sets no limit; a chain longer than this is far more
/// likely a mistake (or a hostile source) than a network.
pub const MAX_JUMP_HOPS: usize = 8;

/// What a jump-chain walk needs to know about one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JumpHop {
    /// The connection's protocol: a hop must be SSH.
    pub protocol: Protocol,
    /// The connection's own jump host.
    pub jump: Option<ConnectionId>,
}

/// Why a jump chain cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JumpError {
    /// A hop names a connection that is not loaded (deleted, or in a source that is offline).
    #[error("The jump host {0} is not in any source. Choose another jump host.")]
    Missing(ConnectionId),
    /// The connection's own source (or, where it has none, another one) has a file of this id that
    /// is not loaded: it has a mistake, or another file has the same id.
    #[error("The file of the jump host {0} could not be used. See the problems of its source.")]
    NotLoaded(ConnectionId),
    /// A hop is not among what was read of the connection's own source, which has connection
    /// files that could not be read: it may be one of them.
    #[error(
        "The jump host {0} was not found, and some files of this source could not be read. See the \
         problems of the source."
    )]
    NotAllRead(ConnectionId),
    /// A connection leaves its jump host to its folder, and the folder's file could not be read:
    /// whether it goes through one is not known. The id is the connection's.
    #[error("The folder's settings could not be read, so the jump host of {0} is not known.")]
    FolderNotRead(ConnectionId),
    /// A hop is not in the connection's own source, and several other sources have one with its
    /// id.
    #[error("More than one source has the jump host {0}. Choose the jump host again.")]
    Ambiguous(ConnectionId),
    /// A hop is not an SSH connection.
    #[error("The jump host {0} is not an SSH connection. Choose an SSH connection.")]
    NotSsh(ConnectionId),
    /// The chain comes back to a connection already in it.
    #[error("The jump hosts go round in a circle through {0}. Choose another jump host.")]
    Cycle(ConnectionId),
    /// More hops than [`MAX_JUMP_HOPS`].
    #[error("The connection goes through more than {MAX_JUMP_HOPS} jump hosts.")]
    TooManyHops,
}

/// Why what the sources hold is not enough to make a connection ([`ConnectionIndex::current`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CurrentError {
    /// There is no usable way to it.
    #[error(transparent)]
    Way(#[from] JumpError),
    /// Something it uses is known to have changed, and cannot be read.
    #[error(transparent)]
    NotCurrent(#[from] NotCurrent),
}

/// The jump hosts `target` goes through, outermost first: for "you → bastion-01 → web-01" the
/// chain of `web-01` is `[bastion-01]`. `first_jump` is `target`'s own jump host (passed apart so
/// the editor can check a value before it is saved); `lookup` gives each other connection's
/// protocol and jump host.
pub fn jump_chain<F>(
    target: ConnectionId,
    first_jump: Option<ConnectionId>,
    lookup: F,
) -> Result<Vec<ConnectionId>, JumpError>
where
    F: Fn(ConnectionId) -> Option<JumpHop>,
{
    let mut seen = HashSet::from([target]);
    let mut chain = Vec::new();
    let mut next = first_jump;
    while let Some(id) = next {
        if !seen.insert(id) {
            return Err(JumpError::Cycle(id));
        }
        if chain.len() == MAX_JUMP_HOPS {
            return Err(JumpError::TooManyHops);
        }
        let hop = lookup(id).ok_or(JumpError::Missing(id))?;
        if hop.protocol != Protocol::Ssh {
            return Err(JumpError::NotSsh(id));
        }
        chain.push(id);
        next = hop.jump;
    }
    chain.reverse();
    Ok(chain)
}

/// One connection among all sources: ids are unique only inside a source, so local state, an
/// approval and a resolved jump host name both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionRef {
    /// The source, by its local id.
    pub source: SourceId,
    /// The connection in it.
    pub id: ConnectionId,
}

/// One hop of a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteHop<'a> {
    /// Which connection it is.
    pub at: ConnectionRef,
    /// The connection, with what its folders give it.
    pub connection: Effective<'a>,
}

/// What a source has and did not load, as far as jump hosts go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotLoaded {
    /// The ids of connection files that are there and were not loaded.
    pub ids: HashSet<ConnectionId>,
    /// Whether there are, or may be, connection files whose id is not known: a file that could not
    /// be read, a folder that could not be listed, more items than are read.
    pub unknown: bool,
}

/// The connections of one source, for the index. What it did not load belongs to it, so that no
/// index is made that takes it for absent.
#[derive(Debug, Clone, Default)]
pub struct SourceConnections<'a> {
    /// The connections it loaded, with what their folders give them.
    pub connections: Vec<Effective<'a>>,
    /// What it did not load.
    pub not_loaded: NotLoaded,
    /// What the source cannot read now, for each connection it concerns: its own file, or the
    /// settings or the names of a folder above it. Of several, one that is known to have changed.
    pub unread: HashMap<ConnectionId, Unread>,
}

/// Connections of a source that loaded everything, and can read it now.
impl<'a> FromIterator<Effective<'a>> for SourceConnections<'a> {
    fn from_iter<I: IntoIterator<Item = Effective<'a>>>(connections: I) -> Self {
        Self {
            connections: connections.into_iter().collect(),
            not_loaded: NotLoaded::default(),
            unread: HashMap::new(),
        }
    }
}

/// Every connection of the user's open sources, to answer what one connection alone cannot: what
/// its jump host is (the module's documentation), the route it takes, and which connections go
/// through it. Made from what the sources hold now and used at once: it borrows them.
///
/// An offline source takes part with what was last read of it; one never reached has nothing, and
/// a jump host in it is not found until it is.
#[derive(Debug, Clone, Default)]
pub struct ConnectionIndex<'a> {
    /// In the order given.
    entries: Vec<RouteHop<'a>>,
    /// Positions in `entries`.
    by_id: HashMap<ConnectionId, Vec<usize>>,
    /// The sources that have a file of this id they did not load.
    not_loaded: HashMap<ConnectionId, Vec<SourceId>>,
    /// The sources with connection files whose ids are not known.
    incomplete: HashSet<SourceId>,
    /// What cannot be read now of what a connection uses in its own source.
    unread: HashMap<ConnectionRef, Unread>,
}

impl<'a> ConnectionIndex<'a> {
    /// The index of these sources.
    pub fn new(sources: impl IntoIterator<Item = (SourceId, SourceConnections<'a>)>) -> Self {
        let mut index = Self::default();
        for (source, held) in sources {
            for connection in held.connections {
                let at = ConnectionRef {
                    source,
                    id: connection.saved().id,
                };
                let position = index.entries.len();
                index.entries.push(RouteHop { at, connection });
                index.by_id.entry(at.id).or_default().push(position);
            }
            for id in held.not_loaded.ids {
                index.not_loaded.entry(id).or_default().push(source);
            }
            if held.not_loaded.unknown {
                index.incomplete.insert(source);
            }
            let unread = held.unread.into_iter();
            index
                .unread
                .extend(unread.map(|(id, unread)| (ConnectionRef { source, id }, unread)));
        }
        index
    }

    /// Every connection of the index, in the order given.
    pub fn connections(&self) -> impl Iterator<Item = RouteHop<'a>> {
        self.entries.iter().copied()
    }

    /// The connections with `id`, in every source.
    fn holders(&self, id: ConnectionId) -> impl Iterator<Item = RouteHop<'a>> {
        self.by_id
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|&position| self.entries.get(position))
            .copied()
    }

    /// The connection `jump` means in a connection of `source` (the module's rule). An error is
    /// [`JumpError::Missing`], [`JumpError::Ambiguous`], [`JumpError::NotLoaded`] or
    /// [`JumpError::NotAllRead`]: what the tree marks as "no jump host".
    pub fn resolve(&self, source: SourceId, jump: ConnectionId) -> Result<RouteHop<'a>, JumpError> {
        let only = |mut holders: std::vec::IntoIter<RouteHop<'a>>| {
            let first = holders.next();
            match holders.next() {
                Some(_) => Err(JumpError::Ambiguous(jump)),
                None => first.ok_or(JumpError::Missing(jump)),
            }
        };
        let (own, others): (Vec<_>, Vec<_>) = self
            .holders(jump)
            .partition(|holder| holder.at.source == source);
        if !own.is_empty() {
            return only(own.into_iter());
        }
        let not_loaded = self.not_loaded.get(&jump).map_or(&[][..], Vec::as_slice);
        if not_loaded.contains(&source) {
            return Err(JumpError::NotLoaded(jump));
        }
        if self.incomplete.contains(&source) {
            return Err(JumpError::NotAllRead(jump));
        }
        // Another source's file counts as one that has the id: it is not passed over for a third
        // source's, nor taken as it is not there to take. A source that loaded one of two files
        // with the id has it once.
        let elsewhere = not_loaded
            .iter()
            .filter(|holder| !others.iter().any(|other| other.at.source == **holder))
            .count();
        match (others.len(), elsewhere) {
            (_, 0) => only(others.into_iter()),
            (0, 1) => Err(JumpError::NotLoaded(jump)),
            _ => Err(JumpError::Ambiguous(jump)),
        }
    }

    /// The jump hosts `connection` of `source` goes through, outermost first, as
    /// [`jump_chain`] lists them; each hop's own jump host is looked up from the hop's source.
    /// `connection` is passed apart from the index, so the editor can check a value before it is
    /// saved.
    ///
    /// This is the one place that says which way a connection takes. An error is never a direct
    /// connection.
    pub fn route(
        &self,
        source: SourceId,
        connection: &Effective<'_>,
    ) -> Result<Vec<RouteHop<'a>>, JumpError> {
        let id = connection.saved().id;
        let mut seen = HashSet::from([ConnectionRef { source, id }]);
        let mut route: Vec<RouteHop<'a>> = Vec::new();
        let mut next = next_hop(source, connection)?;
        while let Some((from, jump)) = next {
            // Named by itself: also when it is new and not in the index yet.
            if from == source && jump == id {
                return Err(JumpError::Cycle(jump));
            }
            let hop = self.resolve(from, jump)?;
            if !seen.insert(hop.at) {
                return Err(JumpError::Cycle(jump));
            }
            if route.len() == MAX_JUMP_HOPS {
                return Err(JumpError::TooManyHops);
            }
            if hop.connection.saved().protocol() != Protocol::Ssh {
                return Err(JumpError::NotSsh(jump));
            }
            route.push(hop);
            next = next_hop(hop.at.source, &hop.connection)?;
        }
        route.reverse();
        Ok(route)
    }

    /// Whether `connection` of `source` can be made with what its sources hold: whether its own file,
    /// those of the folders above it and what is in them are current, and the same of every jump host
    /// on its way, in whatever source it is. A Remote Desktop Gateway is in the connection's own file.
    ///
    /// What is known to have changed since it was read is an error. What cannot be read now and is not
    /// known to have changed is no reason not to connect, but one to say so: it is returned, each with
    /// the connection it concerns, the outermost jump host first.
    ///
    /// # Errors
    /// [`CurrentError`]: the connection is not made.
    pub fn current(
        &self,
        source: SourceId,
        connection: &Effective<'_>,
    ) -> Result<Vec<(ConnectionRef, &Unread)>, CurrentError> {
        let route = self.route(source, connection)?;
        let id = connection.saved().id;
        let way = route.iter().map(|hop| hop.at);
        Ok(self.current_way(way.chain([ConnectionRef { source, id }]))?)
    }

    /// [`ConnectionIndex::current`] for a way that is known.
    pub(crate) fn current_way(
        &self,
        way: impl Iterator<Item = ConnectionRef>,
    ) -> Result<Vec<(ConnectionRef, &Unread)>, NotCurrent> {
        way.filter_map(|at| Some((at, self.unread.get(&at)?)))
            .map(|(at, unread)| {
                if unread.changed {
                    Err(NotCurrent(unread.clone()))
                } else {
                    Ok((at, unread))
                }
            })
            .collect()
    }

    /// The connections that use `of` as their own jump host, by themselves or from their folder,
    /// in the order the index was given them: whom a move, a deletion or an edit of it concerns. A
    /// connection that goes through it only further out is not listed; its own jump host is.
    #[must_use]
    pub fn dependents(&self, of: ConnectionRef) -> Vec<ConnectionRef> {
        self.entries
            .iter()
            .filter(|entry| {
                entry.connection.jump().value == Some(of.id)
                    && self
                        .resolve(entry.at.source, of.id)
                        .is_ok_and(|hop| hop.at == of)
            })
            .map(|entry| entry.at)
            .collect()
    }
}

/// The jump host `connection` of `source` names, and the source it is looked up from.
fn next_hop(
    source: SourceId,
    connection: &Effective<'_>,
) -> Result<Option<(SourceId, ConnectionId)>, JumpError> {
    let jump = connection.jump();
    if jump.from == Origin::NotRead {
        return Err(JumpError::FolderNotRead(connection.saved().id));
    }
    Ok(jump.value.map(|jump| (source, jump)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::Connection;
    use crate::effective::{FolderAbove, FolderDefaults, OrFolder};
    use crate::folder::Folder;
    use crate::host::Host;
    use crate::text::Name;

    /// The index of connections that take nothing from a folder, in sources that loaded all.
    fn index_of<'a>(
        connections: impl IntoIterator<Item = (SourceId, &'a Connection)>,
    ) -> ConnectionIndex<'a> {
        ConnectionIndex::new(
            connections
                .into_iter()
                .map(|(source, c)| (source, SourceConnections::from_iter([c.effective(&[])]))),
        )
    }

    fn connection(name: &str, jump: Option<ConnectionId>) -> Connection {
        Connection {
            jump: OrFolder::from_option(jump),
            ..Connection::new(
                Name::new(name).unwrap(),
                Host::parse("web-01.example.org").unwrap(),
                Protocol::Ssh,
            )
        }
    }

    fn at(source: SourceId, connection: &Connection) -> ConnectionRef {
        ConnectionRef {
            source,
            id: connection.id,
        }
    }

    /// Own file or jump host, of whichever source: changed is refused, only unreadable is told.
    #[test]
    fn what_is_known_to_have_changed_is_not_connected_with() {
        use std::time::SystemTime;

        use crate::unread::UnreadPart;

        let (mine, team) = (SourceId::generate(), SourceId::generate());
        let outer = connection("outer", None);
        let bastion = connection("bastion", Some(outer.id));
        let web = connection("web", Some(bastion.id));
        let other = connection("other", None);
        // What a source with these two connections says, when the ones in `unread` cannot be read now
        // (and, if so said, changed).
        fn held<'a>(
            own: [&'a Connection; 2],
            unread: &[(&Connection, bool)],
        ) -> SourceConnections<'a> {
            let mark = |connection: &Connection, changed| Unread {
                part: UnreadPart::Connection(connection.name.as_str().to_owned()),
                since: SystemTime::UNIX_EPOCH,
                changed,
            };
            SourceConnections {
                unread: unread
                    .iter()
                    .filter(|(c, _)| own.iter().any(|own| own.id == c.id))
                    .map(|(c, changed)| (c.id, mark(c, *changed)))
                    .collect(),
                ..own.iter().map(|c| c.effective(&[])).collect()
            }
        }
        let current = |unread: &[(&Connection, bool)], of: &Connection| {
            let sources = ConnectionIndex::new([
                (mine, held([&web, &other], unread)),
                (team, held([&bastion, &outer], unread)),
            ]);
            sources
                .current(mine, &of.effective(&[]))
                .map(|told| told.iter().map(|(at, _)| at.id).collect::<Vec<_>>())
        };
        assert_eq!(current(&[], &web), Ok(vec![]));
        for changed in [&web, &bastion, &outer] {
            let error = current(&[(&other, false), (changed, true)], &web).unwrap_err();
            let CurrentError::NotCurrent(NotCurrent(unread)) = error else {
                panic!("{error:?}");
            };
            let name = changed.name.as_str().to_owned();
            assert_eq!(unread.part, UnreadPart::Connection(name));
            // It is nothing to one that does not use it.
            assert_eq!(current(&[(changed, true)], &other), Ok(vec![]));
        }
        assert_eq!(
            current(&[(&web, false), (&outer, false)], &web),
            Ok(vec![outer.id, web.id])
        );
        // Without a way there is nothing to be current.
        let lost = connection("lost", Some(ConnectionId::generate()));
        assert!(matches!(
            current(&[], &lost),
            Err(CurrentError::Way(JumpError::Missing(_)))
        ));
    }

    #[test]
    fn a_jump_host_is_looked_up_in_the_own_source_first() {
        let (mine, team, copy) = (
            SourceId::generate(),
            SourceId::generate(),
            SourceId::generate(),
        );
        let bastion = connection("bastion", None);
        let web = connection("web", Some(bastion.id));
        // A copied source holds the same ids: each copy goes through its own bastion.
        let index = index_of([
            (team, &bastion),
            (team, &web),
            (copy, &bastion),
            (copy, &web),
        ]);
        for source in [team, copy] {
            let hop = index.resolve(source, bastion.id).unwrap();
            assert_eq!(hop.at, at(source, &bastion));
            assert_eq!(
                index.dependents(at(source, &bastion)),
                [at(source, &web)],
                "only the connections of the same copy"
            );
        }
        // From a third source both copies could be meant: none is.
        assert_eq!(
            index.resolve(mine, bastion.id),
            Err(JumpError::Ambiguous(bastion.id))
        );
        // One other source has it: that one.
        let index = index_of([(team, &bastion), (mine, &web)]);
        assert_eq!(
            index.resolve(mine, bastion.id).map(|hop| hop.at),
            Ok(at(team, &bastion))
        );
        assert_eq!(index.dependents(at(team, &bastion)), [at(mine, &web)]);
        // And none: not found, never another one of the same name.
        let other = connection("bastion", None);
        let index = index_of([(team, &other), (mine, &web)]);
        assert_eq!(
            index.resolve(mine, bastion.id),
            Err(JumpError::Missing(bastion.id))
        );
        assert_eq!(
            index.route(mine, &web.effective(&[])),
            Err(JumpError::Missing(bastion.id))
        );
    }

    #[test]
    fn two_files_with_one_id_in_the_own_source_are_ambiguous() {
        let source = SourceId::generate();
        let bastion = connection("bastion", None);
        let twin = Connection {
            id: bastion.id,
            ..connection("bastion copied by hand", None)
        };
        let index = index_of([(source, &bastion), (source, &twin)]);
        assert_eq!(
            index.resolve(source, bastion.id),
            Err(JumpError::Ambiguous(bastion.id))
        );
    }

    #[test]
    fn a_route_crosses_sources_hop_by_hop() {
        let (mine, team) = (SourceId::generate(), SourceId::generate());
        let outer = connection("outer", None);
        // The team's source has its own connection with the outer one's id.
        let team_outer = Connection {
            id: outer.id,
            ..connection("team outer", None)
        };
        let inner = connection("inner", Some(outer.id));
        let target = connection("target", Some(inner.id));
        let index = index_of([
            (mine, &outer),
            (mine, &target),
            (team, &team_outer),
            (team, &inner),
        ]);
        // The hop's jump host is looked up from the hop's source, not from the target's.
        let route: Vec<_> = index
            .route(mine, &target.effective(&[]))
            .unwrap()
            .into_iter()
            .map(|hop| (hop.at, hop.connection.saved().name.as_str()))
            .collect();
        assert_eq!(
            route,
            [
                (at(team, &team_outer), "team outer"),
                (at(team, &inner), "inner")
            ]
        );
        assert_eq!(index.route(mine, &outer.effective(&[])), Ok(Vec::new()));
        // Only the next hop's dependents are listed.
        assert_eq!(index.dependents(at(team, &team_outer)), [at(team, &inner)]);
        assert!(index.dependents(at(mine, &outer)).is_empty());
    }

    #[test]
    fn a_route_refuses_cycles_other_protocols_and_long_chains() {
        let source = SourceId::generate();
        let mut a = connection("a", None);
        let b = connection("b", Some(a.id));
        a.jump = OrFolder::some(b.id);
        let target = connection("target", Some(a.id));
        let index = index_of([(source, &a), (source, &b), (source, &target)]);
        assert_eq!(
            index.route(source, &target.effective(&[])),
            Err(JumpError::Cycle(a.id))
        );
        assert_eq!(
            index.route(source, &a.effective(&[])),
            Err(JumpError::Cycle(a.id))
        );
        // A new connection, not in the index, that names itself.
        let mut new = connection("new", None);
        new.jump = OrFolder::some(new.id);
        assert_eq!(
            index.route(source, &new.effective(&[])),
            Err(JumpError::Cycle(new.id))
        );

        let mut desk = connection("desk", None);
        desk.settings = Protocol::Rdp.default_settings();
        let through = connection("through", Some(desk.id));
        let index = index_of([(source, &desk), (source, &through)]);
        assert_eq!(
            index.route(source, &through.effective(&[])),
            Err(JumpError::NotSsh(desk.id))
        );

        let mut chain = vec![connection("0", None)];
        for n in 1..=MAX_JUMP_HOPS + 1 {
            let previous = chain.last().map(|c| c.id);
            chain.push(connection(&n.to_string(), previous));
        }
        let index = index_of(chain.iter().map(|c| (source, c)));
        assert_eq!(
            index
                .route(source, &chain[MAX_JUMP_HOPS].effective(&[]))
                .map(|route| route.len()),
            Ok(MAX_JUMP_HOPS)
        );
        assert_eq!(
            index.route(source, &chain[MAX_JUMP_HOPS + 1].effective(&[])),
            Err(JumpError::TooManyHops)
        );
    }

    /// One source with connections it did not load.
    fn held<'a>(
        connections: &[&'a Connection],
        ids: &[ConnectionId],
        unknown: bool,
    ) -> SourceConnections<'a> {
        SourceConnections {
            connections: connections.iter().map(|c| c.effective(&[])).collect(),
            not_loaded: NotLoaded {
                ids: ids.iter().copied().collect(),
                unknown,
            },
        }
    }

    #[test]
    fn a_jump_host_that_is_there_and_not_loaded_is_never_replaced() {
        let [mine, team, other] = [(); 3].map(|()| SourceId::generate());
        let bastion = connection("bastion", None);
        let web = connection("web", Some(bastion.id));
        let resolve = |sources: Vec<(SourceId, SourceConnections<'_>)>| {
            let index = ConnectionIndex::new(sources);
            assert_eq!(
                index.route(mine, &web.effective(&[])).map(|_| ()),
                index.resolve(mine, bastion.id).map(|_| ()),
            );
            index.resolve(mine, bastion.id).map(|hop| hop.at.source)
        };
        let team_has = |ids: &[ConnectionId], unknown| (team, held(&[&bastion], ids, unknown));
        // The own source has the file and could not use it: another source's is not taken.
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web], &[bastion.id], false)),
                team_has(&[], false)
            ]),
            Err(JumpError::NotLoaded(bastion.id))
        );
        // Nor while it has files whose ids nobody knows.
        assert_eq!(
            resolve(vec![(mine, held(&[&web], &[], true)), team_has(&[], false)]),
            Err(JumpError::NotAllRead(bastion.id))
        );
        // Another id that was not loaded says nothing about this one.
        let unrelated = ConnectionId::generate();
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web], &[unrelated], false)),
                team_has(&[], false)
            ]),
            Ok(team)
        );
        // What the own source did load is the jump host, whatever else it did not.
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web, &bastion], &[bastion.id], true)),
                team_has(&[], false)
            ]),
            Ok(mine)
        );
        // Another source's unread files matter only when they are known to have the id.
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web], &[], false)),
                team_has(&[bastion.id], true)
            ]),
            Ok(team),
            "one of two files with the id is loaded: the one that held it"
        );
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web], &[], false)),
                (team, held(&[], &[bastion.id], false)),
            ]),
            Err(JumpError::NotLoaded(bastion.id))
        );
        assert_eq!(
            resolve(vec![
                (mine, held(&[&web], &[], false)),
                team_has(&[], false),
                (other, held(&[], &[bastion.id], false)),
            ]),
            Err(JumpError::Ambiguous(bastion.id))
        );
    }

    #[test]
    fn a_folder_s_jump_host_is_a_jump_host() {
        let (mine, team) = (SourceId::generate(), SourceId::generate());
        let bastion = connection("bastion", None);
        let web = connection("web", None);
        let desk = connection("desk", None);
        let production = Folder {
            defaults: FolderDefaults {
                jump: OrFolder::some(bastion.id),
                ..FolderDefaults::default()
            },
            ..Folder::new(Name::new("Production").unwrap())
        };
        let above = [FolderAbove::Read(&production)];
        let source: SourceConnections<'_> = [
            bastion.effective(&above),
            web.effective(&above),
            desk.effective(&[]),
        ]
        .into_iter()
        .collect();
        let index = ConnectionIndex::new([(team, source)]);
        let route = index.route(team, &web.effective(&above)).unwrap();
        assert_eq!(route.len(), 1);
        assert_eq!(route[0].at, at(team, &bastion));
        assert_eq!(index.dependents(at(team, &bastion)), [at(team, &web)]);
        assert_eq!(
            index.route(team, &bastion.effective(&above)),
            Ok(Vec::new())
        );
        // Looked up from the folder's source, as a connection's own.
        assert_eq!(
            index
                .route(mine, &web.effective(&above))
                .map(|r| r[0].at.source),
            Ok(team)
        );
        // A folder that could not be read: no way at all, never the direct one.
        assert_eq!(
            index.route(team, &web.effective(&[FolderAbove::NotRead])),
            Err(JumpError::FolderNotRead(web.id))
        );
    }

    #[test]
    fn a_hop_s_folder_that_could_not_be_read_stops_the_route() {
        let source = SourceId::generate();
        let bastion = connection("bastion", None);
        let web = connection("web", Some(bastion.id));
        let held: SourceConnections<'_> = [bastion.effective(&[FolderAbove::NotRead])]
            .into_iter()
            .collect();
        let index = ConnectionIndex::new([(source, held)]);
        assert_eq!(
            index.route(source, &web.effective(&[])),
            Err(JumpError::FolderNotRead(bastion.id))
        );
    }

    fn ids(n: usize) -> Vec<ConnectionId> {
        (0..n).map(|_| ConnectionId::generate()).collect()
    }

    fn table(
        links: &[(ConnectionId, Protocol, Option<ConnectionId>)],
    ) -> HashMap<ConnectionId, JumpHop> {
        links
            .iter()
            .map(|&(id, protocol, jump)| (id, JumpHop { protocol, jump }))
            .collect()
    }

    #[test]
    fn chains_list_the_outermost_hop_first() {
        let [target, inner, outer] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[
            (inner, Protocol::Ssh, Some(outer)),
            (outer, Protocol::Ssh, None),
        ]);
        assert_eq!(
            jump_chain(target, Some(inner), |id| hops.get(&id).copied()),
            Ok(vec![outer, inner])
        );
        assert_eq!(
            jump_chain(target, None, |id| hops.get(&id).copied()),
            Ok(vec![])
        );
    }

    #[test]
    fn cycles_are_found_including_back_to_the_target() {
        let [target, a, b] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[(a, Protocol::Ssh, Some(b)), (b, Protocol::Ssh, Some(a))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Cycle(a))
        );
        let hops = table(&[(a, Protocol::Ssh, Some(target))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Cycle(target))
        );
        assert_eq!(
            jump_chain(target, Some(target), |_| None),
            Err(JumpError::Cycle(target))
        );
    }

    #[test]
    fn missing_and_non_ssh_hops_are_refused() {
        let [target, a, b] = ids(3)[..] else {
            unreachable!()
        };
        let hops = table(&[(a, Protocol::Ssh, Some(b))]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::Missing(b))
        );
        let hops = table(&[(a, Protocol::Rdp, None)]);
        assert_eq!(
            jump_chain(target, Some(a), |id| hops.get(&id).copied()),
            Err(JumpError::NotSsh(a))
        );
    }

    #[test]
    fn long_chains_are_refused() {
        let chain = ids(MAX_JUMP_HOPS + 2);
        let target = chain[0];
        let build = |len: usize| {
            let mut links = Vec::new();
            for i in 1..=len {
                let next = if i < len { Some(chain[i + 1]) } else { None };
                links.push((chain[i], Protocol::Ssh, next));
            }
            table(&links)
        };
        let hops = build(MAX_JUMP_HOPS);
        assert_eq!(
            jump_chain(target, Some(chain[1]), |id| hops.get(&id).copied()).map(|c| c.len()),
            Ok(MAX_JUMP_HOPS)
        );
        let hops = build(MAX_JUMP_HOPS + 1);
        assert_eq!(
            jump_chain(target, Some(chain[1]), |id| hops.get(&id).copied()),
            Err(JumpError::TooManyHops)
        );
    }
}
