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
//! Nothing is guessed, neither by name nor by order. A copied source keeps going through its own
//! bastions, a shared source can go through a bastion each user keeps in a source of their own, and
//! since the source and the id found are in the digest of the connection's powers
//! ([`crate::Powers`]), a jump host that starts to mean another connection (somebody adds one with
//! its id to a shared source) is asked about again.

use std::collections::{HashMap, HashSet};

use crate::connection::{Connection, Protocol};
use crate::id::{ConnectionId, SourceId};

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
    /// The connection.
    pub connection: &'a Connection,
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
    entries: Vec<(ConnectionRef, &'a Connection)>,
    /// Positions in `entries`.
    by_id: HashMap<ConnectionId, Vec<usize>>,
}

impl<'a> ConnectionIndex<'a> {
    /// The index of `connections`, each with the source it is in.
    pub fn new(connections: impl IntoIterator<Item = (SourceId, &'a Connection)>) -> Self {
        let mut index = Self::default();
        for (source, connection) in connections {
            let at = ConnectionRef {
                source,
                id: connection.id,
            };
            let position = index.entries.len();
            index.entries.push((at, connection));
            index.by_id.entry(at.id).or_default().push(position);
        }
        index
    }

    /// The connections with `id`, in every source.
    fn holders(&self, id: ConnectionId) -> impl Iterator<Item = RouteHop<'a>> {
        self.by_id
            .get(&id)
            .into_iter()
            .flatten()
            .filter_map(|&position| self.entries.get(position))
            .map(|&(at, connection)| RouteHop { at, connection })
    }

    /// The connection `jump` means in a connection of `source` (the module's rule). An error is
    /// [`JumpError::Missing`] or [`JumpError::Ambiguous`]: what the tree marks as "no jump host".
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
        if own.is_empty() {
            only(others.into_iter())
        } else {
            only(own.into_iter())
        }
    }

    /// The jump hosts `connection` of `source` goes through, outermost first, as
    /// [`jump_chain`] lists them; each hop's own jump host is looked up from the hop's source.
    /// `connection` is passed apart from the index, so the editor can check a value before it is
    /// saved.
    pub fn route(
        &self,
        source: SourceId,
        connection: &Connection,
    ) -> Result<Vec<RouteHop<'a>>, JumpError> {
        let mut seen = HashSet::from([ConnectionRef {
            source,
            id: connection.id,
        }]);
        let mut route: Vec<RouteHop<'a>> = Vec::new();
        let mut next = connection.jump.map(|jump| (source, jump));
        while let Some((from, jump)) = next {
            // Named by itself: also when it is new and not in the index yet.
            if from == source && jump == connection.id {
                return Err(JumpError::Cycle(jump));
            }
            let hop = self.resolve(from, jump)?;
            if !seen.insert(hop.at) {
                return Err(JumpError::Cycle(jump));
            }
            if route.len() == MAX_JUMP_HOPS {
                return Err(JumpError::TooManyHops);
            }
            if hop.connection.protocol() != Protocol::Ssh {
                return Err(JumpError::NotSsh(jump));
            }
            route.push(hop);
            next = hop.connection.jump.map(|jump| (hop.at.source, jump));
        }
        route.reverse();
        Ok(route)
    }

    /// The connections that use `of` as their own jump host, in the order the index was given
    /// them: whom a move, a deletion or an edit of it concerns. A connection that goes through
    /// it only further out is not listed; its own jump host is.
    #[must_use]
    pub fn dependents(&self, of: ConnectionRef) -> Vec<ConnectionRef> {
        self.entries
            .iter()
            .filter(|(at, connection)| {
                connection.jump == Some(of.id)
                    && self.resolve(at.source, of.id).is_ok_and(|hop| hop.at == of)
            })
            .map(|(at, _)| *at)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Host;
    use crate::text::Name;

    fn connection(name: &str, jump: Option<ConnectionId>) -> Connection {
        Connection {
            jump,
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
        let index = ConnectionIndex::new([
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
        let index = ConnectionIndex::new([(team, &bastion), (mine, &web)]);
        assert_eq!(
            index.resolve(mine, bastion.id).map(|hop| hop.at),
            Ok(at(team, &bastion))
        );
        assert_eq!(index.dependents(at(team, &bastion)), [at(mine, &web)]);
        // And none: not found, never another one of the same name.
        let other = connection("bastion", None);
        let index = ConnectionIndex::new([(team, &other), (mine, &web)]);
        assert_eq!(
            index.resolve(mine, bastion.id),
            Err(JumpError::Missing(bastion.id))
        );
        assert_eq!(index.route(mine, &web), Err(JumpError::Missing(bastion.id)));
    }

    #[test]
    fn two_files_with_one_id_in_the_own_source_are_ambiguous() {
        let source = SourceId::generate();
        let bastion = connection("bastion", None);
        let twin = Connection {
            id: bastion.id,
            ..connection("bastion copied by hand", None)
        };
        let index = ConnectionIndex::new([(source, &bastion), (source, &twin)]);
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
        let index = ConnectionIndex::new([
            (mine, &outer),
            (mine, &target),
            (team, &team_outer),
            (team, &inner),
        ]);
        // The hop's jump host is looked up from the hop's source, not from the target's.
        let route: Vec<_> = index
            .route(mine, &target)
            .unwrap()
            .into_iter()
            .map(|hop| (hop.at, hop.connection.name.as_str()))
            .collect();
        assert_eq!(
            route,
            [
                (at(team, &team_outer), "team outer"),
                (at(team, &inner), "inner")
            ]
        );
        assert_eq!(index.route(mine, &outer), Ok(Vec::new()));
        // Only the next hop's dependents are listed.
        assert_eq!(index.dependents(at(team, &team_outer)), [at(team, &inner)]);
        assert!(index.dependents(at(mine, &outer)).is_empty());
    }

    #[test]
    fn a_route_refuses_cycles_other_protocols_and_long_chains() {
        let source = SourceId::generate();
        let mut a = connection("a", None);
        let b = connection("b", Some(a.id));
        a.jump = Some(b.id);
        let target = connection("target", Some(a.id));
        let index = ConnectionIndex::new([(source, &a), (source, &b), (source, &target)]);
        assert_eq!(index.route(source, &target), Err(JumpError::Cycle(a.id)));
        assert_eq!(index.route(source, &a), Err(JumpError::Cycle(a.id)));
        // A new connection, not in the index, that names itself.
        let mut new = connection("new", None);
        new.jump = Some(new.id);
        assert_eq!(index.route(source, &new), Err(JumpError::Cycle(new.id)));

        let mut desk = connection("desk", None);
        desk.settings = Protocol::Rdp.default_settings();
        let through = connection("through", Some(desk.id));
        let index = ConnectionIndex::new([(source, &desk), (source, &through)]);
        assert_eq!(
            index.route(source, &through),
            Err(JumpError::NotSsh(desk.id))
        );

        let mut chain = vec![connection("0", None)];
        for n in 1..=MAX_JUMP_HOPS + 1 {
            let previous = chain.last().map(|c| c.id);
            chain.push(connection(&n.to_string(), previous));
        }
        let index = ConnectionIndex::new(chain.iter().map(|c| (source, c)));
        assert_eq!(
            index
                .route(source, &chain[MAX_JUMP_HOPS])
                .map(|route| route.len()),
            Ok(MAX_JUMP_HOPS)
        );
        assert_eq!(
            index.route(source, &chain[MAX_JUMP_HOPS + 1]),
            Err(JumpError::TooManyHops)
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
