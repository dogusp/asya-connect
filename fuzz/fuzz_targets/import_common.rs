//! What every import target does with what a reader gave: everything the import screens and the
//! core do with an import, in their order, after each of which it must hold together
//! ([`Import::check`]). Not a target of its own.

use std::collections::HashSet;

use asya_connect_import::fuzzing::{
    Connection, ConnectionIndex, CredentialName, SourceConnections, SourceId,
};
use asya_connect_import::{Import, NameSet, SecretKind};

/// Uses an import as Asya Connect does. `read` reads the same input again: an import cannot be
/// copied, as it may hold secrets. `choice` decides which connections are ticked.
pub fn settle(read: impl Fn() -> Option<Import>, choice: u64) {
    let Some(mut import) = read() else {
        return;
    };
    assert_eq!(import.check(), Ok(()));
    let _ = import.not_carried();
    let asked = import
        .connections
        .iter()
        .filter(|c| !c.approvals().is_empty());
    let _ = asked.count();

    // Imported as a whole into a source that has nothing of it, then once more: all of it is
    // there already.
    import.place_into(&NameSet::from_names(["web", "Prod", "db (2)"]));
    assert_eq!(import.check(), Ok(()));
    let name = CredentialName::new("mine").unwrap();
    for at in 0..import.secrets.len() {
        let assigned = import.assign_credential(at, &name);
        let password = matches!(import.secrets[at].kind, SecretKind::Password { .. });
        assert_eq!(assigned.is_ok(), password);
    }
    assert_eq!(import.check(), Ok(()));
    let source = SourceId::generate();
    let existing: Vec<Connection> = import
        .connections
        .into_iter()
        .map(|c| c.connection)
        .collect();
    if let Some(mut again) = read() {
        let count = again.connections.len();
        let held: SourceConnections<'_> = existing.iter().map(|c| c.effective(&[])).collect();
        let known = ConnectionIndex::new([(source, held)]);
        let present = again.skip_present(source, &[], &known);
        assert_eq!(present, count);
        assert!(again.connections.is_empty() && again.secrets.is_empty());
    }

    // With only a part of it there, the rest still has every jump host.
    if let Some(mut part) = read() {
        let some: Vec<&Connection> = existing.iter().step_by(2).collect();
        let held: SourceConnections<'_> = some.iter().map(|c| c.effective(&[])).collect();
        part.skip_present(source, &[], &ConnectionIndex::new([(source, held)]));
        let known: HashSet<_> = some.iter().map(|c| c.id).collect();
        assert_eq!(part.check_with(|id| known.contains(&id)), Ok(()));
    }

    // Only the ticked ones, with the jump hosts they need.
    if let Some(mut part) = read() {
        let ticked: HashSet<usize> = (0..part.connections.len())
            .filter(|at| choice >> (at % 64) & 1 == 1)
            .collect();
        let along = part.take_only(&ticked);
        assert_eq!(part.connections.len(), ticked.len() + along);
        assert_eq!(part.check(), Ok(()));
    }
}

/// A choice made from the input itself.
pub fn choice(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}
