//! What the user allowed on this computer, and the one list of it: approvals of powers with what they
//! were given for, credentials for a server, VNC servers without encryption, what is allowed for
//! everything. Beside it what was told or asked once, and the SSH agent's key a server took last,
//! which allow nothing.
//!
//! Whatever takes a permission away is on the disk before the call returns.

use std::time::SystemTime;

use asya_connect_model::{
    AllowedBySaving, CredentialName, Host, LimitsDigest, Port, Powers, PowersDigest,
    UsedCredential, VaultAddress, VaultCertificate, VaultMount, VaultNamespace, VaultRole,
    VaultSigner, WasApproved, canonical_host, looks_like_secret,
};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::error::StateError;
use crate::schema::MAX_POWERS_BYTES;
use crate::store::{
    Durability, OnConflict, Store, connection_bytes, delete_credential, insert_credential,
    key_from, millis, port_from, sent_from, source_bytes, time,
};
use crate::values::{
    Allowance, AllowedItem, Approval, ConnectionKey, CredentialUse, Once, UnencryptedServer,
};

/// The most sets of certificate limits remembered; the oldest go first, and are told again.
pub const MAX_LIMITS_SEEN: u32 = 500;
/// The most servers whose agent key is remembered; the longest unused go first.
pub const MAX_AGENT_SUCCESSES: u32 = 1000;

impl Store {
    // Approvals of powers.

    /// Records the user's approval of a connection's powers, replacing an approval of other powers.
    /// Waits for the disk: replacing an approval withdraws the old one, which a power cut must not
    /// bring back.
    ///
    /// What they are is kept too, to show later what changed ([`Approval::what`]), unless it is longer
    /// than 32 KiB or the proxy command looks like it holds a password, which is not written down a
    /// second time. The approval holds all the same.
    pub fn approve(
        &self,
        key: ConnectionKey,
        powers: &Powers,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write_on_disk(|tx| approve(tx, key, powers, at))
    }

    /// [`Store::approve`] for several connections, all or none: what typing a folder's defaults
    /// allowed (`Source::by_typed_folder`).
    pub fn approve_all(
        &self,
        approved: &[(ConnectionKey, Powers)],
        at: SystemTime,
    ) -> Result<(), StateError> {
        if approved.is_empty() {
            return Ok(());
        }
        self.write_on_disk(|tx| {
            approved
                .iter()
                .try_for_each(|(key, powers)| approve(tx, *key, powers, at))
        })
    }

    /// Keeps what saving the connection `key` in our own editor allowed, all or nothing. Called after
    /// the save: a crash between the two leaves a connection that asks.
    pub fn keep_allowed(
        &self,
        key: ConnectionKey,
        allowed: &AllowedBySaving,
        at: SystemTime,
    ) -> Result<(), StateError> {
        let durability = match (&allowed.powers, allowed.credentials.as_slice()) {
            (None, []) => return Ok(()),
            (None, _) => Durability::Committed,
            (Some(_), _) => Durability::OnDisk,
        };
        self.write_with(durability, |tx| {
            if let Some(powers) = &allowed.powers {
                approve(tx, key, powers, at)?;
            }
            for sent in &allowed.credentials {
                insert_credential(tx, sent, at, OnConflict::Replace)?;
            }
            Ok(())
        })
    }

    /// Whether the user approved exactly these powers for this connection. An approval of any
    /// other digest, or for the same id in another source, does not count.
    pub fn is_approved(
        &self,
        key: ConnectionKey,
        digest: &PowersDigest,
    ) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM approvals WHERE source = ?1 AND connection = ?2 AND digest = ?3",
                    params![
                        source_bytes(key.source),
                        connection_bytes(key.connection),
                        digest.as_bytes().as_slice()
                    ],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// The connection's approval, whatever powers it was for: the editor's card compares its
    /// digest with the connection's own ([`Approval::digest`]).
    pub fn approval(&self, key: ConnectionKey) -> Result<Option<Approval>, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT digest, approved_ms, powers
                     FROM approvals LEFT JOIN approved_powers USING (source, connection)
                     WHERE source = ?1 AND connection = ?2",
                    params![source_bytes(key.source), connection_bytes(key.connection)],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            Ok(
                found
                    .and_then(|(digest, approved, powers)| approval_from(digest, approved, powers)),
            )
        })
    }

    /// Withdraws the connection's approval (DESIGN, the approval card's Withdraw). Returns
    /// whether there was one.
    pub fn withdraw(&self, key: ConnectionKey) -> Result<bool, StateError> {
        self.write_on_disk(|tx| Ok(withdraw(tx, key)?))
    }

    // VNC servers without encryption.

    /// Records that the user connects to this VNC server although nothing is encrypted. It is asked
    /// about a server that is reached directly; a jump host encrypts the way to it.
    pub fn allow_unencrypted(
        &self,
        host: &Host,
        port: Port,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write(|tx| {
            insert_unencrypted(tx, host, port, at, OnConflict::Replace)?;
            Ok(())
        })
    }

    /// Whether the user allowed this VNC server without encryption.
    pub fn is_unencrypted_allowed(&self, host: &Host, port: Port) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM unencrypted_servers WHERE host = ?1 AND port = ?2",
                    params![canonical_host(host), port.get()],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Withdraws [`Store::allow_unencrypted`]. Returns whether it was allowed.
    pub fn withdraw_unencrypted(&self, host: &Host, port: Port) -> Result<bool, StateError> {
        self.write_on_disk(|tx| Ok(withdraw_unencrypted(tx, host, port)?))
    }

    // What is allowed for everything.

    /// When the user allowed it; `None` when they did not.
    pub fn allowance(&self, what: Allowance) -> Result<Option<SystemTime>, StateError> {
        self.read(|tx| {
            let allowed: Option<i64> = tx
                .query_row(
                    "SELECT allowed_ms FROM allowances WHERE name = ?1",
                    [what.name()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(allowed.map(time))
        })
    }

    /// Records that the user allowed it.
    pub fn allow(&self, what: Allowance, at: SystemTime) -> Result<(), StateError> {
        self.write(|tx| {
            insert_allowance(tx, what, at, OnConflict::Replace)?;
            Ok(())
        })
    }

    /// Withdraws it. Returns whether it was allowed.
    pub fn disallow(&self, what: Allowance) -> Result<bool, StateError> {
        self.write_on_disk(|tx| Ok(delete_allowance(tx, what)?))
    }

    // The list of it all.

    /// Everything that is allowed on this computer, as it is at one moment: connections, then
    /// credentials by name and certificates by role, then VNC servers, then what is allowed for
    /// everything. Keys of known servers and pinned certificates are not here (`crates/hostkeys`).
    pub fn allowed(&self) -> Result<Vec<AllowedItem>, StateError> {
        self.read(|tx| {
            let mut all = Vec::new();
            list_approvals(tx, &mut all)?;
            list_credentials(tx, &mut all)?;
            list_certificates(tx, &mut all)?;
            list_unencrypted(tx, &mut all)?;
            for what in Allowance::ALL {
                let allowed: Option<i64> = tx
                    .query_row(
                        "SELECT allowed_ms FROM allowances WHERE name = ?1",
                        [what.name()],
                        |row| row.get(0),
                    )
                    .optional()?;
                all.extend(allowed.map(|allowed| AllowedItem::General {
                    what: *what,
                    allowed: time(allowed),
                }));
            }
            Ok(all)
        })
    }

    /// Withdraws these, all or none. What was not allowed any more is passed over. An approval of a
    /// connection is withdrawn whatever it is for by now.
    pub fn withdraw_all(&self, items: &[AllowedItem]) -> Result<(), StateError> {
        self.write_on_disk(|tx| {
            for item in items {
                match item {
                    AllowedItem::Connection { key, .. } => withdraw(tx, *key)?,
                    AllowedItem::Credential(used) => delete_credential(tx, &used.sent)?,
                    AllowedItem::Unencrypted(server) => {
                        withdraw_unencrypted(tx, &server.host, server.port)?
                    }
                    AllowedItem::General { what, .. } => delete_allowance(tx, *what)?,
                };
            }
            Ok(())
        })
    }

    /// Allows these again as they were, with their own times, all or none: the Undo of
    /// [`Store::withdraw_all`] and of the single withdrawals. What was allowed anew meanwhile stays as
    /// it is.
    pub fn allow_again(&self, items: &[AllowedItem]) -> Result<(), StateError> {
        self.write(|tx| {
            for item in items {
                match item {
                    AllowedItem::Connection { key, approval } => {
                        let what = approval.what.as_ref().map(WasApproved::to_bytes);
                        let digest = &approval.digest;
                        let (at, keep) = (approval.approved, OnConflict::Keep);
                        insert_approval(tx, *key, digest, what.as_deref(), at, keep)?
                    }
                    AllowedItem::Credential(used) => {
                        insert_credential(tx, &used.sent, used.allowed, OnConflict::Keep)?
                    }
                    AllowedItem::Unencrypted(UnencryptedServer {
                        host,
                        port,
                        allowed,
                    }) => insert_unencrypted(tx, host, *port, *allowed, OnConflict::Keep)?,
                    AllowedItem::General { what, allowed } => {
                        insert_allowance(tx, *what, *allowed, OnConflict::Keep)?
                    }
                };
            }
            Ok(())
        })
    }

    // Told and asked once. These allow nothing.

    /// Whether the user was told of these limits of a certificate.
    pub fn were_limits_seen(&self, limits: &LimitsDigest) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM limits_seen WHERE digest = ?1",
                    [limits.as_bytes().as_slice()],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Records that the user was told of these limits; keeps the newest [`MAX_LIMITS_SEEN`].
    pub fn limits_seen(&self, limits: &LimitsDigest, at: SystemTime) -> Result<(), StateError> {
        self.write(|tx| {
            let digest = limits.as_bytes().as_slice();
            tx.execute(
                "INSERT OR REPLACE INTO limits_seen (digest, seen_ms) VALUES (?1, ?2)",
                params![digest, millis(at)],
            )?;
            // This one stays even when the clock went back.
            tx.execute(
                "DELETE FROM limits_seen WHERE digest <> ?1 AND digest NOT IN
                 (SELECT digest FROM limits_seen WHERE digest <> ?1
                  ORDER BY seen_ms DESC, digest LIMIT ?2)",
                params![digest, MAX_LIMITS_SEEN - 1],
            )?;
            Ok(())
        })
    }

    /// Whether this was not asked or said yet.
    pub fn is_first_time(&self, once: Once) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM asked_once WHERE name = ?1",
                    [once.name()],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_none())
        })
    }

    /// Records that it was; the first time stays.
    pub fn asked(&self, once: Once, at: SystemTime) -> Result<(), StateError> {
        self.write(|tx| {
            tx.execute(
                "INSERT OR IGNORE INTO asked_once (name, asked_ms) VALUES (?1, ?2)",
                params![once.name(), millis(at)],
            )?;
            Ok(())
        })
    }

    // The key of the SSH agent a server took.

    /// The SHA-256 fingerprint of the key of the user's SSH agent that this server took last, to offer
    /// that one first: a server counts the keys it is offered and hangs up after a few (docs/SSH.md
    /// 5.3). It is a hint for the order and says nothing about the server.
    pub fn agent_key_that_worked(
        &self,
        host: &Host,
        port: Port,
    ) -> Result<Option<[u8; 32]>, StateError> {
        self.read(|tx| {
            let found: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT fingerprint FROM agent_successes WHERE host = ?1 AND port = ?2",
                    params![canonical_host(host), port.get()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(found.and_then(|bytes| bytes.try_into().ok()))
        })
    }

    /// Records that this server took the key with this fingerprint, in place of the one before; keeps
    /// the [`MAX_AGENT_SUCCESSES`] servers used last.
    pub fn agent_key_worked(
        &self,
        host: &Host,
        port: Port,
        fingerprint: &[u8; 32],
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write(|tx| {
            let host = canonical_host(host);
            tx.execute(
                "INSERT OR REPLACE INTO agent_successes (host, port, fingerprint, used_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![host, port.get(), fingerprint.as_slice(), millis(at)],
            )?;
            // This one stays even when the clock went back.
            tx.execute(
                "DELETE FROM agent_successes WHERE (host, port) <> (?1, ?2) AND (host, port) NOT IN
                 (SELECT host, port FROM agent_successes WHERE (host, port) <> (?1, ?2)
                  ORDER BY used_ms DESC, host, port LIMIT ?3)",
                params![host, port.get(), MAX_AGENT_SUCCESSES - 1],
            )?;
            Ok(())
        })
    }
}

/// What is kept of powers beside their digest, if anything is ([`Store::approve`]).
fn encoding(powers: &Powers) -> Option<Vec<u8>> {
    let command = powers.proxy_command.as_ref();
    if command.is_some_and(|command| looks_like_secret(command.as_str())) {
        return None;
    }
    let bytes = powers.to_bytes();
    (bytes.len() <= MAX_POWERS_BYTES).then_some(bytes)
}

fn approve(
    tx: &Transaction<'_>,
    key: ConnectionKey,
    powers: &Powers,
    at: SystemTime,
) -> Result<(), StateError> {
    let what = encoding(powers);
    let digest = powers.digest();
    insert_approval(tx, key, &digest, what.as_deref(), at, OnConflict::Replace)?;
    Ok(())
}

fn insert_approval(
    tx: &Transaction<'_>,
    key: ConnectionKey,
    digest: &PowersDigest,
    what: Option<&[u8]>,
    at: SystemTime,
    conflict: OnConflict,
) -> rusqlite::Result<bool> {
    let (source, connection) = (source_bytes(key.source), connection_bytes(key.connection));
    if conflict == OnConflict::Replace {
        // With what it was for.
        withdraw(tx, key)?;
    }
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO approvals (source, connection, digest, approved_ms)
         VALUES (?1, ?2, ?3, ?4)",
        params![source, connection, digest.as_bytes().as_slice(), millis(at)],
    )?;
    if let (1.., Some(what)) = (inserted, what) {
        tx.execute(
            "INSERT INTO approved_powers (source, connection, powers) VALUES (?1, ?2, ?3)",
            params![source, connection, what],
        )?;
    }
    Ok(inserted > 0)
}

/// Takes an approval away; what it was for goes with it (`ON DELETE CASCADE`).
fn withdraw(tx: &Transaction<'_>, key: ConnectionKey) -> rusqlite::Result<bool> {
    let removed = tx.execute(
        "DELETE FROM approvals WHERE source = ?1 AND connection = ?2",
        params![source_bytes(key.source), connection_bytes(key.connection)],
    )?;
    Ok(removed > 0)
}

/// An approval as it was kept. What it was for counts only when it has the digest: otherwise somebody
/// else wrote it.
fn approval_from(digest: Vec<u8>, approved: i64, powers: Option<Vec<u8>>) -> Option<Approval> {
    let digest = PowersDigest::from_bytes(digest.try_into().ok()?);
    let what = powers.and_then(|bytes| WasApproved::from_bytes(&bytes));
    Some(Approval {
        digest,
        what: what.filter(|what| what.digest() == digest),
        approved: time(approved),
    })
}

fn insert_unencrypted(
    tx: &Transaction<'_>,
    host: &Host,
    port: Port,
    at: SystemTime,
    conflict: OnConflict,
) -> rusqlite::Result<bool> {
    let sql = format!(
        "{} INTO unencrypted_servers (host, port, allowed_ms) VALUES (?1, ?2, ?3)",
        conflict.sql()
    );
    let values = params![canonical_host(host), port.get(), millis(at)];
    Ok(tx.execute(&sql, values)? > 0)
}

fn withdraw_unencrypted(tx: &Transaction<'_>, host: &Host, port: Port) -> rusqlite::Result<bool> {
    let removed = tx.execute(
        "DELETE FROM unencrypted_servers WHERE host = ?1 AND port = ?2",
        params![canonical_host(host), port.get()],
    )?;
    Ok(removed > 0)
}

fn insert_allowance(
    tx: &Transaction<'_>,
    what: Allowance,
    at: SystemTime,
    conflict: OnConflict,
) -> rusqlite::Result<bool> {
    let sql = format!(
        "{} INTO allowances (name, allowed_ms) VALUES (?1, ?2)",
        conflict.sql()
    );
    Ok(tx.execute(&sql, params![what.name(), millis(at)])? > 0)
}

fn delete_allowance(tx: &Transaction<'_>, what: Allowance) -> rusqlite::Result<bool> {
    Ok(tx.execute("DELETE FROM allowances WHERE name = ?1", [what.name()])? > 0)
}

fn list_approvals(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT source, connection, digest, approved_ms, powers
         FROM approvals LEFT JOIN approved_powers USING (source, connection)
         ORDER BY source, connection",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let (source, connection): (Vec<u8>, Vec<u8>) = (row.get(0)?, row.get(1)?);
        let approval = approval_from(row.get(2)?, row.get(3)?, row.get(4)?);
        if let (Some(key), Some(approval)) = (key_from(&source, &connection), approval) {
            all.push(AllowedItem::Connection { key, approval });
        }
    }
    Ok(())
}

fn list_credentials(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT service, host, port, allowed_ms, credential_name FROM credential_targets
         ORDER BY credential_name, host, service, port",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name = CredentialName::new(row.get::<_, String>(4)?).ok();
        all.extend(credential_use(row, name.map(UsedCredential::Named))?);
    }
    Ok(())
}

fn list_certificates(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT service, host, port, allowed_ms, server, namespace, mount, role
         FROM certificate_targets
         ORDER BY role, server, namespace, mount, host, service, port",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let text = |at: usize| row.get::<_, String>(at);
        let used = certificate(text(4)?, text(5)?, text(6)?, text(7)?);
        all.extend(credential_use(row, used)?);
    }
    Ok(())
}

/// A certificate role as it was kept.
fn certificate(
    server: String,
    namespace: String,
    mount: String,
    role: String,
) -> Option<UsedCredential> {
    let namespace = match namespace.as_str() {
        "" => None,
        _ => Some(VaultNamespace::new(namespace).ok()?),
    };
    Some(UsedCredential::Certificate(VaultCertificate {
        signer: VaultSigner {
            server: VaultAddress::new(server).ok()?,
            namespace,
            mount: VaultMount::new(mount).ok()?,
        },
        role: VaultRole::new(role).ok()?,
    }))
}

/// One row of what was allowed for a server: its first four columns are the service, host, port and
/// time.
fn credential_use(
    row: &rusqlite::Row<'_>,
    used: Option<UsedCredential>,
) -> rusqlite::Result<Option<AllowedItem>> {
    let (service, host): (String, String) = (row.get(0)?, row.get(1)?);
    let (port, allowed): (i64, i64) = (row.get(2)?, row.get(3)?);
    let sent = used.and_then(|used| sent_from(used, &service, &host, port));
    Ok(sent.map(|sent| {
        AllowedItem::Credential(CredentialUse {
            sent,
            allowed: time(allowed),
        })
    }))
}

fn list_unencrypted(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement =
        tx.prepare("SELECT host, port, allowed_ms FROM unencrypted_servers ORDER BY host, port")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let host = Host::parse(&row.get::<_, String>(0)?).ok();
        if let (Some(host), Some(port)) = (host, port_from(row.get(1)?)) {
            all.push(AllowedItem::Unencrypted(UnencryptedServer {
                host,
                port,
                allowed: time(row.get(2)?),
            }));
        }
    }
    Ok(())
}
