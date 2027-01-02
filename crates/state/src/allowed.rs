//! What the user allowed on this computer, and the one list of it: approvals of powers with what they
//! were given for, credentials for a server with the secret they stood for, hosts of the user's own
//! `~/.ssh/config`, HashiCorp Vault servers, VNC servers without encryption, what is allowed for
//! everything, questions that are switched off.
//! Beside it what was told or asked once, the host keys that servers announced and the SSH agent's key a
//! server took last, which allow nothing.
//!
//! Whatever takes a permission away is on the disk before the call returns. An approval of powers that
//! is withdrawn leaves a mark ([`WITHDRAWN`] in its row), as a connection that never had
//! one and has no powers opens without a question.

use std::time::SystemTime;

use asya_connect_hostkeys::{ProvenKey, PublicKey, SavedKey, Source, Target};
use asya_connect_model::{
    AllowedBySaving, ConfigDigest, ConnectionId, CredentialName, Host, LimitsDigest, Port, Powers,
    PowersDigest, SecretPlace, SourceId, Standing, UsedCredential, VaultAddress, VaultCertificate,
    VaultMount, VaultNamespace, VaultRole, VaultSigner, WasApproved, canonical_host, is_plain_line,
};
use asya_connect_settings::VaultServer;
use asya_connect_sources::StaysApproved;
use rusqlite::{OptionalExtension, ToSql, Transaction, params};

use crate::error::{InvalidValue, StateError};
use crate::schema::{MAX_NAME_BYTES, MAX_POWERS_BYTES};
use crate::store::{
    Durability, OnConflict, Store, connection_bytes, delete_credential, insert_credential,
    is_credential_allowed, kept_path, key_from, millis, path_from, place_from, port_from,
    sent_from, set_switch, source_bytes, switch_value, time,
};
use crate::values::{
    Allowance, AllowedItem, AllowedVault, AnnouncedKey, Approval, ConfigApproval, ConnectionKey,
    CredentialUse, KeptApproval, Once, Switch, UnencryptedServer, WithdrawnVault,
};

/// The most sets of certificate limits remembered; the oldest go first, and are told again.
pub const MAX_LIMITS_SEEN: u32 = 500;
/// The most servers whose agent key is remembered; the longest unused go first.
pub const MAX_AGENT_SUCCESSES: u32 = 1000;
/// The most announced host keys that are kept for one server; the oldest go first.
pub const MAX_ANNOUNCED: u32 = 16;

/// What stands in the place of a digest after a Withdraw. No powers have it: it would take a preimage of
/// BLAKE2b-256.
const WITHDRAWN: [u8; 32] = [0; 32];

impl Store {
    // Approvals of powers.

    /// Records the user's approval of a connection's powers, replacing an approval of other powers.
    /// Waits for the disk: replacing an approval withdraws the old one, which a power cut must not
    /// bring back.
    ///
    /// What they are is kept too, to show later what changed ([`Approval::what`]), unless it is
    /// longer than 32 KiB; the approval holds all the same. A proxy command, which can have a
    /// password in it, is kept as its digest alone.
    pub fn approve(
        &self,
        key: ConnectionKey,
        powers: &Powers,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.write_on_disk(|tx| approve(tx, key, powers, at))
    }

    /// [`Store::approve`] for the connections of `source` that typing a folder's defaults left approved
    /// (`Source::by_typed_folder`), in one write. One whose approval is another one by now, or was
    /// withdrawn, is left as it is and asks: those are returned.
    pub fn approve_all(
        &self,
        source: SourceId,
        approved: &[StaysApproved],
        at: SystemTime,
    ) -> Result<Vec<ConnectionId>, StateError> {
        if approved.is_empty() {
            return Ok(Vec::new());
        }
        self.write_on_disk(|tx| {
            let mut left = Vec::new();
            for stays in approved {
                let key = ConnectionKey::new(source, stays.connection);
                if stands(tx, key)? == Standing::Approved(stays.was) {
                    approve(tx, key, &stays.powers, at)?;
                } else {
                    left.push(stays.connection);
                }
            }
            Ok(left)
        })
    }

    /// Keeps what saving the connection `key` in our own editor allowed, all or nothing. Called after
    /// the save: a crash between the two leaves a connection that asks.
    ///
    /// `read` is the standing that [`asya_connect_model::TypedChange::allowed`] was asked with. When the
    /// connection has another one by now (another window withdrew its approval, or gave one), nothing is
    /// kept and the answer is `false`: what the save allowed went on from an approval that is gone. The
    /// same when a permission that one of the credentials went on from
    /// ([`asya_connect_model::ChosenCredential::went_on_from`]) was withdrawn by now, or is for another
    /// secret.
    pub fn keep_allowed(
        &self,
        key: ConnectionKey,
        read: Standing,
        allowed: &AllowedBySaving,
        at: SystemTime,
    ) -> Result<bool, StateError> {
        let durability = match (&allowed.powers, allowed.credentials.as_slice()) {
            (None, []) => return Ok(true),
            (None, _) => Durability::Committed,
            (Some(_), _) => Durability::OnDisk,
        };
        self.write_with(durability, |tx| {
            if stands(tx, key)? != read {
                return Ok(false);
            }
            for from in allowed
                .credentials
                .iter()
                .filter_map(|c| c.went_on_from.as_ref())
            {
                if !is_credential_allowed(tx, from)? {
                    return Ok(false);
                }
            }
            if let Some(powers) = &allowed.powers {
                approve(tx, key, powers, at)?;
            }
            for credential in &allowed.credentials {
                let (sent, secret) = (credential.allow.sent(), credential.allow.secret());
                insert_credential(tx, sent, secret, at, OnConflict::Replace)?;
            }
            Ok(true)
        })
    }

    /// Whether the user approved exactly these powers for this connection. An approval of any
    /// other digest, or for the same id in another source, does not count.
    pub fn is_approved(
        &self,
        key: ConnectionKey,
        digest: &PowersDigest,
    ) -> Result<bool, StateError> {
        self.read(|tx| Ok(stands(tx, key)? == Standing::Approved(*digest)))
    }

    /// What is kept of the connection's approval, whatever it was for. The editor's card shows it, and
    /// whoever asks whether a connection is approved hands it on as [`KeptApproval::standing`].
    pub fn approval(&self, key: ConnectionKey) -> Result<KeptApproval, StateError> {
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
            Ok(match found {
                None => KeptApproval::Never,
                Some((digest, approved, powers)) => kept_approval(digest, approved, powers),
            })
        })
    }

    /// Withdraws the connection's approval (DESIGN, the approval card's Withdraw). Returns
    /// whether there was one. A mark stays in its place until the user approves the connection again or
    /// takes the Withdraw back: until then it asks, whatever its file says.
    pub fn withdraw(&self, key: ConnectionKey) -> Result<bool, StateError> {
        self.write_on_disk(|tx| Ok(withdraw(tx, key)?))
    }

    // HashiCorp Vault servers.

    /// Records that the user signs in to this server, as the settings name it.
    pub fn allow_vault(
        &self,
        server: &VaultServer,
        at: SystemTime,
    ) -> Result<AllowedVault, StateError> {
        self.write(|tx| {
            insert_vault(tx, server, at, OnConflict::Replace)?;
            Ok(AllowedVault::of(server))
        })
    }

    /// This server to sign in to, when the user allowed it: this address, this namespace and this
    /// authority together. `None` when they did not: they are asked before anything is sent there, with the
    /// address shown.
    pub fn allowed_vault(&self, server: &VaultServer) -> Result<Option<AllowedVault>, StateError> {
        let (address, namespace, authority) = vault_values(server)?;
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM vault_servers
                     WHERE server = ?1 AND namespace = ?2 AND authority = ?3",
                    params![address, namespace, authority],
                    |_| Ok(AllowedVault::of(server)),
                )
                .optional()?;
            Ok(found)
        })
    }

    /// Withdraws [`Store::allow_vault`]. What it returns ends a sign-in to that server that is open.
    pub fn withdraw_vault(&self, server: &VaultServer) -> Result<WithdrawnVault, StateError> {
        self.write_on_disk(|tx| delete_vault(tx, server))
    }

    // Hosts of the user's own ~/.ssh/config.

    /// Records that the user approved what their own `~/.ssh/config` does for the host they typed as
    /// `name`: the whole way to it and its powers, by `digest`
    /// (`asya_connect_ssh_config::ResolvedHost::approval_digest`). It takes the place of an earlier
    /// approval under that name, which was of what the file said before, and waits for the disk.
    ///
    /// A Withdraw leaves no mark, unlike one of a saved connection: the file is the user's own.
    ///
    /// # Errors
    /// [`InvalidValue::ServerName`] for a name that is empty, longer than 1,100 bytes or no plain line.
    pub fn approve_config(
        &self,
        digest: &ConfigDigest,
        name: &str,
        at: SystemTime,
    ) -> Result<(), StateError> {
        check_name(name)?;
        self.write_on_disk(|tx| {
            insert_config(tx, digest, name, at, OnConflict::Replace)?;
            Ok(())
        })
    }

    /// Whether the user approved exactly this.
    pub fn is_config_approved(&self, digest: &ConfigDigest) -> Result<bool, StateError> {
        self.read(|tx| {
            let found = tx
                .query_row(
                    "SELECT 1 FROM config_approvals WHERE digest = ?1",
                    [digest.as_bytes().as_slice()],
                    |_| Ok(()),
                )
                .optional()?;
            Ok(found.is_some())
        })
    }

    /// Withdraws [`Store::approve_config`]. Returns whether it was approved.
    pub fn withdraw_config(&self, digest: &ConfigDigest) -> Result<bool, StateError> {
        self.write_on_disk(|tx| Ok(delete_config(tx, digest)?))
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
    /// credentials by name and certificates by role, then hosts of `~/.ssh/config` by the name that was
    /// typed, then HashiCorp Vault and VNC servers, then what is allowed for everything and the questions that are switched off. An approval that was withdrawn is
    /// not among them. Keys of known servers and pinned certificates are not here (`crates/hostkeys`).
    pub fn allowed(&self) -> Result<Vec<AllowedItem>, StateError> {
        self.read(|tx| {
            let mut all = Vec::new();
            list_approvals(tx, &mut all)?;
            list_credentials(tx, &mut all)?;
            list_certificates(tx, &mut all)?;
            list_configs(tx, &mut all)?;
            list_vaults(tx, &mut all)?;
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
            list_questions(tx, &mut all)?;
            Ok(all)
        })
    }

    /// Withdraws these, all or none. What was not allowed any more is passed over. An approval of a
    /// connection is withdrawn whatever it is for by now. What it returns ends the sign-ins that are open
    /// to those servers of HashiCorp Vault.
    pub fn withdraw_all(&self, items: &[AllowedItem]) -> Result<Vec<WithdrawnVault>, StateError> {
        self.write_on_disk(|tx| {
            let mut vaults = Vec::new();
            for item in items {
                match item {
                    AllowedItem::Connection { key, .. } => withdraw(tx, *key)?,
                    AllowedItem::Credential(used) => delete_credential(tx, &used.sent)?,
                    AllowedItem::Unencrypted(server) => {
                        withdraw_unencrypted(tx, &server.host, server.port)?
                    }
                    AllowedItem::SshConfig(config) => delete_config(tx, &config.digest)?,
                    AllowedItem::Vault { server, .. } => {
                        let withdrawn = delete_vault(tx, server)?;
                        let was = withdrawn.was_allowed();
                        vaults.push(withdrawn);
                        was
                    }
                    AllowedItem::General { what, .. } => delete_allowance(tx, *what)?,
                    AllowedItem::QuestionOff { switch, connection } => {
                        ask(tx, *switch, *connection, true)?
                    }
                };
            }
            Ok(vaults)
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
                        let (secret, at) = (used.secret.as_ref(), used.allowed);
                        insert_credential(tx, &used.sent, secret, at, OnConflict::Keep)?
                    }
                    AllowedItem::SshConfig(config) => {
                        let (name, at) = (config.name.as_str(), config.approved);
                        insert_config(tx, &config.digest, name, at, OnConflict::Keep)?
                    }
                    AllowedItem::Vault { server, allowed } => {
                        insert_vault(tx, server, *allowed, OnConflict::Keep)?
                    }
                    AllowedItem::Unencrypted(UnencryptedServer {
                        host,
                        port,
                        allowed,
                    }) => insert_unencrypted(tx, host, *port, *allowed, OnConflict::Keep)?,
                    AllowedItem::General { what, allowed } => {
                        insert_allowance(tx, *what, *allowed, OnConflict::Keep)?
                    }
                    AllowedItem::QuestionOff { switch, connection } => {
                        ask(tx, *switch, *connection, false)?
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

    // Host keys that servers announced.

    /// Remembers that the server of `target`, whose key `known` was verified in this connection, announced
    /// another one, and proved that it has it (docs/SSH.md section 4.4;
    /// [`verify_proof`](asya_connect_hostkeys::verify_proof)). The date of the first time stays, unless
    /// another key was verified then. At most [`MAX_ANNOUNCED`] are kept for a server; the oldest goes.
    ///
    /// # Errors
    /// [`InvalidValue::ServerName`] for a target whose name is longer than 1,100 bytes or no plain line.
    pub fn announce(
        &self,
        target: &Target,
        known: &PublicKey,
        proven: &ProvenKey,
        at: SystemTime,
    ) -> Result<(), StateError> {
        self.remember_announced(&AnnouncedKey {
            target: target.lookup_name(),
            fingerprint: *proven.key().fingerprint().as_bytes(),
            known: *known.fingerprint().as_bytes(),
            announced: at,
        })
    }

    /// [`Store::announce`] without what makes it safe to call.
    pub(crate) fn remember_announced(&self, key: &AnnouncedKey) -> Result<(), StateError> {
        check_name(&key.target)?;
        self.write(|tx| {
            let fingerprint = key.fingerprint.as_slice();
            tx.execute(
                "INSERT INTO announced (target, fingerprint, known, announced_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (target, fingerprint)
                 DO UPDATE SET known = excluded.known, announced_ms = excluded.announced_ms
                 WHERE known <> excluded.known",
                params![
                    key.target,
                    fingerprint,
                    key.known.as_slice(),
                    millis(key.announced)
                ],
            )?;
            // This one stays even when the clock went back.
            tx.execute(
                "DELETE FROM announced WHERE target = ?1 AND fingerprint <> ?2
                 AND fingerprint NOT IN
                 (SELECT fingerprint FROM announced WHERE target = ?1 AND fingerprint <> ?2
                  ORDER BY announced_ms DESC, fingerprint LIMIT ?3)",
                params![key.target, fingerprint, MAX_ANNOUNCED - 1],
            )?;
            Ok(())
        })
    }

    /// What is remembered of `key`, when the server of `target` announced it and the key that was verified
    /// then still counts. `saved` are the keys that are saved for the target now, as
    /// [`Verdict::Changed`](asya_connect_hostkeys::Verdict::Changed) has them. Only a line of Asya
    /// Connect's own file counts, as when the key was remembered: once that key was forgotten, replaced or
    /// left to another program's file, what was announced under it is as good as never said.
    pub fn announced(
        &self,
        target: &Target,
        key: &PublicKey,
        saved: &[SavedKey],
    ) -> Result<Option<AnnouncedKey>, StateError> {
        let found = self.find_announced(&target.lookup_name(), key.fingerprint().as_bytes())?;
        Ok(found.filter(|entry| {
            saved
                .iter()
                .filter(|saved| saved.entry.source == Source::AsyaConnect)
                .any(|saved| saved.key.fingerprint().as_bytes() == &entry.known)
        }))
    }

    /// The key with this fingerprint, when this server announced it, whatever became of the one from then.
    pub(crate) fn find_announced(
        &self,
        target: &str,
        fingerprint: &[u8; 32],
    ) -> Result<Option<AnnouncedKey>, StateError> {
        let all = self.read(|tx| {
            list_announced(
                tx,
                "WHERE target = ?1 AND fingerprint = ?2",
                params![target, fingerprint.as_slice()],
            )
        })?;
        Ok(all.into_iter().next())
    }

    /// Every announced key, by server and then by date, for the list of server keys.
    pub fn all_announced(&self) -> Result<Vec<AnnouncedKey>, StateError> {
        self.read(|tx| list_announced(tx, "", params![]))
    }

    /// Forgets what this server announced, when its saved key was forgotten or replaced and after an
    /// announced one was saved. Waits for the disk: from then on the alarm is given again.
    pub fn forget_announced(&self, target: &str) -> Result<(), StateError> {
        self.write_on_disk(|tx| {
            tx.execute("DELETE FROM announced WHERE target = ?1", [target])?;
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

fn approve(
    tx: &Transaction<'_>,
    key: ConnectionKey,
    powers: &Powers,
    at: SystemTime,
) -> Result<(), StateError> {
    let what = Some(powers.to_bytes()).filter(|bytes| bytes.len() <= MAX_POWERS_BYTES);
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
    // With what it was for (`ON DELETE CASCADE`). An Undo takes the place of a Withdraw alone.
    tx.execute(
        "DELETE FROM approvals WHERE source = ?1 AND connection = ?2 AND (?3 OR digest = ?4)",
        params![
            source,
            connection,
            conflict == OnConflict::Replace,
            WITHDRAWN.as_slice()
        ],
    )?;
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

/// Takes an approval away with what it was for, and leaves the mark that there was one.
fn withdraw(tx: &Transaction<'_>, key: ConnectionKey) -> rusqlite::Result<bool> {
    let (source, connection) = (source_bytes(key.source), connection_bytes(key.connection));
    tx.execute(
        "DELETE FROM approved_powers WHERE source = ?1 AND connection = ?2",
        params![source, connection],
    )?;
    let withdrawn = tx.execute(
        "UPDATE approvals SET digest = ?3 WHERE source = ?1 AND connection = ?2 AND digest <> ?3",
        params![source, connection, WITHDRAWN.as_slice()],
    )?;
    Ok(withdrawn > 0)
}

/// What is kept of a connection's approval.
fn stands(tx: &Transaction<'_>, key: ConnectionKey) -> rusqlite::Result<Standing> {
    let digest: Option<Vec<u8>> = tx
        .query_row(
            "SELECT digest FROM approvals WHERE source = ?1 AND connection = ?2",
            params![source_bytes(key.source), connection_bytes(key.connection)],
            |row| row.get(0),
        )
        .optional()?;
    Ok(digest.map_or(Standing::Never, standing_from))
}

/// What a kept digest says: the mark is a Withdraw, and so is what is no digest, which approves nothing
/// either and is not "never asked".
fn standing_from(digest: Vec<u8>) -> Standing {
    match <[u8; 32]>::try_from(digest) {
        Ok(digest) if digest != WITHDRAWN => Standing::Approved(PowersDigest::from_bytes(digest)),
        _ => Standing::Withdrawn,
    }
}

/// What was kept for a connection. What an approval was for counts only when it has the digest:
/// otherwise somebody else wrote it.
fn kept_approval(digest: Vec<u8>, approved: i64, powers: Option<Vec<u8>>) -> KeptApproval {
    let digest = match standing_from(digest) {
        Standing::Approved(digest) => digest,
        Standing::Withdrawn => return KeptApproval::Withdrawn,
        Standing::Never => return KeptApproval::Never,
    };
    let what = powers.and_then(|bytes| WasApproved::from_bytes(&bytes));
    KeptApproval::Approved(Approval {
        digest,
        what: what.filter(|what| what.digest() == digest),
        approved: time(approved),
    })
}

/// Names that are kept as they were given: one plain line that fits its column.
fn check_name(name: &str) -> Result<(), StateError> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || !is_plain_line(name) {
        return Err(StateError::Invalid(InvalidValue::ServerName));
    }
    Ok(())
}

fn insert_config(
    tx: &Transaction<'_>,
    digest: &ConfigDigest,
    name: &str,
    at: SystemTime,
    conflict: OnConflict,
) -> rusqlite::Result<bool> {
    let sql = format!(
        "{} INTO config_approvals (digest, name, approved_ms) VALUES (?1, ?2, ?3)",
        conflict.sql()
    );
    let values = params![digest.as_bytes().as_slice(), name, millis(at)];
    Ok(tx.execute(&sql, values)? > 0)
}

fn delete_config(tx: &Transaction<'_>, digest: &ConfigDigest) -> rusqlite::Result<bool> {
    let removed = tx.execute(
        "DELETE FROM config_approvals WHERE digest = ?1",
        [digest.as_bytes().as_slice()],
    )?;
    Ok(removed > 0)
}

fn list_configs(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement =
        tx.prepare("SELECT digest, name, approved_ms FROM config_approvals ORDER BY name")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let digest: Vec<u8> = row.get(0)?;
        if let Ok(digest) = digest.try_into() {
            all.push(AllowedItem::SshConfig(ConfigApproval {
                digest: ConfigDigest::from_bytes(digest),
                name: row.get(1)?,
                approved: time(row.get(2)?),
            }));
        }
    }
    Ok(())
}

/// The announced keys that `condition`, which is ours, leaves.
fn list_announced(
    tx: &Transaction<'_>,
    condition: &str,
    values: &[&dyn ToSql],
) -> Result<Vec<AnnouncedKey>, StateError> {
    let mut statement = tx.prepare(&format!(
        "SELECT target, fingerprint, known, announced_ms FROM announced {condition}
         ORDER BY target, announced_ms, fingerprint"
    ))?;
    let mut rows = statement.query(values)?;
    let mut all = Vec::new();
    while let Some(row) = rows.next()? {
        let (fingerprint, known): (Vec<u8>, Vec<u8>) = (row.get(1)?, row.get(2)?);
        if let (Ok(fingerprint), Ok(known)) = (fingerprint.try_into(), known.try_into()) {
            all.push(AnnouncedKey {
                target: row.get(0)?,
                fingerprint,
                known,
                announced: time(row.get(3)?),
            });
        }
    }
    Ok(all)
}

/// A server of HashiCorp Vault as it is kept: nothing in the place of a namespace is none, and in the
/// place of an authority the system's.
fn vault_values(server: &VaultServer) -> Result<(&str, &str, Vec<u8>), StateError> {
    let namespace = server.namespace.as_ref();
    let authority = server.authority.as_ref().map(kept_path).transpose();
    Ok((
        server.address.as_str(),
        namespace.map_or("", |namespace| namespace.as_str()),
        authority.map_err(StateError::Invalid)?.unwrap_or_default(),
    ))
}

fn insert_vault(
    tx: &Transaction<'_>,
    server: &VaultServer,
    at: SystemTime,
    conflict: OnConflict,
) -> Result<bool, StateError> {
    let (address, namespace, authority) = vault_values(server)?;
    let sql = format!(
        "{} INTO vault_servers (server, namespace, authority, allowed_ms) VALUES (?1, ?2, ?3, ?4)",
        conflict.sql()
    );
    Ok(tx.execute(&sql, params![address, namespace, authority, millis(at)])? > 0)
}

fn delete_vault(tx: &Transaction<'_>, server: &VaultServer) -> Result<WithdrawnVault, StateError> {
    let (address, namespace, authority) = vault_values(server)?;
    let removed = tx.execute(
        "DELETE FROM vault_servers WHERE server = ?1 AND namespace = ?2 AND authority = ?3",
        params![address, namespace, authority],
    )?;
    Ok(WithdrawnVault::new(server, removed > 0))
}

/// Switches a question on or off, for everything or for one connection.
fn ask(
    tx: &Transaction<'_>,
    switch: Switch,
    connection: Option<ConnectionKey>,
    ask: bool,
) -> rusqlite::Result<bool> {
    let value = ask == switch.safe_value();
    match (connection, switch) {
        (None, _) => set_switch(tx, switch, value)?,
        (Some(key), Switch::PasteLineBreakQuestion) => {
            tx.execute(
                "INSERT INTO overrides (source, connection, paste_line_break_question)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT (source, connection)
                 DO UPDATE SET paste_line_break_question = excluded.paste_line_break_question",
                params![
                    source_bytes(key.source),
                    connection_bytes(key.connection),
                    value
                ],
            )?;
        }
        // No connection has a choice of its own of this one.
        (Some(_), Switch::AgentUseQuestion) => return Ok(false),
    }
    Ok(true)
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
        let approval = kept_approval(row.get(2)?, row.get(3)?, row.get(4)?).into_approval();
        if let (Some(key), Some(approval)) = (key_from(&source, &connection), approval) {
            all.push(AllowedItem::Connection { key, approval });
        }
    }
    Ok(())
}

fn list_credentials(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT service, host, port, allowed_ms, credential_name, place
         FROM credential_targets
              LEFT JOIN credential_places USING (credential_name, service, host, port)
         ORDER BY credential_name, host, service, port",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let name = CredentialName::new(row.get::<_, String>(4)?).ok();
        let secret = place_from(row.get(5)?);
        let used = name.map(UsedCredential::Named);
        all.extend(credential_use(row, used, secret)?);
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
        all.extend(credential_use(row, used, None)?);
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
    secret: Option<SecretPlace>,
) -> rusqlite::Result<Option<AllowedItem>> {
    let (service, host): (String, String) = (row.get(0)?, row.get(1)?);
    let (port, allowed): (i64, i64) = (row.get(2)?, row.get(3)?);
    let sent = used.and_then(|used| sent_from(used, &service, &host, port));
    Ok(sent.map(|sent| {
        AllowedItem::Credential(CredentialUse {
            sent,
            secret,
            allowed: time(allowed),
        })
    }))
}

fn list_vaults(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    let mut statement = tx.prepare(
        "SELECT server, namespace, authority, allowed_ms FROM vault_servers
         ORDER BY server, namespace, authority",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let server = vault_from(row.get(0)?, row.get(1)?, row.get(2)?);
        let allowed = time(row.get(3)?);
        all.extend(server.map(|server| AllowedItem::Vault { server, allowed }));
    }
    Ok(())
}

fn vault_from(address: String, namespace: String, authority: Vec<u8>) -> Option<VaultServer> {
    Some(VaultServer {
        address: VaultAddress::new(address).ok()?,
        namespace: match namespace.as_str() {
            "" => None,
            _ => Some(VaultNamespace::new(namespace).ok()?),
        },
        authority: match authority.as_slice() {
            [] => None,
            _ => Some(path_from(authority)?),
        },
    })
}

fn list_questions(tx: &Transaction<'_>, all: &mut Vec<AllowedItem>) -> rusqlite::Result<()> {
    for switch in Switch::ALL {
        if switch_value(tx, switch)? != switch.safe_value() {
            let connection = None;
            all.push(AllowedItem::QuestionOff { switch, connection });
        }
    }
    let switch = Switch::PasteLineBreakQuestion;
    let mut statement = tx.prepare(
        "SELECT source, connection FROM overrides WHERE paste_line_break_question = ?1
         ORDER BY source, connection",
    )?;
    let mut rows = statement.query([!switch.safe_value()])?;
    while let Some(row) = rows.next()? {
        let (source, connection): (Vec<u8>, Vec<u8>) = (row.get(0)?, row.get(1)?);
        if let Some(key) = key_from(&source, &connection) {
            let connection = Some(key);
            all.push(AllowedItem::QuestionOff { switch, connection });
        }
    }
    Ok(())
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
