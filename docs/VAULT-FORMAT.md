# The Asya Connect vault format

Format version **1**. Written 2026-12-22 together with its implementation, `crates/vault`
(package `asya-connect-vault`), and its test vectors, `crates/vault/tests/vectors/`. The decisions
behind it are in ARCHITECTURE section 3.2; this document is precise enough to write a compatible
reader and writer from, and the vectors let such an implementation check itself.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. All integers are unsigned
and big-endian. "Bytes `a..b`" means the bytes from offset `a` up to, not including, `b`.

## 1. What the vault is

One file per user, `$XDG_DATA_HOME/asya-connect/vault.asyc`, never inside a source folder. It holds
the user's credentials: passwords, SSH private keys with their passphrases, passphrases of keys kept
elsewhere, API tokens, each under a unique name that connections refer to.

```
master password ──Argon2id──► password KEK ─┐
                                            ├─wraps─► vault key (random, 256 bits) ──encrypts─► contents (CBOR)
Secret Service: random keyring KEK ─────────┤
security key + PIN ──► HPKE key pair ───────┘
```

- The **vault key** is 32 random bytes. It encrypts the contents. It is replaced whenever the
  password changes (section 8.3), when a security key is removed (section 8.6) and when the user
  rotates it (section 8.5).
- Each way to open the vault is a **key slot**: the vault key encrypted ("wrapped") under a
  key-encryption key (KEK), or sealed to a public key. Version 1 has three kinds: the password slot
  (always present), the keyring slot (present when "unlock automatically when I log in" is on) and
  a security key slot for each FIDO2 security key the user added (up to 8). Each opens the vault
  alone.
- Every encryption is XChaCha20-Poly1305 with a fresh random 192-bit nonce (HPKE in the security keys'
  slots, with a key of its own for every message) and associated data
  that binds it to the file, so any change to any byte of the file is refused, never half-read.
- A BLAKE2b-256 checksum ends the file. It is not a security measure (anyone can recompute it);
  it tells accidental damage (refused as *damaged*, and the backup is opened instead) apart from
  a wrong password.

## 2. Algorithms

| Use | Algorithm | Parameters |
| --- | --- | --- |
| Password KEK | Argon2id, version 0x13 (RFC 9106) | password = the UTF-8 bytes of the password as typed, no normalisation; salt 16 bytes; output 32 bytes; no secret, no associated data; memory, passes and lanes from the slot (section 6) |
| Wrapping and contents | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03: HChaCha20 subkey, then the ChaCha20-Poly1305 of RFC 8439) | 32-byte key, 24-byte nonce, 16-byte tag after the ciphertext |
| Security key slot | HPKE (RFC 9180), base mode, one message | DHKEM(X25519, HKDF-SHA256) (0x0020), HKDF-SHA256 (0x0001), ChaCha20Poly1305 (0x0003); the key pair is `DeriveKeyPair` of the security key's 32-byte answer (section 3.4); `info` as in section 3.3, `aad` empty (the RFC's section 8.1 for single messages) |
| Checksum | BLAKE2b (RFC 7693), unkeyed, 32-byte output ("BLAKE2b-256") | over every byte before it |
| Random bytes | the kernel (`getrandom(2)`) | keys, salts, nonces, ids |

The password is not normalised (neither NFC nor NFKC), as in LUKS, age and KeePassXC: Linux input
methods produce precomposed characters, and the bytes the user typed are the bytes that are
derived. A **new** password, of a vault that is created, of a change and of an export, has at least 8
characters (Unicode scalar values), the least NIST SP 800-63B allows for a password somebody makes up; fewer
are refused. This is the writer's rule: a reader opens a vault whatever the length of its password, and
refuses only an empty one. How strong a password is beyond that is advice, and refuses nothing.

Random 192-bit nonces may be drawn freely: the chance of a repeat stays negligible for far more
messages than a vault will ever encrypt under one key.

## 3. File layout

```
offset  size  field
     0     8  magic            "ASYCVLT" 0x00  (41 53 59 43 56 4c 54 00)
     8     2  format version   1
    10     2  flags            0
    12    16  vault id         random, fixed for the vault's life
    28     8  generation       1 when created, +1 on every save
    36     1  slot count       1 to 10
    37     …  slots            the password slot, the keyring slot if there is one, the security keys' slots
     …    24  body nonce
     …     4  body length      L = length of the contents ciphertext + 16
     …     L  body             contents ciphertext, then its 16-byte tag
     …    32  checksum         BLAKE2b-256 of every byte before it
```

The first 28 bytes are called the **prefix**.

### 3.1 The envelope every version keeps

Whatever later versions change, every vault file of every version starts with the 8-byte magic
and the 2-byte format version, and ends with the BLAKE2b-256 checksum of everything before it.
A reader therefore checks the checksum before it believes the version, and a bit flipped in the
version field is reported as damage, not mistaken for a newer format.

### 3.2 Slots

Every slot is a **descriptor** (kind, parameter length, parameters) followed by what wraps the vault
key: a 24-byte nonce (an encapsulated key in a security key's slot) and the 48-byte wrapped key (the
32-byte vault key encrypted, then its tag).

```
kind 1 (password), 104 bytes:
     0     1  kind             1
     1     2  parameter length 29
     3     1  Argon2 version   0x13
     4     4  memory           in KiB
     8     4  passes
    12     4  lanes
    16    16  salt
    32    24  nonce
    56    48  wrapped vault key

kind 2 (keyring), 75 bytes:
     0     1  kind             2
     1     2  parameter length 0
     3    24  nonce
    27    48  wrapped vault key

kind 3 (security key), 133 + C + N bytes:
     0     1  kind             3
     1     2  parameter length 48 + C
     3    16  slot id          random; unique in the file
    19    32  salt             random
    51     C  credential id    1 to 1023 bytes
  51+C    32  encapsulated key HPKE's enc
  83+C    48  wrapped vault key
 131+C     2  name length      N
 133+C     N  name             UTF-8, 1 to 64 characters
```

A version-1 file MUST have exactly one password slot, first, at most one keyring slot, directly
after it, and then at most 8 security key slots, in the order they were added. A reader MUST refuse
any other kind, order, count or parameter length (section 7), a slot id that is repeated, and a name
that breaks the limits of section 4.1. In a file with a password and a keyring slot the password
slot's wrapped key ends at byte 141, the keyring slot's at 216.

### 3.3 What is authenticated

| Ciphertext | Key | Associated data |
| --- | --- | --- |
| password slot's wrapped key | password KEK | prefix ‖ the slot's descriptor (kind, length, the 29 parameter bytes) |
| keyring slot's wrapped key | keyring KEK | prefix ‖ `02 00 00` |
| security key slot's wrapped key | HPKE, to the slot's public key | `info` = prefix ‖ the slot's descriptor (kind, length, slot id, salt, credential id) |
| body | vault key | every byte of the file before the body: prefix, generation, slot count, all slots, body nonce, body length |

So a slot is bound to its vault id, its format version and its own parameters (raising or
lowering the memory or swapping the salt makes it fail), and the body authenticates the whole
header, every slot included. A slot's associated data deliberately leaves out the generation and
the other slots: saving does not need any KEK (the vault key is enough), and wrapping the vault key
in one slot does not need the others. A security key's name is outside its slot's `info`, so that
renaming a key is only a save; the body authenticates it like the rest of the header. A slot keeps
the format version it was wrapped under in its associated data; how a later version carries such a
slot over is in section 7.

### 3.4 The security key slots

**What the security key does.** Each slot has a credential of its own, made by the security key for
the relying party id `io.github.dogusp.AsyaConnect` (no web page can ask with it, as a browser
accepts only the page's own domain). To open the slot, the key is asked for an assertion with that one
credential, with user verification, and with the slot's salt for its `hmac-secret` extension (CTAP 2.1
section 12.5). Its answer is the 32-byte secret:

```
salt1  = SHA-256("WebAuthn PRF" ‖ 0x00 ‖ slot's salt)
secret = the key's first hmac-secret output for salt1, with user verification
       = HMAC-SHA-256(the credential's CredRandomWithUV, salt1)
```

`salt1` is what WebAuthn's `prf` extension makes of an input, so the slot's salt is a `prf` input: a
program that can only use `prf` gets the same secret from the same key as one that speaks to the key
itself. All of this is the same on every system, so a vault file and its security key open on any of them.

**The credential** MUST be made with user verification, and with `credProtect` at level 3
(userVerificationRequired) confirmed by the key. An older key that knows neither `credProtect` nor
separate secrets for verified and unverified use could give its secret to whoever holds it, without the
PIN; such a key is refused. A slot therefore needs the key **and** its PIN (or its own fingerprint
reader), which the key counts wrong tries of.

**From the secret to the slot.** The secret is the input keying material of RFC 9180's `DeriveKeyPair`.
The vault key is sealed to the public key with HPKE. The private key is never stored: the security key
gives the secret again. The public key is kept only inside the encrypted contents (section 4), with
the slot's id. So

- a new vault key (8.3, 8.5, 8.6) can be sealed for every security key with none of them plugged in, by
  anybody who has the vault open, and by nobody else;
- a stranger with the file learns no public key, and cannot seal a vault key of their own to it;
- what opening with one security key reveals about the others is their public keys, which open nothing.

**What a slot does not say: who sealed it.** HPKE's base mode names no sender. Somebody who once opened an
old copy of the vault has the public keys, and with them can build a whole vault file, with contents of
their choice, that the user's security key opens without complaint; they also have to be able to put it in
the vault file's place. No proof that is kept in the file helps, as it could be copied from the old one or
made by whoever had that one open, and a secret only the security key has would need the key at every
change of the vault key, which is what this design avoids. The password slot has the same weakness towards
somebody who knows the password, and the keyring slot towards somebody who has its key. Section 12 says what
follows.

If the wrapped key were stored under a symmetric KEK, that would need either every security key at each
password change, or the KEKs inside the contents. The second would undo section 8.3: an old copy and the
old password would reveal KEKs that open every later version.

## 4. Contents

The body decrypts to one CBOR data item (RFC 8949), encoded **deterministically** (section 4.2.1
there): definite lengths only, integers and lengths in their shortest form, map keys sorted by
the bytes of their encoding (for text keys: shorter keys first, then bytewise). Nothing follows
the item. In CDDL (RFC 8610):

```cddl
contents = {
  "entries": [* entry],            ; sorted by name, bytewise on the UTF-8; names unique
  ? "security_keys": [1*8 security-key],
                                   ; one for each security key slot, in the slots' order;
                                   ; absent when there is none
}

security-key = {
  "id": bstr .size 16,             ; the slot's id
  "added": uint,                   ; seconds since 1970-01-01 UTC
  "public_key": bstr .size 32,     ; X25519, of the key pair of section 3.4
}

entry = {
  "id": bstr .size 16,             ; random (a UUID version 4); kept on rename; unique
  "name": tstr,                    ; see the limits below
  ? "notes": tstr,                 ; absent when empty
  "secret": secret,
  "created": uint,                 ; seconds since 1970-01-01 UTC
  "modified": uint,                ; seconds since 1970-01-01 UTC
}

secret = { "password": password } / { "ssh_key": ssh-key } /
         { "key_passphrase": key-passphrase } / { "token": token }

password = {
  ? "user": tstr,                  ; the user name connections use when they name none
  "password": bstr,
}

ssh-key = {
  ? "user": tstr,
  ? "passphrase": bstr,            ; present when the private key is encrypted
  ? "public_key": tstr,            ; OpenSSH one-line form, for display
  ? "certificate": tstr,           ; OpenSSH certificate, one-line form
  "private_key": bstr,             ; the key file's bytes as given (OpenSSH or PEM)
}

key-passphrase = {                 ; the passphrase of a key kept elsewhere
  ? "user": tstr,
  ? "key_file": tstr,              ; where the key is, as the user named it
  "passphrase": bstr,
}

token = {
  ? "user": tstr,
  "token": bstr,
}
```

An entry does not say where its credential may be sent. That is the user's answer on one computer and is
kept there (ARCHITECTURE section 10.3): in the vault, an old copy would bring withdrawn servers back, and
a vault kept in step between computers would allow them where nobody was asked. Losing it only means
being asked again.

The keys are listed above in their canonical order. Secret values (`password`, `private_key`,
`passphrase`, `token`) are byte strings; everything else is text. The empty vault is
`a1 67 65 6e 74 72 69 65 73 80` (`{"entries": []}`).

A reader MUST refuse contents that are not exactly this: an unknown key or kind, a missing
required key, a wrong type, a value over its limit, unsorted or repeated names or ids, an
empty secret value, security keys whose ids are not those of the header's slots in the same order, or
bytes after the item. It MUST also refuse **every other encoding of the
same values**: keys out of canonical order or repeated, a key that is not a text string, an
indefinite length, a head longer than its shortest form, a tag, a float or a bignum where an
integer belongs, and an optional field that is present but empty (`notes`, `user`, `public_key`, `certificate` or `key_file` as `""`, `security_keys` as `[]`: a writer leaves
them out). The
contents are therefore byte for byte the deterministic encoding of the values they decode to;
Asya Connect's reader accepts only that form while it reads, and then encodes what it read again and
compares the two. Version 1 is closed: any new field or kind is a new format version.

### 4.1 Limits

| What | Limit |
| --- | --- |
| vault file | 64 MiB (67,108,864 bytes) |
| entries | 10,000 |
| name | 1 to 128 characters (Unicode scalar values); no white space at either end; the text rule below |
| user name | 1 to 256 bytes when present; the text rule |
| secret value | 1 to 16,384 bytes |
| notes | 16,384 bytes; the text rule, with line feed and tab allowed |
| public key, certificate | 1 to 16,384 bytes each when present; the text rule |
| key file | 1 to 4,096 bytes when present; the text rule |
| security keys | 8 |
| a security key's name | 1 to 64 characters; no white space at either end; the text rule |
| credential id | 1 to 1,023 bytes |

A writer refuses a change that would break a limit (the vault stays as it was); a reader refuses
a file that breaks one. A writer also keeps the space of 8 security key slots free, so that a vault
full of entries can still be given another way in. Every text and byte string in the contents is at most 16,384 bytes, so a
reader can bound each one before it allocates anything for it.

### 4.2 The text rule

Every text field is shown to the user as plain text, and must not be able to read as something
it is not. The rule has a fixed part, which a reader enforces, and a part that follows Unicode,
which only a writer enforces:

- **Fixed (reader and writer).** No control character (General Category Cc), except line feed
  and tab in the notes; no line or paragraph separator (U+2028, U+2029); no direction control
  (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069: "Trojan Source",
  CVE-2021-42574).
- **Writer only.** No character that draws nothing (General Category Cf and
  Default_Ignorable_Code_Point: zero-width spaces, word joiners, byte order marks, tags, variation
  selectors, fillers…) except where real writing needs one (a joiner in an Indic conjunct, in
  Arabic-script joining or in an emoji sequence; an emoji presentation selector after an emoji; an
  ideographic variation selector after a CJK ideograph). Asya Connect applies the connection model's
  rule (`asya_connect_model::is_plain_line`, ARCHITECTURE section 10.2), so an entry's name is
  exactly a valid credential name, the name connections refer to it by; notes are checked line by
  line.

The second part depends on the Unicode version a writer was built with. A reader does not apply
it, so a vault written by an older Asya Connect under an older Unicode always opens; the contents
are authenticated with the vault key, so only a writer holding that key can have put anything there.

## 5. Opening

A reader MUST perform these checks in this order and stop at the first failure. Nothing of the
contents is returned unless every step succeeded.

Before step 1, Asya Connect opens and checks the vault's folder (section 9.1) and, when the folder
does not exist or neither the vault file nor its backup is in it, answers *not found* without
creating anything (not the folder, not even the lock file). It opens every file of the vault
relative to the folder it checked, without following a symbolic link and without blocking, and
reads only a regular file: anything else in a vault file's place (a folder, a link, a FIFO, a
device) is *not a file*, which names the file and says to move the thing away.

1. The file is read whole, but never more than 64 MiB + 1 byte; a larger file is **damaged
   (too large)**. A missing file is **missing** if a backup exists, otherwise *not found*.
2. Fewer than 8 bytes that are a prefix of the magic, or more bytes and the first 8 equal to it
   but fewer than 42 in all: **damaged (truncated)**. First 8 bytes not the magic: **damaged
   (not a vault)**.
3. The checksum does not match: **damaged (checksum)**.
4. Format version 0: **damaged (malformed)**. Above 1: **unsupported version** — the reader
   MUST NOT touch the file, MUST NOT fall back to the backup (it is older and saving it would
   overwrite the newer vault), and says which version it found.
5. The structure of section 3 (flags 0, slot count, slot kinds and order, parameter lengths,
   Argon2 version 0x13, body length at least 16, no bytes between the body and the checksum):
   **damaged (malformed or truncated)**.
6. The password slot's parameters within the bounds of section 6: otherwise **parameters
   rejected**, before any derivation.
7. Unwrap the vault key from the slot being used. With a password: derive the KEK (section 2) and
   decrypt the password slot; failure is **wrong password**. With a keyring key: no keyring slot
   is **no keyring slot**; failure is **wrong keyring key**. With a security key's answer and the id
   of the slot it was asked about: no slot with this id is **no security key slot**; failure is
   **wrong security key**. A wrong password or key MUST NOT
   fall back to the backup. When the backup's header names the same vault and a higher generation,
   the error also says that **the vault file is older than its backup**: it was probably put back
   from an old copy, so the password may be the one of a later version. The backups that were moved
   aside (section 9.3) are looked at in the same way, and the latest of all is named.
8. Decrypt the body with the vault key; a failed tag is **damaged (authentication failed)**. The
   checksum passed, so the change was deliberate.
9. Decode and check the contents (section 4); failure is **damaged (invalid contents)**.

**Before opening with a security key**, a program has to know what to ask it. It reads the file up to step
6 without a key and takes the slots' ids, salts, credential ids and names from it; when that gives
**damaged** or **missing**, it reads the backup's. None of that is proved yet: a changed credential or
salt only makes the security key's answer fail, and a changed name is shown until the body's tag
refuses the file. That is why the text rule is applied to the names when the header is read.

### 5.1 Falling back to the backup

When the result is **damaged** or **missing**, the reader opens `<vault>.bak` the same way, with
the same password or key. If that succeeds, the vault is opened from the backup and the caller is
told (what was wrong, and the backup's generation, so the user knows which changes were lost);
this is never silent. If it fails, the error says what was wrong with the vault file and what
became of the backup: there is none, it is damaged too (and how), or it did not open (and why).

The next save after a recovery moves the damaged file aside as `<vault>.damaged-<unix seconds>`
before writing a sound vault file, with a rename that never replaces (`renameat2(RENAME_NOREPLACE)`,
`renameatx_np(RENAME_EXCL)`, on Windows a rename by handle without the replacing flag), so it never replaces an
earlier one (`-1`, `-2`… are added within the same second); a file that could not be read is
never deleted by Asya Connect. It still opens with the password or keyring key it had then, to the
contents of then, so the interface lists such copies and offers to delete them once the user has
checked the recovered vault.

### 5.2 After opening

None of this keeps a vault that opened from opening; what fails is reported with it.

1. **Files others could open.** A vault file or backup that other users could read or write (a
   restore or a copy can leave it so) is made the user's alone, and the caller is told which file
   it was and what others could do. One that others could write is not refused: the key proves that
   its contents are this vault's, and what remains is a rollback (section 12).
2. **Temporary files** an interrupted save left, found by the form of their names (section 9), are
   removed; the lock says no save is running.
3. **The backup**, not after a recovery. Its header is read, without deriving a key, and judged as
   in section 9.3. One that has to be kept is moved aside, without a save. Otherwise it is retired
   at once, by saving (section 8.4), when
   - its password slot differs from the vault file's (a crash came after a password change or a key
     rotation had replaced the vault file, before it replaced the backup);
   - it has a keyring slot that the vault file does not have, or a different one (a crash during the
     removal or the replacement of the keyring slot);
   - it has a security key slot that the vault file does not have (a crash while one was removed);
   - it is damaged (a folder in its place is reported, since it cannot be replaced: *not a file*).

A keyring slot or a security key slot that the vault file has and the backup lacks is no reason: adding
one keeps the previous version as the backup. If this save fails, the next save retires the backup.

## 6. Argon2id parameters

| | Memory | Passes | Lanes |
| --- | --- | --- | --- |
| Default (written by new vaults) | 256 MiB (262,144 KiB) | 3 | 4 |
| Floor (RFC 9106's second recommendation) | 64 MiB (65,536 KiB) | 3 | 4 |
| Accepted by a reader | 65,536 to 1,048,576 KiB | 3 to 10 | exactly 4 |

The floor is written only when the machine cannot spare the default: Asya Connect uses the default
when it is at most a quarter of the memory available, otherwise the floor. A reader refuses anything
weaker than the floor, and anything above 1 GiB or 10 passes, so a hostile file cannot make
opening it exhaust the machine (the worst accepted cost is about 13 times the default). The
parameters were measured on the reference machine in M0 (`research/m0/vault-kdf/`).

**Memory available.** Before every derivation Asya Connect compares the memory it needs with what
the system can give now: `MemAvailable` from `/proc/meminfo`, lowered to the headroom
(`memory.max` minus `memory.current`) of the process's cgroup v2 and of each of its ancestors.
Windows: the least of the free physical memory, what may still be committed and the free addresses
(`GlobalMemoryStatusEx`). macOS: the free and the inactive pages (`host_statistics64`).
When it does not fit, the derivation is not started and the user is told how much is needed and
how much is available (*not enough memory*), rather than the system's out-of-memory killer
ending Asya Connect halfway. When neither figure can be read, the derivation is tried. Its memory is
then allocated fallibly, so a machine that still cannot give it gets an error (*out of memory*),
not an abort.

**Upgrading.** The parameters live in the password slot, so they can be raised without breaking
anything. When the vault is opened with the password and its parameters are weaker than what the machine can
now afford, Asya Connect derives a KEK from the same password with a new salt and the higher of each
parameter, and wraps the **present** vault key under it. The next save that has something to write anyway
writes this slot; no save is made for it. The backup, which has the cheaper slot, is retired with it
(section 8.4). The vault key stays: the password is the same, so whoever finds it with an old copy of the
file has the present one too, and a new vault key would give nothing. If the password is changed before
that save, the prepared slot is dropped.

**Never lowered silently.** A password change keeps parameters at least as strong as the present
ones, memory and passes each: weaker ones (as a caller that always passes "what this machine can
afford" would give on a smaller machine) are refused (*weaker parameters*), since they make the
password cheaper to guess for anyone holding a copy written from then on. Lowering them is a
separate, explicit operation (`change_password_with_weaker_params`), still never below the floor,
for a vault that must open on a machine with less memory; the interface says what it costs.

## 7. Versions and migration

- A file's version is the version of its whole layout and contents. This document is version 1.
- A reader reads its own version and every older one; a writer writes only the newest. A newer
  version's reader migrates an older file forwards when it next saves it (the vault key and the
  slots carry over; only the encoding changes).
- A reader MUST refuse a newer version without changing anything on disk (section 5, step 4).
- Any change to the layout, the slot kinds, the associated data, the contents schema or the
  limits a reader enforces is a new version. Version 1 has no optional extensions: the reserved
  flags MUST be 0 and unknown kinds and keys are refused.
- **Slots across versions.** A slot's associated data contains the format version it was wrapped
  under (section 3.3), and migrating a file MUST NOT need every KEK: whoever opens a vault holds
  only the KEK of the slot they opened it with (the password or the keyring key). So a later
  version MUST record in each slot the version it was wrapped under, verify a slot carried over
  from an older file with that version's prefix (magic, that version, flags 0, the vault id),
  and SHOULD rewrap a slot under its own version whenever that slot's KEK is at hand (the
  password slot at a password unlock or change, the keyring slot at a keyring unlock or when it
  is replaced). Migration itself rewrites the body under the vault key and carries every slot
  over unchanged. Version 1 records no such field: every version-1 slot was wrapped under
  version 1.

## 8. Changing a vault

All changes are made in memory and written by a save (section 9). The vault key stays the same
except when a way to open the vault is replaced or removed: 8.2 (replacing or removing the
keyring slot), 8.3, 8.5 and 8.6 (removing a security key).

### 8.1 Creating

Draw the vault key, the vault id, the salt and the nonces; derive the password KEK; write
generation 1 with an empty contents. A vault is never created over an existing vault file or
backup: the file gets its name by a rename that never replaces, so this holds for one that came
meanwhile too. Once it has its name the vault exists; a folder that cannot be flushed after that
makes the result *unconfirmed* (section 9.2), not a failure.

### 8.2 The keyring slot

**Adding** ("unlock automatically" turned on, with no keyring slot) draws a new random 32-byte
keyring KEK and wraps the present vault key under it. The format needs no password for it and the vault
key stays: no earlier copy of the file has this slot, so nothing old opens with the new key. Adding
is refused when a keyring slot exists. Asya Connect asks for the password all the same and checks it
first, as for every way in that lasts: whoever finds the vault open for a moment must not leave with one.
Only a vault that is being made, with a password that was typed just then, gets the slot without a second
question.

**Replacing** (the Secret Service lost the key, or it may have leaked) and **removing** ("unlock
automatically" turned off) need the password, because both draw a **new vault key**, as a
password change does (8.3): the password slot is rewrapped under its present KEK (same salt, new
nonce) and, when replacing, a new keyring slot is made under a new random keyring KEK. Without a
new vault key, the old keyring key, wherever a copy of it is left (an old backup of the desktop
keyring, a Secret Service collection synced elsewhere), would keep opening every later version of
the vault through any older copy of the file that still has the old slot: a `.damaged-*` copy, a
backup the user made. With it, such a copy opens only its own, old contents. The backup is
retired (8.4).

**Handing the key over.** The new keyring key stays inside the vault, wiped when dropped, until
the vault file on disk has the slot it opens: after a successful save, or after a save that
failed once the vault file was already replaced (flushing the folder, retiring the backup), or,
after an *outcome unknown* (section 9.2), once the vault file is seen to have it. Only
then does the vault tell the caller to store it in the Secret Service under the vault id (or,
after a removal, to delete the key kept there), and it keeps saying so, through later saves,
until the caller confirms. So a new key is never lost while the vault file needs it, and the
Secret Service is never given a key that the vault file on disk does not have yet. A key stored
after a failed save may not be durable on disk; if the system then crashes, the vault file can
come back as the version before it, which the password opens.

If the program ends while an outcome is unknown, the new keyring key of that version is gone with it.
Should the vault file turn out to be that version, automatic unlock does not open it; the password does,
and turning automatic unlock on again (*replacing*) makes a new key.

The vault crate takes and hands over the 32 bytes only; talking to the Secret Service is the
platform crate's job.

### 8.3 Changing the password

The current password is checked (its slot must open). Then a **new vault key** is drawn and
wrapped under the KEK of the new password with a
new salt and a new nonce; a keyring slot, if any, is rewrapped under a new random keyring KEK,
which is handed over for the Secret Service once the vault file has it, as in 8.2, and the new vault
key is sealed to the public key of every security key, which keep working. The backup is
retired (8.4). The new parameters may not be weaker than the present ones unless asked for
explicitly (section 6).

Why the vault key changes: with only the slot rewrapped, every older copy of the file (a backup
the user made, a `.damaged-*` file kept after a recovery, a copy in a snapshot or on an old disk)
would still open with the old password to the **same** vault key, and that key decrypts every
version written afterwards. The reason to change a password is usually that the old one may be
known; after the change, an old copy with the old password opens only its own, old contents.
Every save rewrites the whole file anyway, so the new key costs nothing more.

**A forgotten password.** A security key that opens the vault stands in for the current password: its
slot must open with the key's answer. That the vault is open is not enough, for whoever sits at it: with a
password of their own they would keep a way in and could take every other away. The keyring's key is not
enough either, as it asks nobody anything. Without the password and without a security key no password can
be set; the credentials can still be read one by one while the vault is open.

### 8.4 Retiring the backup

When a way to open the vault is removed or replaced (password changed, parameters raised,
keyring slot removed or replaced, security key removed, vault key rotated), the backup would still open with the old
way. The save that follows therefore writes the new version to the backup too (after the vault
file), so no copy that opens with the old way stays in the folder. A crash between replacing the
vault file and replacing the backup leaves the old backup; the next open finds it and retires it
(section 5.2). A `.damaged-*` or `.kept-*` copy is not retired: it may be the only copy of
whatever it held, so the user decides (sections 5.1 and 9.3). A password change returns the list of
them, so that the interface can say that they still open with the password they had. After any of
these changes such a copy opens only to its own old vault key, never to the current one (8.2, 8.3).

File systems do not guarantee that overwritten blocks are erased (journals, copy-on-write, SSD
remapping, snapshots, backups of the home folder): after a password change an old copy still
opens with the old password or keyring key, but only to the contents of then.

### 8.5 Rotating the vault key

The same as 8.3 with the password unchanged, for when a keyring key may have leaked together
with an old copy of the file: the current password is checked, a new vault key is drawn, the
password slot is rewrapped under its present KEK (same salt) with a new nonce, and a keyring slot
(if any) is rewrapped under a new random keyring KEK, handed over for the Secret Service as in
8.2, and the security keys' slots are sealed anew. The backup is retired.

### 8.6 Security keys

**Adding** needs the password, as it makes a way in that stays. The security key makes a credential and
gives its secret for a new random salt (section 3.4); the present vault key is sealed to the key pair of
that secret, and the public key joins the contents. The vault key stays: no earlier copy of the file has
this slot. The same credential or public key is not added twice, nor is a name.

**Renaming** changes the name in the header and nothing else.

**Removing** needs the password and draws a new vault key, for the same reason as in 8.2: the password slot
is rewrapped under its present KEK (same salt, new nonce), the other security keys' slots are sealed anew,
a keyring slot is rewrapped under a new random keyring KEK (8.2). The security key itself is not needed:
it may be lost. The backup is retired. What the key keeps of its credential (nothing, when the credential
is not discoverable) opens no later version.

## 9. Saving

The vault file and its siblings, all in the same folder (symbolic links to the vault file are
resolved once, when it is opened, so the files sit next to the real file):

| File | What |
| --- | --- |
| `vault.asyc` | the vault |
| `vault.asyc.bak` | the previous version |
| `.vault.asyc.<16 hex digits>.tmp`, `.vault.asyc.bak.<16 hex digits>.tmp` | being written; the digits are random, so every save has names of its own |
| `vault.asyc.lock` | an exclusive lock (`flock`, `LockFileEx`) held while the vault is open; a second Asya Connect is refused |
| `vault.asyc.damaged-<seconds>[-<n>]` | a damaged vault file moved aside after a recovery (section 5.1) |
| `vault.asyc.kept-<seconds>[-<n>]` | a version that is kept aside: a backup that may hold what the vault file does not (section 9.3), or one of two versions that met (section 9.4) |

Every file is created for the user alone: mode 0600, on Windows a protected access list.

### 9.1 The folder

Like OpenSSH's `StrictModes` for `~/.ssh`, the vault's folder must belong to the user (or to
root) and must not be writable by its group or by others; otherwise the vault is neither opened
nor created there (*unsafe folder*), since another user could remove, replace or pre-create its
files. Creating a vault creates a missing folder with mode 0700; opening never creates it.

The folder's path is resolved first (`realpath`: links and `..` followed once). Every folder
above it, up to the user's home folder when the vault is inside it and up to `/` otherwise, must
also belong to the user or to root and not be writable by its group or others, unless it has the
sticky bit (`/tmp`), where only an entry's owner can rename it; otherwise another user could
rename a folder on the way and put their own in its place. The folder itself is then opened once
(`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), its owner and mode are checked on that descriptor
(`fstat`), and every later operation is made relative to it: `openat`, `renameat2`, `unlinkat`,
listing it and `fsync` of the descriptor. A folder renamed or replaced by a link after the check
is therefore never used.

On Windows owner and access lists are checked instead of modes, and links and junctions are refused
through the open handle. A disk that keeps no rights (FAT, exFAT, a macOS disk that ignores
ownership) is refused (*no private disk*).

Every file is opened with `O_NOFOLLOW` and `O_NONBLOCK` and must be a regular file: a symbolic
link, a FIFO or a device put in place of a vault file is refused (*not a file*), never followed
or waited on. A folder in the backup's place cannot be replaced by a rename either; a save that
would replace it stops with *not a file* (before the vault file changes, in an ordinary save).

### 9.2 A save

A save:

1. **Check** that the vault file still holds exactly the bytes this vault was opened from or
   last saved (or those of any save whose outcome was unknown, below); otherwise stop with *changed
   on disk* and write nothing. (After a recovery, the file must still be what was found damaged at
   opening, or gone. Move it aside, without replacing any file, and flush the folder.)
2. **Encode** the contents, increment the generation, draw a new body nonce, encrypt, append the
   checksum.
3. **Write the new version**: create its temporary file under a new name (`O_CREAT | O_EXCL`), write,
   `fsync`.
4. **Keep the previous version** (an ordinary save): write the previous version's bytes to
   another temporary file the same way, move a backup that has to be kept aside (section 9.3), rename
   the temporary file over `.bak`, `fsync` the folder. (After a recovery the backup already holds the
   previous version and is left alone.)
5. When an earlier outcome is unknown, or the backup is to be retired, **remove every other temporary
   file** first: once it is gone, no server can still rename it into the vault file's place, and no
   copy with an old way in is left. **Check again** as in step 1, then **replace** the vault file:
   rename its temporary file over it (after a recovery with a rename that never replaces), `fsync` the folder. No system replaces a file only
   if it has certain contents, so a moment remains between the look and the rename in which another
   program's version could be lost.
6. **Retire the backup** (section 8.4 only): write the new version to a temporary file, move
   a backup that has to be kept aside, rename the temporary file over `.bak`, `fsync` the folder.

Files are flushed with `fsync`, `F_FULLFSYNC` on macOS and `FlushFileBuffers` on Windows. Where the
folder cannot be flushed (always on Windows) the save succeeds and is reported as *unconfirmed*: a
power cut can bring back the previous version, whole.

**An error from the rename in step 5 is not believed**, as a server can do what it was asked and
lose the answer. The vault file is read: if it is the new version, the save goes on. If it is the
previous one, and the error does not say that the server went away, nothing was saved. Otherwise
the **outcome is unknown**: the vault stays open with its changes and remembers the version it tried
to write, with its new keyring key if it has one; the temporary file stays. More than one save can end
so, and each such version is remembered. The next save accepts the previous version and any of them, and
writes a generation above all. As no two saves share a temporary name, a rename that a server does late
puts a complete version into place, never one that is being written.

At every point between two steps, the vault file is a complete version, the previous one or the
new one, and the backup is a complete version too; a crash leaves at most temporary files, which the
next open removes (section 5.2). When a step fails (a full disk, a failing device), the temporary files are
removed (not when the outcome is unknown) and the vault stays open with its changes, so the save
can be tried again; if the failure came after step 5, the vault file already holds the new version
and the retry writes it again.

The vault crate's tests run every save through a hook called before each step: one test copies
the folder before every step and opens each copy (old or new, never broken, never needing
recovery), another fails each step in turn with `ENOSPC` and checks that the vault stays usable
and the retry writes the new version, and a third crashes a password change before every step
(with and without a recovery before it) and checks that once the new password is on disk, after
the restart no file in the folder opens with the old one to the current vault key. The same
crash test runs for a key rotation, for replacing and removing the keyring slot and for removing a
security key, and checks the old keyring key and the removed security key the same way.

### 9.3 A backup that is kept

A backup is normally the version before the vault file. It is not when a restore or a program that
keeps folders in step put an older vault file back beside it, and then it may hold the only copy of
the newest version. So before a backup is overwritten, by a save or after opening, its header is
read and judged:

| The backup | What happens |
| --- | --- |
| is exactly the version that is open, or has this vault's id and a **lower** generation | overwritten |
| is damaged | overwritten |
| has this vault's id and the same or a **higher** generation, with other bytes | kept |
| has another vault id | kept |
| has a newer format version | kept |
| cannot be read, is too large, or has parameters outside the bounds | kept |

To keep it, it is made the user's alone (the caller is told if others could open it), moved to
`<vault>.kept-<unix seconds>` with a rename that never replaces, the folder is flushed, and the caller is
told the file and the reason. If it cannot be moved, it is not overwritten and the save stops. When a kept
file with the very same bytes exists already, as when a program that keeps folders in step brings the same
backup again and again, no second one is made and the backup may be overwritten; a backup that cannot be
read cannot be compared. Nothing deletes a kept file by itself: the interface lists them with their number
and sizes and offers to delete them; each opens as a vault of its own with the password it had. The list
says of each what opens it, as far as its header tells: the present password (the same salt) or another, a
keyring key, which security keys, and whether one of these is no longer the vault's. It is shown again
whenever a new one is made.

**What the generation cannot tell.** It counts saves, and does not say from which version each went on.
When two computers went on from one version and a program brings one's file to the other, the two are side
branches, each with changes the other lacks. The one with the lower generation looks like an older version
and is overwritten as a backup; the one with the same or a higher generation is kept. Asya Connect does not
join two branches, and a vault is meant to be used on one computer at a time.

**The header of a backup that was not unlocked proves nothing**: its checksum is no secret, so whoever
can write the file can write any generation. A reader MUST use it only to keep more, never to
prefer the backup to the vault file, to open it, or to call the vault file wrong.

### 9.4 Two versions that meet

When a save stops with *changed on disk*, neither version is given up by itself.

- **Save this one over it.** The version in the vault file's place is written to
  `<vault>.kept-<unix seconds>` first (a temporary file, `fsync`, a rename that never replaces, the folder
  flushed), then the open vault is saved as in section 9.2, with that version as the one that has to be
  there. Its generation is one above the higher of the two, unless the other says more than 2^63, which is
  not believed. A file that is no vault is kept in the same way; one that is too large for a vault is
  moved aside as `.damaged-*`.
  **What opens the vault is then what opened this version.** A password that was changed in the other one is
  the old one again, and a security key that was removed there opens the vault again. So the headers of the
  two are compared: when their password slots, keyring slots and security key slots (without the keys'
  names) are not the same bytes, or the other version cannot be read, Asya Connect says so before the user
  chooses and after it is done. Other costs for the same password, or a new vault key, count as a difference
  too: a header does not say why it changed, and is not proved (section 9.3).
- **Open the other.** The open vault is locked.
- **The vault is locked while its changes cannot be saved**, for this or any other reason (a full disk, a
  folder that is gone). Asya Connect writes the vault as it is to `<vault>.kept-<unix seconds>` beside the
  vault file, which it leaves alone, and says where it is. That copy is a vault of its own and opens with
  the password the open vault had, and with its keyring key and security keys; when the vault file's ways in
  are not the same, that is said as above. When the save failed after the vault file was replaced (section 9.2, step
  5), no copy is needed. When the copy cannot be written either, the changes are lost, and the user is
  told.

## 10. Errors

| Error | Meaning | Backup tried |
| --- | --- | --- |
| not found | no vault file and no backup, or no folder | — |
| already exists | creating over a vault or a backup | — |
| in use | another process holds the lock | — |
| wrong password, empty password | the password does not open the password slot | no |
| wrong keyring key, no keyring slot | the keyring key does not open the keyring slot, or there is none | no |
| wrong security key, no security key slot | the security key's answer does not open the slot, or no slot has the id | no |
| unsupported version | written by a newer Asya Connect; left untouched | no |
| parameters rejected | the password slot's Argon2id parameters are outside the bounds | no |
| damaged (missing, truncated, not a vault, too large, checksum, malformed, authentication failed, invalid contents) | the file cannot be used | yes |
| older than its backup | the password or key is wrong for the vault file, and its backup, or one that was moved aside, says it is a later version | no |
| changed on disk | something else wrote the vault file since it was opened; the vault file is not touched | — |
| outcome unknown | the answer to replacing the vault file was lost: it is the previous version or the new one (after several, any of them) | — |
| password too short | a new password has fewer than 8 characters (section 2); nothing is changed | — |
| not enough memory | the KDF needs more memory than is available now; not started | — |
| out of memory | the KDF's memory could not be allocated | — |
| unsafe folder | the vault's folder, or one above it, belongs to another user or others can write to it | — |
| no private disk | the vault's disk does not keep who may open a file | — |
| not a file | a folder, a link, a FIFO or a device is in the place of a vault file | the vault file: yes |
| keyring slot present | adding a keyring slot to a vault that has one (replacing needs the password) | — |
| security key present, too many security keys, name not allowed, name taken, credential not allowed | adding or renaming a security key; the vault is unchanged | — |
| weaker parameters | a password change would lower the Argon2id parameters without asking for it | — |
| too large | a change would break a limit; the vault is unchanged | — |
| I/O (with the step) | the file system failed at that step | — |

No error carries a secret, an entry name or bytes of the file, so it can be logged and shown as it
is. A path, which can hold the user's name, is in no message, source or `Debug` form: *unsafe folder*
carries the folder as a value of its own, for the interface to show.

## 11. Memory

- The vault key, every KEK, every keyring key, every security key's secret and every secret value live in heap allocations of
  their exact size that are wiped when dropped (`zeroize`, `secrecy`); their `Debug` prints
  `[redacted]` and they have no `Display`, `Clone` or `serde` implementation.
- Transient plaintext is wiped too: the encoded contents (in a buffer that wipes every allocation
  it leaves behind when it grows), the decrypted body, Argon2's working memory (allocated by the
  crate, wiped before it is freed) and its BLAKE2b state, and the copy of the vault key a slot is
  encrypted in. The contents' encoder and decoder are written for this one structure: the
  decoder copies each secret once, from the decrypted body into its final allocation, and wipes
  whatever it copied before refusing (an entry decoded before a later one fails is dropped, and
  so wiped); no generic decoder buffers any part of the contents.
- **One copy is not wiped**: `hpke` 0.15's `DeriveKeyPair` leaves the private key of a security key's slot
  behind on the stack, once for each time a slot is opened or its public key is computed, until something
  else is written there. It opens that slot, like the secret it is made from.
- Names, notes and user names are ordinary strings: they are shown in the interface
  without being revealed.
- **What an open vault holds.** From unlocking until it is locked, an open vault has **every** secret of
  its contents decrypted in memory, and the vault key with them. Locking the vault (by hand, after the
  idle time, when the screen locks) drops and wipes them all.
- **No page locking** (`mlock`, `VirtualLock`), so what an open vault holds can reach the swap. Locking
  pages would cover only some of the copies: the secrets sit in ordinary heap pages
  shared with other data, the interface toolkit holds its own copy of a revealed password, and hibernation writes memory to disk whatever is locked. Windows lets a process lock
  only a little below its minimum working set, and locks do not nest on any system: unlocking one
  secret unlocks every other on its page. A partial lock would promise
  more than it keeps. Argon2's working memory is another matter: its 256 MiB are over the default
  `RLIMIT_MEMLOCK` (8 MiB), and it is wiped as soon as the key is derived. What protects the secrets is
  that the vault is locked when it is not used and that what is dropped is wiped; swap should
  be encrypted (Fedora's default zram swap never reaches the disk; macOS encrypts its swap; Windows' page file is encrypted only if the disk is). Disabling
  core dumps and ptrace (`PR_SET_DUMPABLE` 0) while the vault is open is the main process's job
  (ARCHITECTURE 2.1).

## 12. What this format does not protect

- **Anyone who can write the user's data folder** can replace the vault with another one, or with
  an older version of itself. A rollback is noticed only while Asya Connect has the vault open
  (*changed on disk*), or when a newer backup was left beside it (section 9.3), which is meant for
  restores and accidents: the backup's header proves nothing, and who can replace the vault file can
  replace the backup too. Such an attacker runs as the user and is out of scope (ARCHITECTURE
  10.4).
- **Who wrote it, to a security key.** Somebody who once had an old version open, and can write the vault
  file, can put a vault of their own making in its place that the user's security key opens (section 3.4).
  They choose what is in it, so a connection could be given a password of theirs, and what the user adds
  afterwards is readable to them if they can read the file. With the password the same holds for whoever
  knows it.
- **What the file reveals without a key**: that it is an Asya Connect vault, its id, how often it
  was saved, whether the keyring can open it, how many security keys can, the name the user gave each of
  them, their credential ids and salts, the Argon2id parameters, and the size of the contents
  (so roughly how many credentials it holds). Nothing else: the entries' names, kinds and notes are
  encrypted. A credential id tells nothing about the key's maker or owner; somebody who holds the
  file, a security key and its PIN can find out whether they belong together. The names are in the clear because
  "Touch Blue key" is said before the vault is open.
- **A stolen security key with its PIN** opens the vault file, like a stolen password. Without the PIN it
  does not: the key blocks itself after 8 wrong tries at most.
- **A key that lies.** A security key that gives its secret without a PIN, or a counterfeit, is not
  noticed beyond what it says about itself: its attestation is not asked for, as it would identify the
  user's key and need a list of makers.
- **A future quantum computer** could compute a private key from an X25519 public key. The file's
  strangers never see one: it is in the encrypted contents, and the encapsulated key alone does not
  name it. Somebody who once opened an old copy has the public keys, and could with such a machine
  open later versions; HPKE's post-quantum key encapsulation is still a draft.
- **A removed way to open the vault** still opens any copy taken before it was removed (a backup
  of the home folder, an old disk), to the contents of then. A password change replaces the vault
  key (section 8.3), and so do replacing and removing the keyring slot (section 8.2), so such a
  copy is useless for anything saved afterwards. Adding a keyring slot keeps the vault key: no
  earlier copy has that slot. The same holds for removing and adding a security key (section 8.6). A
  keyring key copied out of the Secret Service while it was in use
  opens every version written while its slot is in place; replacing or removing the slot ends
  that for later versions.

## 13. Test vectors

`crates/vault/tests/vectors/*.json`, each with its inputs (password, Argon2id parameters, salt,
vault id, generation, vault key, keyring key, security keys, every nonce, the entries) and the expected
values: the password KEK, each slot's associated data, each security key's public key and sealed key, the
contents' CBOR and the whole file.

| Vector | What it covers |
| --- | --- |
| `v1-empty` | a new vault: password slot only, no entries |
| `v1-password-only` | password slot only; a password and an SSH key with every optional field absent |
| `v1-password-and-keyring` | both slots; every kind with every optional field, notes with a line break, a non-ASCII password and name, the largest timestamp |
| `v1-negative` | files that must be refused, each with its reason (`wrong_password`, `checksum_mismatch`, `authentication_failed`, `unsupported_version`, `invalid_contents`…): built from `v1-password-only` by a named change (a flipped byte with or without the checksum recomputed, a cut, version 0 and 2, and contents encrypted properly but not canonical: keys out of order, an indefinite length, a long head, a tag, empty notes present, a direction override in a name, an entry that says `hosts`, a trailing byte), with one control case that opens |
| `v1-security-keys` | all three kinds of slot; two security keys with credential ids of 64 and 16 bytes and a name beyond ASCII; the secret of each and HPKE's `ikmE` are inputs |
| `v1-negative-security-keys` | files with security key slots that must be refused, built from `v1-security-keys`: slots malformed or repeated, a name changed or not allowed, a salt, credential, encapsulated or wrapped key changed (`wrong_security_key`), a slot id changed (`no_security_key_slot`), records that are not those of the slots; some are opened with a security key instead of the password (`security_key`); two control cases open |
| `export-v1` | an export (section 14): an entry of every kind, a password beyond ASCII |
| `export-v1-negative` | exports that must be refused, each with its reason: every field of the header changed, cut files, contents that are not canonical, an entry that says `hosts`, a security key's record; one control case opens |

The vectors use tiny Argon2id parameters (64 to 512 KiB) and are marked
`"test_parameters": true`. A real reader refuses them (*parameters rejected*); only the crate's
own test accepts them, through a reading policy that exists only in its test build. Timestamps
above 2^53 are written as decimal strings, which JavaScript would otherwise round.

They were computed by `check.mjs` in the same folder, an implementation of this document that
shares no code with the crate (Argon2id, ChaCha20-Poly1305, HMAC and X25519 from Node's OpenSSL; HChaCha20,
BLAKE2b, HPKE and the deterministic CBOR encoder written from their specifications, each checked
against its published test vector first). It also has its own reader, which follows section 5
with a generic CBOR decoder, the contents' schema and the deterministic-encoding comparison: it
opens every positive vector and refuses every negative one for the reason the vector names.
`node crates/vault/tests/vectors/check.mjs` checks them again (Node 24.7 or later; CI runs it);
the crate's tests `vectors::matches_the_vectors` (rebuilds every expected value from the inputs
and opens each file with its password, its keyring key and its security keys) and
`vectors::refuses_the_negative_vectors_for_their_reasons` check the crate against the same
files.

## 14. Exports

Format version **1** of a file of its own: credentials taken out of a vault on purpose, to bring them to
another computer or to keep them elsewhere. It is not a vault, for three reasons: a vault has one owner, an
id, ways in and a history, and none of that should leave with a few credentials; a program that took an
export for a vault would start to save into it; and a format without slots has less that can be wrong. What
is encrypted in it is the vault's own contents format, read by the same reader with the same limits.

There is no export in the clear.

### 14.1 Layout

```
offset  size  field
     0     8  magic            "ASYCEXP" 0x00  (41 53 59 43 45 58 50 00)
     8     2  format version   1
    10     2  flags            0
    12     1  Argon2 version   0x13
    13     4  memory           in KiB
    17     4  passes
    21     4  lanes
    25    16  salt             random
    41    24  nonce            random
    65     4  body length      L = length of the ciphertext + 16
    69     L  body             the ciphertext, then its 16-byte tag
     …    32  checksum         BLAKE2b-256 of every byte before it
```

The key is Argon2id of the **export's own password** (section 2, with the bounds of section 6), used for
this one message. The body is XChaCha20-Poly1305 under it, with the first 69 bytes as associated data. It
decrypts to the contents of section 4 with the key `entries` alone; `security_keys` in it is refused. The
entries keep their ids there, which only tell them apart. The envelope of section 3.1 holds here too.

Without the password the file says that it is an export of Asya Connect, what its password costs to guess,
and its size. It does not say which vault it came from.

### 14.2 Reading

In this order, stopping at the first failure: the file is at most 64 MiB (*too large*); fewer than 8 bytes of
the magic, or fewer than 42 bytes in all, *truncated*; another magic, *not an export*; *checksum*; version 0
*malformed*, above 1 *unsupported version*; a header that ends early, *truncated*; flags, Argon2 version or
body length that are not as above, *malformed*; the Argon2id parameters out of bounds, *parameters
rejected*, before any derivation; the tag, *wrong password* (or a file changed on purpose); the contents,
*invalid contents*.

An export can be anybody's, who then chose its password and everything in it. So what is taken from it also
has to pass the **writer's** text rule (section 4.2), every credential gets a new id, and none takes the
place of one in the vault unless the user says so for that name. An import is done whole or not at all.

Where a name is taken, the user is told which differ: the user name, the secret (with its kind and what
belongs to it) and the notes. To replace replaces all three and keeps the vault's id, name and time of
creation. What was replaced stays in the memory of the open vault for one *Undo*, until the vault is locked.
Answers count only for the reading of the file they were given for. The names offered instead of taken ones
are found in a time that grows with their number and not with its square, however they were chosen.

### 14.3 Writing

Asya Connect asks for the vault's own password first, though the vault is open: an export takes every
secret away at once. The export's password is a new one in the sense of section 2. The file is written for the user alone where the folder allows that, whole or not at
all, and never in the place of the vault or of a file beside it (section 9). Where the folder does not allow
it, as on a memory stick or in a folder that others may write to, the user is told that others may read the
file and that only its password protects it.
