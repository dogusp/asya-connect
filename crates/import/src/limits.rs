//! The bounds every import keeps, whatever the file says (ARCHITECTURE 3.3). An imported file
//! may be written by an attacker: each bound turns a hostile size, count or depth into a typed
//! error or a reported skip, never into unbounded memory or time.

/// The largest file read, in bytes. mRemoteNG files of several thousand connections are a few
/// MiB; anything larger is refused before it is parsed.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// The most files one import reads (`.rdp` and Remmina files come one connection per file).
pub const MAX_FILES: usize = 10_000;

/// The most bytes all the files of one import hold together.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// The most folders and connections one import makes together: the size of a source
/// (ARCHITECTURE 3.1).
pub const MAX_ITEMS: usize = 100_000;

/// The deepest folder an import makes, counted from the folder it is imported into: the
/// nesting a source allows (ARCHITECTURE 3.1).
pub const MAX_FOLDER_DEPTH: usize = 32;

/// The deepest XML element nesting read: an mRemoteNG folder is one element, so this leaves
/// room for [`MAX_FOLDER_DEPTH`] folders and the document's own levels.
pub const MAX_XML_DEPTH: usize = 48;

/// The most XML elements one document holds.
pub const MAX_XML_ELEMENTS: usize = 1_000_000;

/// The most attributes one XML element holds (an mRemoteNG node has about 200).
pub const MAX_XML_ATTRIBUTES: usize = 1024;

/// The most attributes one document holds together: a full 16 MiB mRemoteNG file has about
/// 700,000 (its settings are written out at every node), and each one read takes memory of its
/// own, however short it is.
pub const MAX_XML_TOTAL_ATTRIBUTES: usize = 1_000_000;

/// The most bytes one XML document takes in memory while it is read, beside the file itself: each
/// element and attribute with its own overhead, and every value that had to be copied. They are
/// counted as the tree grows, so a file of nothing but tiny parts is refused long before it is
/// read in. Reckoned from the sizes of the parts, a full file of real connections takes about
/// 40 MiB as mRemoteNG writes it, and about 80 MiB as Remote Desktop Manager does.
pub const MAX_XML_TREE_BYTES: usize = 128 * 1024 * 1024;

/// The longest single value (an attribute, an element's text, an INI or CSV value, a JSON
/// string), in bytes. Every value the model keeps is far shorter; this bounds what is held while
/// reading. One text is longer: the whole encrypted list of an mRemoteNG file with full-file
/// encryption, which may take all of [`MAX_FILE_BYTES`].
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// The most keys one `.rdp` or Remmina file holds.
pub const MAX_KEYS: usize = 4096;

/// The most fields read of one Remote Desktop Manager entry; an entry with more is skipped, as
/// its settings cannot all be told.
pub const MAX_ENTRY_FIELDS: usize = 4096;

/// The most fields, and objects with fields in them, read of all the entries of one Remote Desktop
/// Manager file together.
pub const MAX_TOTAL_FIELDS: usize = 1_000_000;

/// The longest name looked at for a connection, a folder or a jump host, in bytes: four times
/// the longest name the model keeps. A longer one is cut to its first
/// [`MAX_RAW_NAME_CHARS`] characters, and no jump host is found by it.
pub const MAX_RAW_NAME_BYTES: usize = 1024;

/// How much is kept of a name longer than [`MAX_RAW_NAME_BYTES`], in characters.
pub const MAX_RAW_NAME_CHARS: usize = 512;

/// The longest secret carried (a password or a passphrase), in bytes: the vault's limit for a
/// secret value (docs/VAULT-FORMAT.md 4.1).
pub const MAX_SECRET_BYTES: usize = 16_384;

/// The most secrets one import carries: as many entries as a vault holds (docs/VAULT-FORMAT.md
/// 4.1). A credential past it is reported, not carried.
pub const MAX_SECRETS: usize = 10_000;

/// The most bytes all the secrets of one import hold together: half of a vault's file.
pub const MAX_SECRETS_BYTES: usize = 32 * 1024 * 1024;

/// The most bytes the connections, folders and notes of one import take together, each with its
/// text. An inherited or shared value (an mRemoteNG folder's description, an `ssh_config`
/// `Host *` block) is written once in the file and kept by every connection that uses it, so a small file could
/// otherwise become gigabytes. A connection past it is skipped and reported.
pub const MAX_KEPT_BYTES: usize = 256 * 1024 * 1024;

/// The most PBKDF2 iterations one import spends on opening mRemoteNG passwords: each encrypted
/// value has its own salt, so a file of many values at mRemoteNG's highest setting (50,000)
/// could otherwise take minutes. 2^25 iterations of HMAC-SHA1 took about 10 seconds in a release
/// build on an AMD Ryzen AI 9 HX 370 (3.3 million a second, 2026-12-22): enough for 3,300
/// passwords at 10,000 rounds, 33,000 at 1,000. Passwords past the budget are reported, not
/// opened.
pub const MAX_KDF_ITERATIONS: u64 = 1 << 25;

/// The most notes kept for one connection or folder; past it, one note counts the rest.
pub const MAX_NOTES_PER_ITEM: usize = 64;

/// The most notes about the whole file.
pub const MAX_FILE_NOTES: usize = 512;

/// The most skipped items listed one by one; past it, [`crate::Import::skipped_unlisted`]
/// counts the rest.
pub const MAX_SKIPPED_LISTED: usize = 10_000;

/// The longest text quoted from a file in a report ([`crate::Label`]), in characters.
pub const MAX_LABEL_CHARS: usize = 128;
