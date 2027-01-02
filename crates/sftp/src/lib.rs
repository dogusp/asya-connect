//! Asya Connect's SFTP client: version 3 (draft-ietf-secsh-filexfer-02), with the extensions of
//! OpenSSH's `PROTOCOL` that it uses. It runs in the session's worker, over an SSH channel
//! (docs/SSH.md sections 2.3 and 9.1).
//!
//! - [`wire`] turns bytes into types and back. It does no I/O and is fuzzed.
//! - [`Client`] owns the stream: one future that sends requests, matches answers to them and keeps the
//!   time limits.
//! - [`Files`] is what everybody else holds: [`Listing`]s, [`Download`]s, [`Upload`]s and the single
//!   requests.
//!
//! # A hostile server
//!
//! Every length, count, id, name and order is taken for a lie until it was checked, and everything is
//! bounded before it is allocated:
//!
//! | What | Bound |
//! | --- | --- |
//! | One packet | [`wire::MAX_PACKET`], in one buffer that is used again |
//! | Requests without an answer | 64 or 4 MiB for a transfer, two transfers, 256 in all |
//! | A download nobody reads | the same 4 MiB: no more is asked for until it is read |
//! | A folder | one answer at a time; the next is asked for with the next page |
//! | Open handles | two transfers and eight listings |
//! | Silence | 30 seconds for an answer, and for the server to take what is sent |
//!
//! What breaks the protocol (an answer nobody asked for, more data than asked for, a name with a
//! slash) ends the client with [`SftpError`]: after it nothing the server says can be matched to a
//! question. What the server refuses is a [`FileError`] of that one request. Neither holds what is in
//! a file, and a server's words are in it as [`ServerText`] only, which is plain.
//!
//! Somebody else who may write in the same folder on the server is no friend either. A path can lead to
//! another file each time it is used, and version 3 cannot open one without following a link. So
//! [`Files::put`] goes on only with the file it knows again, and [`Files::set`] changes what a link leads
//! to only when told; each says what it cannot rule out.
//!
//! # Dropping
//!
//! Everything can be dropped at any moment. A request that was not sent yet is never sent; the answer
//! to one that was is read and thrown away; and a handle is closed on the server as soon as nothing
//! uses it, also one that arrives after nobody waits for it any more.
//!
//! # Use
//!
//! ```no_run
//! # async fn example<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
//! #     stream: S,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use asya_connect_sftp::{Client, ClientLimits};
//!
//! let (client, server) = Client::start(stream, ClientLimits::default()).await?;
//! let (files, requests) = client.files();
//! // `client.run(requests)` is polled beside everything else; here, with what follows.
//! let work = async move {
//!     let home = files.real_path(b".").await?;
//!     let mut listing = files.list(&home).await?;
//!     let page = listing.next(256).await?;
//!     Ok::<_, asya_connect_sftp::FileError>((page, server))
//! };
//! # let _ = (client.run(requests), work);
//! # Ok(())
//! # }
//! ```

mod client;
mod download;
mod entry;
mod error;
mod files;
mod frames;
mod handle;
mod job;
mod listing;
mod upload;
mod window;
pub mod wire;

pub use client::{Client, ClientLimits, Limits, ServerInfo};
pub use download::Download;
pub use entry::{Entry, Kind, LinkTo, Mark, Partial};
pub use error::{FileError, ServerText, SftpError};
pub use files::{Files, Renamed};
pub use job::Job;
pub use listing::{Listing, Page};
pub use upload::{Finished, Upload};
pub use wire::Extensions;

/// The largest file that is read or written, 16 TiB (docs/SSH.md section 9.3).
pub const MAX_FILE: u64 = 16 << 40;
