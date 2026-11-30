//! A tape archive (tar) reader and header writer for untrusted input, in safe
//! Rust.
//!
//! ferrotape is in early development. Its API is not yet stable.
//!
//! It reads the tar formats in use: POSIX ustar and pax, GNU, and pre-POSIX
//! v7. It reads an archive as GNU tar, bsdtar, Go's `archive/tar` and
//! Python's `tarfile` read it, and refuses one they read differently.
//! [`Level::Compatible`] states the one exception. The writer encodes ustar
//! headers, preceded by pax records for what ustar cannot hold. ferrotape
//! parses and serializes. It never touches a filesystem, and has no `unsafe`
//! code and no dependencies.
//!
//! # Reading
//!
//! A [`Reader`] reads an archive from any [`Read`](std::io::Read): a file, a
//! decompressor, another archive's member. [`Reader::next_entry`] yields each
//! member as an [`Entry`], the long names and pax records that describe it
//! already applied. [`Reader::read_entry`] reads its data whole, up to a
//! limit, and [`Reader::data`] reads it as a [`Read`](std::io::Read):
//!
//! ```no_run
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let file = std::fs::File::open("archive.tar")?;
//! let mut reader = ferrotape::Reader::new(file);
//! while let Some(entry) = reader.next_entry()? {
//!     // A sparse member's data can be far larger than the archive, so
//!     // what is held is bounded: a member over 16 MiB is refused.
//!     let data = reader.read_entry(16 << 20)?;
//!     println!("{}: {} bytes", entry.path().escape_ascii(), data.len());
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```
//!
//! A refused archive fails with an [`Error`], whose [`ErrorKind`] names the
//! rule the archive breaks and whose offset says where. Where the reader
//! refuses an archive that some other reader reads, the kind's documentation
//! says what the readers disagree about. [`differences`] lists every kind of
//! archive on which ferrotape reads otherwise than one of the four. Every
//! allocation an archive can drive has a ceiling: the [`Limits`] set on the
//! reader, and the limit a caller passes to [`Reader::read_entry`] and
//! [`Reader::finish`].
//!
//! # A destination of the caller's
//!
//! The caller decides what a member becomes: a file on disk, an object in a
//! store, an entry in an in-memory filesystem. Here the regular files go
//! into a map, and paths that would leave a directory are refused:
//!
//! ```
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::collections::BTreeMap;
//! use std::error::Error;
//! use std::io::Read;
//!
//! use ferrotape::{EntryKind, Reader};
//!
//! /// The regular files of an archive, by path.
//! fn files(archive: impl Read) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, Box<dyn Error>> {
//!     let mut reader = Reader::new(archive);
//!     let mut files = BTreeMap::new();
//!     while let Some(entry) = reader.next_entry()? {
//!         let path = entry.path().to_vec();
//!         if !beneath(&path) {
//!             return Err(format!("{} leaves the destination", path.escape_ascii()).into());
//!         }
//!         match entry.kind() {
//!             // Each file is held whole, and one larger than 16 MiB is refused.
//!             EntryKind::File => {
//!                 let data = reader.read_entry(16 << 20)?;
//!                 files.insert(path, data);
//!             }
//!             // A hard link names an earlier file, whose data it shares.
//!             EntryKind::HardLink => {
//!                 let target = entry.link_target();
//!                 let Some(data) = files.get(target).cloned() else {
//!                     let (path, target) = (path.escape_ascii(), target.escape_ascii());
//!                     return Err(format!("{path} links to {target}, no earlier file").into());
//!                 };
//!                 files.insert(path, data);
//!             }
//!             // Directories, symbolic links, devices and FIFOs hold no data.
//!             _ => {}
//!         }
//!     }
//!     // The rest of the stream, so that a decoder beneath checks its trailer.
//!     reader.finish(1 << 20)?;
//!     Ok(files)
//! }
//!
//! /// Whether `path` stays beneath the directory it is read into: relative,
//! /// with no `..` component.
//! fn beneath(path: &[u8]) -> bool {
//!     !path.starts_with(b"/") && path.split(|&byte| byte == b'/').all(|part| part != b"..")
//! }
//! # use ferrotape::{Header, Writer};
//! # let mut writer = Writer::new(Vec::new());
//! # writer.append(&Header::directory("docs/"), std::io::empty())?;
//! # writer.append(&Header::file("docs/a.txt", 2), &b"hi"[..])?;
//! # writer.append(&Header::hard_link("docs/b.txt", "docs/a.txt"), std::io::empty())?;
//! # let held = files(&writer.finish()?[..])?;
//! # assert_eq!(held.len(), 2);
//! # assert_eq!(held.get(&b"docs/b.txt"[..]), Some(&b"hi".to_vec()));
//! # let mut writer = Writer::new(Vec::new());
//! # writer.append(&Header::file("docs/../../a.txt", 2), &b"hi"[..])?;
//! # assert!(files(&writer.finish()?[..]).is_err());
//! # let mut writer = Writer::new(Vec::new());
//! # writer.append(&Header::directory("docs/"), std::io::empty())?;
//! # writer.append(&Header::hard_link("docs/b.txt", "docs/"), std::io::empty())?;
//! # let refused = files(&writer.finish()?[..]).expect_err("a link to no earlier file");
//! # assert_eq!(refused.to_string(), "docs/b.txt links to docs/, no earlier file");
//! # let mut writer = Writer::new(Vec::new());
//! # writer.append(&Header::hard_link("b.txt", "a.txt"), std::io::empty())?;
//! # writer.append(&Header::file("a.txt", 2), &b"hi"[..])?;
//! # assert!(files(&writer.finish()?[..]).is_err());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```
//!
//! A compressed archive is read through its decoder, from a crate of its own,
//! such as `flate2`'s `GzDecoder` for gzip. [`Reader::finish`] reads on to the
//! end of the stream, so the decoder compares the check that closes it.
//!
//! # Sparse files
//!
//! A sparse member stands for a file with holes, as GNU tar writes one with
//! `--sparse` and bsdtar by default. [`Reader::data`] delivers that file,
//! the holes as zeros. [`Entry::size`] is its size, which can be far more
//! than the archive holds: up to 2<sup>60</sup> - 1 bytes. A caller that
//! copies data to a file checks the size first, or writes the holes as holes.
//! [`Entry::sparse`] gives the map, and [`Reader::stored_data`] the stored
//! regions alone, each to be placed at its offset.
//!
//! ```no_run
//! # #[cfg(feature = "std")]
//! # mod example {
//! use std::fs::File;
//! use std::io::{self, Read, Seek, SeekFrom};
//!
//! /// Writes the current member's data to `file`, a new one, a sparse
//! /// member's holes left as holes.
//! fn extract<R: Read>(
//!     reader: &mut ferrotape::Reader<R>,
//!     entry: &ferrotape::Entry,
//!     file: &mut File,
//! ) -> io::Result<()> {
//!     let Some(map) = entry.sparse() else {
//!         io::copy(&mut reader.data(), file)?;
//!         return Ok(());
//!     };
//!     let mut stored = reader.stored_data();
//!     for region in map.regions() {
//!         file.seek(SeekFrom::Start(region.offset()))?;
//!         io::copy(&mut (&mut stored).take(region.length()), file)?;
//!     }
//!     // The file ends at its real size, past any hole after the last region.
//!     file.set_len(map.real_size())
//! }
//! # }
//! ```
//!
//! A map is read only in the shapes the reference readers extract alike, and
//! at [`Level::Strict`] only in GNU's old form (typeflag `S`): see
//! [`SparseFlaw`].
//!
//! # Settings
//!
//! A [`Level`] says whose readings an archive must agree with to be read.
//! [`Level::Strict`], the default, counts every reader in wide use, the Rust
//! tar crates among them, and suits archives from sources the caller does
//! not control. [`Level::Compatible`] counts the four reference readers and
//! POSIX, and no others, and suits archives a trusted publisher vouches for.
//! It reads two kinds of member the four extract differently, which its
//! documentation states.
//!
//! [`GlobalHeaders`] says what is done with a global extended header, which
//! one family of readers applies to every later member and the other
//! ignores. The default refuses one holding any record but `comment`. The
//! others apply it as GNU tar and Python do, or apply nothing, as Go does. In
//! every mode its records reach the caller through [`Entry::global`].
//!
//! ```
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), ferrotape::Error> {
//! # let archive: &[u8] = &[0; 1024];
//! use ferrotape::{GlobalHeaders, Level, Reader};
//!
//! let mut reader = Reader::new(archive)
//!     .with_level(Level::Compatible)
//!     .with_global_headers(GlobalHeaders::Defer);
//! # assert!(reader.next_entry()?.is_none());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```
//!
//! A source that can seek, such as a file, can be read with
//! [`Reader::seeking`]. It passes over the data the caller does not read,
//! rather than reading it. [`Entry::data_offset`] says where each member's
//! data lies.
//!
//! # Without I/O
//!
//! A [`Reader`] is a [`Decoder`] driven over a [`Read`](std::io::Read). The
//! decoder performs no I/O: it says what it needs next, the stream's next
//! bytes or bytes to pass over, and its caller moves them. A source that a
//! `Read` does not fit is read by driving a decoder directly. Such a source is
//! an asynchronous stream, a buffer an interrupt fills, or an archive in
//! memory in a build without `std`. The decoder counts every byte, and itself
//! frames each member's data and the padding after it. A driver never
//! computes a size or an offset, and every rule and limit applies as it does
//! in a reader.
//!
//! Here a decoder is driven over a source whose reads complete later, a
//! socket or a pipe in an asynchronous runtime:
//!
//! ```
//! use std::error::Error;
//!
//! use ferrotape::{Chunk, Decoder, Entry, Step};
//!
//! /// A source whose reads complete later.
//! trait Source {
//!     async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
//! }
//!
//! /// The next member, whatever of the last one's data was not read passed
//! /// over, or `None` at the end of the archive.
//! async fn next_entry(
//!     decoder: &mut Decoder,
//!     source: &mut impl Source,
//! ) -> Result<Option<Entry>, Box<dyn Error>> {
//!     let mut scratch = [0; 4096];
//!     loop {
//!         match decoder.step()? {
//!             Step::Read(buf) => {
//!                 let got = source.read(buf).await?;
//!                 decoder.filled(got);
//!             }
//!             Step::Skip(count) => {
//!                 let want =
//!                     usize::try_from(count).map_or(scratch.len(), |c| c.min(scratch.len()));
//!                 let got = source.read(&mut scratch[..want]).await?;
//!                 decoder.skipped(got as u64);
//!             }
//!             Step::Entry(entry) => return Ok(Some(entry)),
//!             Step::End => return Ok(None),
//!         }
//!     }
//! }
//!
//! /// Reads the current member's data whole, refusing one larger than
//! /// `limit`: a sparse member's data can be far larger than the archive.
//! async fn read_data(
//!     decoder: &mut Decoder,
//!     source: &mut impl Source,
//!     limit: u64,
//! ) -> Result<Vec<u8>, Box<dyn Error>> {
//!     let size = decoder.data_remaining();
//!     if size > limit {
//!         return Err(format!("a member of {size} bytes, over the limit of {limit}").into());
//!     }
//!     let mut out = Vec::new();
//!     let mut buf = [0; 8192];
//!     loop {
//!         match decoder.data()? {
//!             Chunk::Read(count) => {
//!                 let want = usize::try_from(count).map_or(buf.len(), |c| c.min(buf.len()));
//!                 let got = source.read(&mut buf[..want]).await?;
//!                 out.extend_from_slice(&buf[..got]);
//!                 decoder.data_read(got as u64);
//!             }
//!             Chunk::Zeros(count) => {
//!                 let count = usize::try_from(count).map_or(buf.len(), |c| c.min(buf.len()));
//!                 out.resize(out.len() + count, 0);
//!                 decoder.data_read(count as u64);
//!             }
//!             Chunk::End => return Ok(out),
//!         }
//!     }
//! }
//! # struct Slice<'a>(&'a [u8]);
//! # impl Source for Slice<'_> {
//! #     async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
//! #         std::io::Read::read(&mut self.0, buf)
//! #     }
//! # }
//! # fn block_on<F: std::future::Future>(future: F) -> F::Output {
//! #     let mut future = std::pin::pin!(future);
//! #     let mut context = std::task::Context::from_waker(std::task::Waker::noop());
//! #     loop {
//! #         if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut context) {
//! #             return out;
//! #         }
//! #     }
//! # }
//! # let mut archive = Vec::new();
//! # for (path, data) in [("a.txt", &b"hi"[..]), ("b.txt", b"bye")] {
//! #     archive.extend(ferrotape::Header::file(path, data.len() as u64).encode()?);
//! #     archive.extend(data);
//! #     archive.resize(archive.len().next_multiple_of(512), 0);
//! # }
//! # archive.extend([0; 1024]);
//! # block_on(async {
//! #     let mut decoder = Decoder::new();
//! #     let mut source = Slice(&archive);
//! #     let a = next_entry(&mut decoder, &mut source).await?.expect("a.txt");
//! #     assert_eq!(a.path(), b"a.txt");
//! #     let b = next_entry(&mut decoder, &mut source).await?.expect("b.txt");
//! #     let data = read_data(&mut decoder, &mut source, 16 << 20).await?;
//! #     assert_eq!((b.path(), &data[..]), (&b"b.txt"[..], &b"bye"[..]));
//! #     assert!(next_entry(&mut decoder, &mut source).await?.is_none());
//! #     Ok::<(), Box<dyn Error>>(())
//! # })?;
//! # Ok::<(), Box<dyn Error>>(())
//! ```
//!
//! [`Decoder`]'s documentation shows an archive in memory read without
//! `std`.
//!
//! # Writing
//!
//! A [`Header`] describes a member to write: one constructor for each kind of
//! member, and a method for each field. [`Header::encode`] writes it as a
//! POSIX ustar header block, preceded by a pax extended header for whatever
//! the block cannot hold exactly. It refuses, with a [`HeaderError`], a header
//! that would not read back as set at [`Level::Compatible`]. A [`Writer`]
//! appends each member's header and data to any [`Write`](std::io::Write), and
//! ends the archive:
//!
//! ```
//! # #[cfg(feature = "std")]
//! # fn main() -> Result<(), ferrotape::WriteError> {
//! use ferrotape::{Header, Timestamp, Writer};
//!
//! let mut header = Header::file("notes.txt", 5);
//! header
//!     .set_owner(1000, 1000)
//!     .set_mtime(Timestamp::new(1_700_000_000, 250_000_000).expect("a time"));
//! let mut writer = Writer::new(Vec::new());
//! writer.append(&header, &b"hello"[..])?;
//! let archive = writer.finish()?;
//! # assert_eq!(archive.len(), 6 * 512);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "std"))]
//! # fn main() {}
//! ```
//!
//! An archive is rewritten member by member with `Header::try_from(&entry)`,
//! the header of a member as it was read. It refuses, with a
//! [`FromEntryError`], a member with something a header does not hold.
//!
//! Every header the writer encodes is one the reader reads back as set, at
//! [`Level::Compatible`] and in every global-header mode. At
//! [`Level::Strict`], the reader refuses one kind: a member whose mode has
//! setuid, setgid or sticky beside an access control list
//! ([`ErrorKind::SpecialBitsWithAcl`]). The writer writes such a member as GNU
//! tar does.
//!
//! Paths, link targets and owner names are the archive's bytes. The caller
//! decides which paths are acceptable (an absolute one, or one with a `..`
//! component), and everything about writing members to a filesystem. That
//! includes what an archive holding two members at one path becomes: the
//! reader yields both.
//!
//! # Features
//!
//! `std`, on by default, holds what reads and writes through `std::io`, and
//! what converts a time to the system's:
//!
//! - [`Reader`] and [`Data`]
//! - [`Writer`] and [`WriteError`]
//! - The conversions of [`Error`] and `WriteError` into `io::Error`
//! - The conversions between [`Timestamp`] and `SystemTime`, and their
//!   [`TimeRangeError`]
//!
//! Without it, the library needs only `core` and `alloc`. It reads archives
//! through [`Decoder`] and encodes headers with [`Header::encode`], and
//! everything else is the same.

// Without the `std` feature, the library builds on `core` and `alloc` alone.
#![cfg_attr(not(feature = "std"), no_std)]
// Archives come from sources the caller does not control, so a panic in library
// code is a decision made where the code is written rather than a finding a
// fuzzer reports later. Each lint below names a way to panic, or to compute a
// wrong length silently. A site that genuinely cannot fail and is clearer
// written directly has `#[expect(..., reason = "...")]` on the smallest
// item that holds it, with the reason stating the invariant. Tests are exempt:
// there a panic is how a check fails.
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]
// What the standard library re-exports from `core` and `alloc` is named at its
// source, so the library's use of `std` is confined to I/O and visible where it
// occurs.
#![cfg_attr(
    not(test),
    deny(
        clippy::alloc_instead_of_core,
        clippy::std_instead_of_alloc,
        clippy::std_instead_of_core,
    )
)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod decoder;
pub mod differences;
mod encode;
mod entry;
mod error;
mod escaped;
mod from_entry;
mod header;
mod parser;
mod pax;
#[cfg(feature = "std")]
mod reader;
mod settings;
mod sparse;
#[cfg(feature = "std")]
mod writer;

pub use decoder::{Chunk, Decoder, Step};
pub use encode::{Header, HeaderError, TextField};
#[cfg(feature = "std")]
pub use entry::TimeRangeError;
pub use entry::{Entry, EntryKind, Timestamp};
pub use error::{
    Error, ErrorKind, HeaderField, Keyword, Metadata, Numeric, PaxFraming, SparseFlaw, Truncation,
};
pub use from_entry::FromEntryError;
pub use pax::{AclRecords, PaxRecords, Records, Xattrs};
#[cfg(feature = "std")]
pub use reader::{Data, Reader};
pub use settings::{GlobalHeaders, Level, Limits};
pub use sparse::{Region, Sparse};
#[cfg(feature = "std")]
pub use writer::{WriteError, Writer};

// The README's examples are compiled as doctests, so they keep to the API.
// They read and write through `std::io`.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
