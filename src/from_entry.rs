//! A header to write, made from a member as it was read.

use alloc::vec::Vec;
use core::fmt;

use crate::encode::{self, Header};
use crate::entry::{Entry, EntryKind};
use crate::error::Keyword;
use crate::escaped::Escaped;
use crate::pax;
use crate::sparse;

impl TryFrom<&Entry> for Header {
    type Error = FromEntryError;

    /// The header of a member as `entry` reports it, for an archive rewritten
    /// member by member. [`Reader::data`](crate::Reader::data) delivers the
    /// data that goes with it.
    ///
    /// [Encoded](Header::encode), and read back at
    /// [`Level::Compatible`](crate::Level::Compatible), it reports what
    /// `entry` does. That is the kind, path, link target, size, mode, owner,
    /// times and device numbers, and the extended attributes and other pax
    /// records. Something a header cannot hold is refused here, and a value
    /// the writer does not write is refused when the header is encoded. What
    /// changes is how the archive spells it:
    ///
    /// - The typeflag becomes the kind's own, such as `0` for a contiguous
    ///   file (`7`) or a v7 regular file (NUL).
    /// - A [sparse](Entry::sparse) member becomes the file it stands for, of
    ///   its [real size](crate::Sparse::real_size). The holes are written as
    ///   zeros, and the `GNU.sparse.` records of its map are left out.
    /// - A record that restates the header's fields is written where the
    ///   fields need it. So is `hdrcharset`. A `LIBARCHIVE.xattr.` record is
    ///   left out, as the reader reads it only beside a `SCHILY.xattr.` record
    ///   of the same attribute.
    /// - A keyword or an attribute given more than once is written once, with
    ///   the last value, which the readers take.
    ///
    /// The records of a global header ([`Entry::global`]) belong to the
    /// archive and not to the member. Where the reader applied them
    /// ([`GlobalHeaders::Apply`](crate::GlobalHeaders::Apply)), the fields
    /// here hold what they state. Otherwise they are the caller's to write,
    /// and [`Writer`](crate::Writer) writes no global header.
    ///
    /// ```
    /// # #[cfg(feature = "std")] {
    /// use ferrotape::{Header, Reader, Writer};
    ///
    /// /// The archive with every member's group made 0.
    /// fn regrouped(archive: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    ///     let mut reader = Reader::new(archive);
    ///     let mut writer = Writer::new(Vec::new());
    ///     while let Some(entry) = reader.next_entry()? {
    ///         let mut header = Header::try_from(&entry)?;
    ///         let uid = header.uid();
    ///         header.set_owner(uid, 0);
    ///         writer.append(&header, reader.data())?;
    ///     }
    ///     Ok(writer.finish()?)
    /// }
    /// # let mut writer = Writer::new(Vec::new());
    /// # let mut header = Header::file("a", 2);
    /// # header.set_owner(5, 6).add_xattr("user.k", "v");
    /// # writer.append(&header, &b"hi"[..]).unwrap();
    /// # let archive = regrouped(&writer.finish().unwrap()).unwrap();
    /// # let mut reader = Reader::new(&archive[..]);
    /// # let entry = reader.next_entry().unwrap().unwrap();
    /// # assert_eq!((entry.uid(), entry.gid()), (5, 0));
    /// # assert_eq!(entry.pax_records().xattr(b"user.k"), Some(&b"v"[..]));
    /// # assert_eq!(reader.read_entry(2).unwrap(), b"hi");
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// A [`FromEntryError`] naming what a header cannot hold.
    fn try_from(entry: &Entry) -> Result<Header, FromEntryError> {
        let kind = entry.kind();
        // GNU tar writes a dumpdir, a directory that has data, for an
        // incremental archive. A typeflag the readers do not know is read as a
        // regular file, whatever its vendor means by it.
        if !matches!(entry.typeflag(), 0 | b'0'..=b'7' | b'D' | b'S') {
            return Err(FromEntryError::Typeflag(entry.typeflag()));
        }
        if kind == EntryKind::Directory && entry.size() > 0 {
            return Err(FromEntryError::DirectoryData { size: entry.size() });
        }
        let path = entry.path();
        let target = entry.link_target();
        let (major, minor) = entry.device().unwrap_or_default();
        let mut header = match kind {
            EntryKind::File => Header::file(path, entry.size()),
            EntryKind::HardLink => Header::hard_link(path, target),
            EntryKind::Symlink => Header::symlink(path, target),
            EntryKind::CharDevice => Header::char_device(path, major, minor),
            EntryKind::BlockDevice => Header::block_device(path, major, minor),
            EntryKind::Directory => Header::directory(path),
            EntryKind::Fifo => Header::fifo(path),
        };
        if !target.is_empty() && !matches!(kind, EntryKind::HardLink | EntryKind::Symlink) {
            return Err(FromEntryError::LinkTarget { kind });
        }
        header
            .set_mode(entry.mode())
            .set_owner(entry.uid(), entry.gid())
            .set_owner_names(entry.uname(), entry.gname())
            .set_mtime(entry.mtime());
        if let Some(atime) = entry.atime() {
            header.set_atime(atime);
        }
        if let Some(ctime) = entry.ctime() {
            header.set_ctime(ctime);
        }
        for (keyword, value) in last_of_each(entry) {
            if let Some(name) = keyword.strip_prefix(pax::XATTR) {
                header.add_xattr(name, value);
            } else if !encode::reserved(keyword) {
                header.add_record(keyword, value);
            } else if !restates(entry, keyword, value) {
                return Err(FromEntryError::Record {
                    keyword: keyword.to_vec(),
                });
            }
        }
        Ok(header)
    }
}

/// Each record of `entry`, or the last where several have one keyword, in the
/// order the archive holds those.
///
/// The records are sorted by keyword and then by place to find the last of
/// each. The time taken grows with their number and not its square.
fn last_of_each(entry: &Entry) -> Vec<(&[u8], &[u8])> {
    let records: Vec<(&[u8], &[u8])> = entry.pax_records().iter().collect();
    let mut order: Vec<(&[u8], usize)> = records
        .iter()
        .enumerate()
        .map(|(at, (keyword, _))| (*keyword, at))
        .collect();
    order.sort_unstable();
    let mut last: Vec<usize> = order
        .iter()
        .zip(order.iter().skip(1).map(Some).chain([None]))
        .filter(|((keyword, _), next)| next.is_none_or(|(next, _)| next != keyword))
        .map(|((_, at), _)| *at)
        .collect();
    last.sort_unstable();
    last.into_iter()
        .filter_map(|at| records.get(at).copied())
        .collect()
}

/// Whether `keyword=value`, a record the writer reserves, restates what the
/// header made from `entry` holds, or how the archive stores it.
fn restates(entry: &Entry, keyword: &[u8], value: &[u8]) -> bool {
    Keyword::of(keyword).is_some()
        || keyword == b"hdrcharset"
        || keyword.starts_with(pax::LIBARCHIVE_XATTR)
        || (entry.sparse().is_some()
            && (keyword.starts_with(sparse::PREFIX) || keyword == pax::REAL_SIZE))
        || (keyword == pax::REAL_SIZE && pax::decimal(value) == Ok(entry.size()))
        // The reader has compared a device's records with its header.
        || (entry.device().is_some() && (keyword == pax::DEV_MAJOR || keyword == pax::DEV_MINOR))
}

/// Why a [`Header`] cannot be made from an [`Entry`]: something the member has
/// that a header does not hold.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FromEntryError {
    /// The member's typeflag is one the readers do not know, and read as a
    /// regular file's. Written as one, it would no longer be what its writer
    /// means by it.
    Typeflag(u8),
    /// The member is a directory that has data, a GNU dumpdir (typeflag `D`),
    /// and the writer writes a directory without any.
    DirectoryData {
        /// The length of its data, in bytes.
        size: u64,
    },
    /// The member is not a link, and its header's link name is not empty.
    /// Every reader passes over it, and the writer writes none.
    LinkTarget {
        /// The member's kind.
        kind: EntryKind,
    },
    /// The member has a pax record the writer does not write
    /// ([`HeaderError::ReservedKeyword`](crate::HeaderError::ReservedKeyword)),
    /// and which the header's fields do not restate. Such a record is
    /// `RHT.security.selinux`, `GNU.dumpdir` or `GNU.volume.label`, or a
    /// `SCHILY.realsize` that is not the member's size.
    Record {
        /// The record's keyword.
        keyword: Vec<u8>,
    },
}

impl fmt::Debug for FromEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FromEntryError::Typeflag(value) => f.debug_tuple("Typeflag").field(value).finish(),
            FromEntryError::DirectoryData { size } => {
                f.debug_struct("DirectoryData").field("size", size).finish()
            }
            FromEntryError::LinkTarget { kind } => {
                f.debug_struct("LinkTarget").field("kind", kind).finish()
            }
            FromEntryError::Record { keyword } => f
                .debug_struct("Record")
                .field("keyword", &Escaped(keyword))
                .finish(),
        }
    }
}

impl fmt::Display for FromEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FromEntryError::Typeflag(typeflag) => write!(
                f,
                "a member of typeflag `{}` is not written",
                typeflag.escape_ascii(),
            ),
            FromEntryError::DirectoryData { size } => {
                write!(f, "a directory's {size} bytes of data are not written")
            }
            FromEntryError::LinkTarget { kind } => {
                write!(f, "a link target is not written for a {kind}")
            }
            FromEntryError::Record { keyword } => write!(
                f,
                "the pax record `{}` is not written",
                keyword.escape_ascii(),
            ),
        }
    }
}

impl core::error::Error for FromEntryError {}
