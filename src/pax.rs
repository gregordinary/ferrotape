//! Pax extended headers: records framed by their length, the records a member
//! has, and the keywords the reader applies to it.

use alloc::vec::Vec;
use core::fmt;
use core::iter::FusedIterator;

use crate::entry::Timestamp;
use crate::error::{ErrorKind, Keyword, Numeric, PaxFraming, SparseFlaw};
use crate::escaped::Escaped;
use crate::header::SIZE_LIMIT;
use crate::settings::{GlobalHeaders, Level};
use crate::sparse;

/// The keyword prefix of a record holding an extended attribute, the
/// attribute's name following it.
pub(crate) const XATTR: &[u8] = b"SCHILY.xattr.";

/// The keyword prefix of bsdtar's second record of an extended attribute: the
/// name follows it URL-encoded, and the value is base64.
pub(crate) const LIBARCHIVE_XATTR: &[u8] = b"LIBARCHIVE.xattr.";

/// star's records of a device's numbers, which bsdtar takes over the
/// header's.
pub(crate) const DEV_MAJOR: &[u8] = b"SCHILY.devmajor";
pub(crate) const DEV_MINOR: &[u8] = b"SCHILY.devminor";

/// star's record of a file's real size, which bsdtar reads as the size of a
/// member that is not sparse.
pub(crate) const REAL_SIZE: &[u8] = b"SCHILY.realsize";

/// The standard base64 alphabet (RFC 4648, section 4).
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The longest global `path`, `linkpath`, `uname` or `gname` value
/// [`GlobalHeaders::Apply`] reads, in bytes: Linux's `PATH_MAX` of 4,096,
/// less its terminating NUL.
const GLOBAL_VALUE_LIMIT: usize = 4095;

/// Solaris tar's record of where a file's data and holes lie, which bsdtar
/// alone reads.
pub(crate) const HOLES: &[u8] = b"SUN.holesdata";

/// The prefix of the keywords that describe a pax sparse member.
const SPARSE: &[u8] = sparse::PREFIX;

/// The records of a pax extended header, in the order the archive holds them.
/// The header is the one (typeflag `x`) that preceded a member, or a global one
/// (typeflag `g`).
///
/// The reader has already applied the records of a member's own header that
/// it reads as the member's fields (`path`, `linkpath`, `size`, `uid`, `gid`,
/// `uname`, `gname`, `mtime`, `atime` and `ctime`). Each is here as well, as
/// the archive spells it. Every other record, a vendor's included, is here
/// and nowhere else.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PaxRecords {
    /// The header's data, every record of which frames.
    data: Vec<u8>,
}

impl PaxRecords {
    /// Each record's keyword and value, in the archive's order.
    pub fn iter(&self) -> Records<'_> {
        Records { rest: &self.data }
    }

    /// Whether the member has no records: no extended header preceded it.
    /// The reader refuses an extended header with no records
    /// ([`ErrorKind::EmptyMetadata`]).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The value of the record with `keyword`, or of the last one where
    /// several have it, as POSIX gives the last precedence.
    #[must_use]
    pub fn get(&self, keyword: &[u8]) -> Option<&[u8]> {
        self.iter()
            .filter(|(spelled, _)| *spelled == keyword)
            .last()
            .map(|(_, value)| value)
    }

    /// Whether the `SCHILY.devmajor` and `SCHILY.devminor` records agree with
    /// a device's header numbers, `major` and `minor`. Where either record is
    /// present, bsdtar takes the device's numbers from the two, a missing one
    /// as 0. GNU tar, Go and Python take them from the header. A record that is
    /// not decimal digits agrees with nothing.
    pub(crate) fn device_records_agree(&self, (major, minor): (u32, u32)) -> bool {
        let (major_record, minor_record) = (self.get(DEV_MAJOR), self.get(DEV_MINOR));
        if major_record.is_none() && minor_record.is_none() {
            return true;
        }
        let stated = |record: Option<&[u8]>| record.map_or(Ok(0), decimal);
        stated(major_record) == Ok(u64::from(major)) && stated(minor_record) == Ok(u64::from(minor))
    }

    /// The extended attributes the records hold, each name with its value, in
    /// the archive's order.
    ///
    /// An attribute is a `SCHILY.xattr.` record, the attribute's name
    /// following the prefix as the archive spells it. GNU tar, bsdtar and Go
    /// read these records, and bsdtar also writes and applies a
    /// `LIBARCHIVE.xattr.` record for each attribute. The reader refuses a
    /// member whose records different readers would extract as different
    /// attributes ([`ErrorKind::XattrName`], [`ErrorKind::XattrConflict`]).
    /// Every `LIBARCHIVE.xattr.` record of a member read therefore repeats an
    /// attribute listed here.
    ///
    /// A global header's records are not held to that rule, and their
    /// attributes are listed as spelled.
    pub fn xattrs(&self) -> Xattrs<'_> {
        Xattrs {
            records: self.iter(),
        }
    }

    /// The value of the extended attribute named `name`, or of the last
    /// record naming it where several do.
    #[must_use]
    pub fn xattr(&self, name: &[u8]) -> Option<&[u8]> {
        self.xattrs()
            .filter(|(spelled, _)| *spelled == name)
            .last()
            .map(|(_, value)| value)
    }

    /// The member's access control list, in each form the records hold it.
    ///
    /// An archive records a POSIX access control list in two forms. One is
    /// the kernel's binary value, as the extended attribute
    /// `system.posix_acl_access`. The other is `getfacl`'s text, as a
    /// `SCHILY.acl.access` record. Readers apply different ones, so an archive
    /// whose two forms state different lists is extracted with different
    /// permissions by each. Both are delivered together, as the archive holds
    /// them. The caller parses them, and decides what a disagreement means.
    ///
    /// The list also states the permissions the header's mode does, and the
    /// two can differ. Where the list has a mask, GNU tar writes the mask in
    /// the mode's group bits, and bsdtar writes the owning group's entry. GNU
    /// tar extracts the header's mode beside the list. bsdtar takes the whole
    /// mode from the list's text, the group bits from the owning group's
    /// entry. It drops setuid, setgid and sticky, which
    /// [`Level::Strict`](crate::Level::Strict) refuses beside a list
    /// ([`ErrorKind::SpecialBitsWithAcl`]). [`Entry::mode`](crate::Entry::mode)
    /// is the header's, as the archive holds it, and the caller checks it
    /// against the list by the list's own rules.
    #[must_use]
    pub fn access_acl(&self) -> AclRecords<'_> {
        AclRecords {
            binary: self.xattr(b"system.posix_acl_access"),
            text: self.get(b"SCHILY.acl.access"),
        }
    }

    /// A directory's default access control list, in each form the records
    /// hold it: the extended attribute `system.posix_acl_default` and the
    /// `SCHILY.acl.default` record. As [`access_acl`](Self::access_acl).
    ///
    /// The record is refused on a member that is not a directory
    /// ([`ErrorKind::DefaultAclWithoutDirectory`]).
    #[must_use]
    pub fn default_acl(&self) -> AclRecords<'_> {
        AclRecords {
            binary: self.xattr(b"system.posix_acl_default"),
            text: self.get(b"SCHILY.acl.default"),
        }
    }
}

/// One access control list, in the forms an archive's records hold it.
///
/// Either form can be present without the other, and an empty text form is a
/// form. GNU tar writes an empty `SCHILY.acl.default` for a directory with no
/// default list.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AclRecords<'a> {
    binary: Option<&'a [u8]>,
    text: Option<&'a [u8]>,
}

impl<'a> AclRecords<'a> {
    /// The kernel's binary form, the extended attribute's value.
    #[must_use]
    pub fn binary(&self) -> Option<&'a [u8]> {
        self.binary
    }

    /// `getfacl`'s text form, the `SCHILY.acl.` record's value.
    #[must_use]
    pub fn text(&self) -> Option<&'a [u8]> {
        self.text
    }

    /// Whether the records hold the list in neither form.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.binary.is_none() && self.text.is_none()
    }
}

impl fmt::Debug for AclRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AclRecords")
            .field("binary", &self.binary.map(Escaped))
            .field("text", &self.text.map(Escaped))
            .finish()
    }
}

impl<'a> IntoIterator for &'a PaxRecords {
    type Item = (&'a [u8], &'a [u8]);
    type IntoIter = Records<'a>;

    fn into_iter(self) -> Records<'a> {
        self.iter()
    }
}

impl fmt::Debug for PaxRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.iter()
                    .map(|(keyword, value)| (Escaped(keyword), Escaped(value))),
            )
            .finish()
    }
}

/// The records of a [`PaxRecords`], each a keyword and its value.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Records<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        // The data was checked when the records were read, so every record
        // frames; were one not to, iteration would end there.
        match split_record(self.rest) {
            Ok((record, rest)) => {
                self.rest = rest;
                Some(record)
            }
            Err(_) => {
                self.rest = &[];
                None
            }
        }
    }
}

impl FusedIterator for Records<'_> {}

/// The extended attributes of a [`PaxRecords`], each a name and its value.
#[derive(Clone, Debug)]
pub struct Xattrs<'a> {
    records: Records<'a>,
}

impl<'a> Iterator for Xattrs<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        self.records
            .find_map(|(keyword, value)| keyword.strip_prefix(XATTR).map(|name| (name, value)))
    }
}

impl FusedIterator for Xattrs<'_> {}

/// What pax records say about the fields the reader reads.
#[derive(Clone, Debug, Default)]
pub(crate) struct Applied {
    pub(crate) path: Option<Vec<u8>>,
    pub(crate) link_target: Option<Vec<u8>>,
    pub(crate) size: Option<u64>,
    pub(crate) mtime: Option<Timestamp>,
    pub(crate) atime: Option<Timestamp>,
    pub(crate) ctime: Option<Timestamp>,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
    pub(crate) uname: Option<Vec<u8>>,
    pub(crate) gname: Option<Vec<u8>>,
}

impl Applied {
    /// These records over `beneath`'s: each field these leave unstated takes
    /// `beneath`'s.
    pub(crate) fn over(self, beneath: &Applied) -> Applied {
        Applied {
            path: self.path.or_else(|| beneath.path.clone()),
            link_target: self.link_target.or_else(|| beneath.link_target.clone()),
            size: self.size.or(beneath.size),
            mtime: self.mtime.or(beneath.mtime),
            atime: self.atime.or(beneath.atime),
            ctime: self.ctime.or(beneath.ctime),
            uid: self.uid.or(beneath.uid),
            gid: self.gid.or(beneath.gid),
            uname: self.uname.or_else(|| beneath.uname.clone()),
            gname: self.gname.or_else(|| beneath.gname.clone()),
        }
    }

    /// Whether the records state any field of a member.
    pub(crate) fn sets_a_field(&self) -> bool {
        self.path.is_some()
            || self.link_target.is_some()
            || self.size.is_some()
            || self.mtime.is_some()
            || self.atime.is_some()
            || self.ctime.is_some()
            || self.uid.is_some()
            || self.gid.is_some()
            || self.uname.is_some()
            || self.gname.is_some()
    }
}

/// Reads a member's extended header: every record framed, the ones the
/// reader applies read, and the ones it checks the member against noted.
pub(crate) fn parse(data: Vec<u8>, level: Level) -> Result<(PaxRecords, Applied, Held), ErrorKind> {
    let mut applied = Applied::default();
    let mut seen = Seen::default();
    for record in framed(&data) {
        let (keyword, value) = record?;
        apply(&mut applied, keyword, value)?;
        seen.record(keyword, value);
    }
    if level == Level::Strict {
        check_repeats(&data, seen.next)?;
    }
    check_xattrs(&data, &seen)?;
    check_selinux(&seen.selinux)?;
    check_charset(&seen)?;
    let held = seen.held;
    Ok((PaxRecords { data }, applied, held))
}

/// Which records a member's extended header holds that the reader checks
/// the member against. They are noted as the header is read, so that the
/// member is checked without framing its records again.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Held {
    /// A record of a pax sparse member, its keyword beginning `GNU.sparse.`.
    pub(crate) sparse: bool,
    /// A `SCHILY.realsize` record.
    pub(crate) real_size: bool,
    /// A `SCHILY.acl.default` record.
    pub(crate) default_acl: bool,
    /// A `SUN.holesdata` record.
    pub(crate) holes: bool,
}

/// What the checks run after a member's extended header need of its records.
/// It is gathered as each record is read, so the records are framed once for
/// every check.
#[derive(Default)]
struct Seen<'a> {
    /// The index of the next record: how many have been read.
    next: usize,
    held: Held,
    /// The first `SCHILY.xattr.` record whose name or value [`check_xattrs`]
    /// refuses, as its refusal.
    xattr: Option<ErrorKind>,
    /// Whether a `LIBARCHIVE.xattr.` record is held.
    libarchive: bool,
    selinux: Selinux<'a>,
    /// The value of the first `hdrcharset` record [`check_charset`] refuses.
    charset: Option<&'a [u8]>,
}

/// The records of the attribute `security.selinux`, for [`check_selinux`].
#[derive(Default)]
struct Selinux<'a> {
    /// Whether a `SCHILY.xattr.` or `LIBARCHIVE.xattr.` record of it is
    /// held.
    beside: bool,
    /// The first `RHT.security.selinux` record's value.
    rht: Option<&'a [u8]>,
    /// How many `RHT.security.selinux` records are held.
    rht_count: usize,
    /// Whether every `RHT.security.selinux` record holds the first's value.
    rht_alike: bool,
    /// The index of the last `RHT.security.selinux` record.
    rht_last: usize,
    /// The last `SCHILY.xattr.security.selinux` record: its index and value.
    schily: Option<(usize, &'a [u8])>,
}

impl<'a> Seen<'a> {
    /// Notes the next record, `keyword=value`, framed.
    fn record(&mut self, keyword: &'a [u8], value: &'a [u8]) {
        const RHT: &[u8] = b"RHT.security.selinux";
        const SCHILY: &[u8] = b"SCHILY.xattr.security.selinux";
        const LIBARCHIVE: &[u8] = b"LIBARCHIVE.xattr.security.selinux";
        let at = self.next;
        self.next = at.saturating_add(1);
        if let Some(spelled) = keyword.strip_prefix(XATTR) {
            if self.xattr.is_none() {
                self.xattr = xattr_flaw(keyword, spelled, value);
            }
            if keyword == SCHILY {
                self.selinux.beside = true;
                self.selinux.schily = Some((at, value));
            }
        } else if keyword.starts_with(LIBARCHIVE_XATTR) {
            self.libarchive = true;
            if keyword == LIBARCHIVE {
                self.selinux.beside = true;
            }
        } else if keyword == RHT {
            let selinux = &mut self.selinux;
            match selinux.rht {
                None => {
                    selinux.rht = Some(value);
                    selinux.rht_alike = true;
                }
                Some(first) => selinux.rht_alike &= first == value,
            }
            selinux.rht_count = selinux.rht_count.saturating_add(1);
            selinux.rht_last = at;
        } else if keyword == b"hdrcharset" {
            if self.charset.is_none() && value != b"BINARY" && value != b"ISO-IR 10646 2000 UTF-8" {
                self.charset = Some(value);
            }
        } else if keyword.starts_with(SPARSE) {
            self.held.sparse = true;
        } else if keyword == REAL_SIZE {
            self.held.real_size = true;
        } else if keyword == b"SCHILY.acl.default" {
            self.held.default_acl = true;
        } else if keyword == HOLES {
            self.held.holes = true;
        }
    }
}

/// Reads a global extended header as `mode` reads one: every record framed,
/// and what the header states for the members after it.
pub(crate) fn parse_global(
    data: Vec<u8>,
    mode: GlobalHeaders,
    level: Level,
) -> Result<(PaxRecords, Applied), ErrorKind> {
    let mut applied = Applied::default();
    let mut count: usize = 0;
    for record in framed(&data) {
        let (keyword, value) = record?;
        count = count.saturating_add(1);
        // bsdtar fails on a sparse record in a global header, and Go reads the
        // next member as a file of its stored data.
        if keyword.starts_with(SPARSE) {
            return Err(ErrorKind::Sparse(SparseFlaw::Global));
        }
        // GNU tar and Python agree on a global header's records only for
        // these, with values the reader would read in a member's own header.
        let applies = matches!(
            Keyword::of(keyword),
            Some(
                Keyword::Path
                    | Keyword::Linkpath
                    | Keyword::Uid
                    | Keyword::Gid
                    | Keyword::Uname
                    | Keyword::Gname
                    | Keyword::Mtime
            )
        );
        match mode {
            // Go applies none of a global header's records, but fails at one
            // whose names hold a NUL, as at a member's own.
            GlobalHeaders::Defer => {
                if let Some(
                    known @ (Keyword::Path | Keyword::Linkpath | Keyword::Uname | Keyword::Gname),
                ) = Keyword::of(keyword)
                    && value.contains(&0)
                {
                    return Err(ErrorKind::PaxNul { keyword: known });
                }
            }
            GlobalHeaders::Apply if applies => {
                // Every member after the header holds a copy of a text value,
                // so its length is held to the longest a path can be.
                if let Some(
                    known @ (Keyword::Path | Keyword::Linkpath | Keyword::Uname | Keyword::Gname),
                ) = Keyword::of(keyword)
                    && value.len() > GLOBAL_VALUE_LIMIT
                {
                    return Err(ErrorKind::GlobalValueLimit {
                        keyword: known,
                        size: value.len() as u64,
                        limit: GLOBAL_VALUE_LIMIT as u64,
                    });
                }
                apply(&mut applied, keyword, value)?;
            }
            GlobalHeaders::Refuse | GlobalHeaders::Apply if keyword == b"comment" => {}
            GlobalHeaders::Refuse | GlobalHeaders::Apply => {
                return Err(ErrorKind::GlobalRecord {
                    keyword: keyword.to_vec(),
                });
            }
        }
    }
    // GNU tar applies the first of a keyword a global header repeats, and
    // Python the last, so applying one is refused at both levels.
    if level == Level::Strict || mode == GlobalHeaders::Apply {
        check_repeats(&data, count)?;
    }
    Ok((PaxRecords { data }, applied))
}

/// The records of `data`, each framed, ending at the first that does not
/// frame.
fn framed(data: &[u8]) -> impl Iterator<Item = Result<Record<'_>, ErrorKind>> {
    let mut rest = data;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        Some(match split_record(rest) {
            Ok((record, after)) => {
                rest = after;
                Ok(record)
            }
            Err(framing) => {
                rest = &[];
                Err(ErrorKind::PaxFraming(framing))
            }
        })
    })
}

/// Refuses a keyword `data`, its `count` records already framed, holds twice
/// with different values.
///
/// POSIX gives the last record precedence and the reader takes it, but one
/// reader in wide use takes the first ([`ErrorKind::RepeatedKeyword`]). Any
/// keyword counts, a vendor's included: the records reach the caller, who can
/// read either. The two that GNU's sparse format 0.0 repeats are the
/// exception. A member holding either is sparse or refused, and at
/// [`Level::Strict`] refused either way ([`SparseFlaw::PaxForm`]). The records
/// are sorted rather than compared pairwise, so the time taken grows with the
/// header's length and not its square.
fn check_repeats(data: &[u8], count: usize) -> Result<(), ErrorKind> {
    if count < 2 {
        return Ok(());
    }
    let mut records: Vec<Record<'_>> = Vec::with_capacity(count);
    records.extend(Records { rest: data });
    records.sort_unstable();
    for pair in records.windows(2) {
        if let [(keyword, value), (next_keyword, next_value)] = pair
            && keyword == next_keyword
            && value != next_value
            && !sparse::repeats(keyword)
        {
            return Err(ErrorKind::RepeatedKeyword {
                keyword: keyword.to_vec(),
            });
        }
    }
    Ok(())
}

/// Refuses extended attribute records, of `data`'s records, already framed
/// and noted in `seen`, that the readers extract as different attributes.
///
/// GNU tar reads a `SCHILY.xattr.` name with `%3D` and `%25` undone, where
/// bsdtar and Go read it as spelled. No reader extracts an attribute with an
/// empty name, which Go reports ([`ErrorKind::XattrName`]). Go reads an empty
/// value as the record's deletion, where GNU tar and bsdtar set an empty
/// attribute ([`ErrorKind::EmptyXattr`]). bsdtar also applies
/// `LIBARCHIVE.xattr.` records, which GNU tar and Go do not. Each must repeat
/// a `SCHILY.xattr.` record: the same name, holding no `%` for bsdtar to
/// decode, and the last such record's value in base64
/// ([`ErrorKind::XattrConflict`]).
///
/// GNU tar keeps the last value, and bsdtar applies every record of the name
/// in turn, so the two readers agree whatever the order. The names of the
/// `LIBARCHIVE.xattr.` records are sorted, and each `SCHILY.xattr.` record
/// finds its name among them by a binary search. The time taken then grows
/// with the header's length, not its square.
fn check_xattrs(data: &[u8], seen: &Seen<'_>) -> Result<(), ErrorKind> {
    if let Some(flaw) = &seen.xattr {
        return Err(flaw.clone());
    }
    if !seen.libarchive {
        return Ok(());
    }
    // `records` holds the `LIBARCHIVE.xattr.` records, each its name and
    // value, in the archive's order, and `names` the same sorted. Beside the
    // first of each name in `names`, `holding` notes the value of the last
    // `SCHILY.xattr.` record of the name, in a pass in the archive's order.
    // The pairs are sorted whole, as `check_repeats` sorts its records,
    // rather than by name alone, so the build holds one sort's code.
    let records: Vec<Record<'_>> = (Records { rest: data })
        .filter_map(|(keyword, value)| Some((keyword.strip_prefix(LIBARCHIVE_XATTR)?, value)))
        .collect();
    let mut names = records.clone();
    names.sort_unstable();
    let first_of = |name: &[u8]| {
        let at = names.partition_point(|(spelled, _)| *spelled < name);
        names
            .get(at)
            .filter(|(spelled, _)| *spelled == name)
            .map(|_| at)
    };
    let mut holding: Vec<Option<&[u8]>> = Vec::new();
    holding.resize(names.len(), None);
    for (keyword, value) in (Records { rest: data }) {
        if let Some(slot) = keyword
            .strip_prefix(XATTR)
            .and_then(first_of)
            .and_then(|at| holding.get_mut(at))
        {
            *slot = Some(value);
        }
    }
    for (name, encoded) in &records {
        let holds = first_of(name).and_then(|at| holding.get(at).copied().flatten());
        let repeats =
            !name.contains(&b'%') && holds.is_some_and(|value| is_base64_of(encoded, value));
        if !repeats {
            return Err(ErrorKind::XattrConflict {
                keyword: [LIBARCHIVE_XATTR, name].concat(),
            });
        }
    }
    Ok(())
}

/// The refusal of a `SCHILY.xattr.` record, `keyword`, naming the attribute
/// `spelled` with `value`, that the readers extract as different attributes:
/// see [`check_xattrs`]. `None` where they extract it alike.
fn xattr_flaw(keyword: &[u8], spelled: &[u8], value: &[u8]) -> Option<ErrorKind> {
    if !xattr_name_reads_alike(spelled) {
        return Some(ErrorKind::XattrName {
            keyword: keyword.to_vec(),
        });
    }
    if value.is_empty() {
        return Some(ErrorKind::EmptyXattr {
            keyword: keyword.to_vec(),
        });
    }
    None
}

/// Whether the readers of `SCHILY.xattr.` records read `name`, as one spells
/// an attribute's name, as the same attribute. An empty name is none to GNU
/// tar and bsdtar, and one to Go. GNU tar undoes `%3D` and `%25`, and bsdtar
/// and Go do not.
pub(crate) fn xattr_name_reads_alike(name: &[u8]) -> bool {
    !name.is_empty()
        && !name
            .windows(3)
            .any(|escape| escape == b"%3D" || escape == b"%25")
}

/// Refuses an `RHT.security.selinux` record, of the records `selinux`
/// describes, that the readers apply differently
/// ([`ErrorKind::SelinuxConflict`]).
///
/// The record is a second spelling of the attribute `security.selinux`. GNU
/// tar applies it only with `--selinux`, after any `SCHILY.xattr.` record of
/// the attribute, with a NUL appended. bsdtar applies every record of the
/// attribute in the archive's order, as it holds it. Go reports only the
/// `SCHILY.xattr.` record. They agree on GNU tar's own form, which every
/// `RHT.security.selinux` record beside another record of the attribute must
/// take. In that form a later `SCHILY.xattr.` record of the attribute, the
/// last, holds the same context followed by one NUL.
///
/// A record alone, as GNU tar's `--selinux` writes one on every member of a
/// labeled system, is read. GNU tar with `--selinux` and bsdtar apply its
/// context, and no reader applies another label. Where SELinux is enforcing,
/// the kernel stores the context with one NUL, whichever spelling it is
/// given. The record must be given once, hold a context, and hold no NUL.
fn check_selinux(selinux: &Selinux<'_>) -> Result<(), ErrorKind> {
    let Some(rht) = selinux.rht else {
        return Ok(());
    };
    if !selinux.beside {
        return if selinux.rht_count == 1 && !rht.is_empty() && !rht.contains(&0) {
            Ok(())
        } else {
            Err(ErrorKind::SelinuxConflict)
        };
    }
    // Each `RHT.security.selinux` record must come before the last
    // `SCHILY.xattr.` record of the attribute and hold its context, without
    // its NUL: so every one holds the first's value, and the last of them
    // comes before it.
    let repeated = selinux.rht_alike
        && selinux.schily.is_some_and(|(schily_at, schily)| {
            schily_at > selinux.rht_last && schily.strip_suffix(b"\0") == Some(rht)
        });
    if repeated {
        Ok(())
    } else {
        Err(ErrorKind::SelinuxConflict)
    }
}

/// Refuses a `hdrcharset` record, of the records `seen` describes, naming
/// neither of POSIX's two character sets ([`ErrorKind::UnknownCharset`]).
///
/// bsdtar reports another value as an error. It then reads a `path` ending in
/// `/` over a regular file as a regular file. GNU tar, which ignores the
/// record, reads a directory.
fn check_charset(seen: &Seen<'_>) -> Result<(), ErrorKind> {
    match seen.charset {
        Some(value) => Err(ErrorKind::UnknownCharset {
            value: value.to_vec(),
        }),
        None => Ok(()),
    }
}

/// Whether `encoded` is `bytes` in standard base64, with its padding or
/// without it.
fn is_base64_of(encoded: &[u8], bytes: &[u8]) -> bool {
    let mut rest = encoded;
    let mut padding: &[u8] = b"";
    for chunk in bytes.chunks(3) {
        let (a, b, c, symbols, pad): (u8, u8, u8, usize, &[u8]) = match *chunk {
            [a, b, c] => (a, b, c, 4, b""),
            [a, b] => (a, b, 0, 3, b"="),
            [a] => (a, 0, 0, 2, b"=="),
            _ => return false,
        };
        let sextets = [
            a >> 2,
            (a & 0x03) << 4 | b >> 4,
            (b & 0x0f) << 2 | c >> 6,
            c & 0x3f,
        ];
        for sextet in sextets.iter().take(symbols) {
            match (rest.split_first(), BASE64.get(usize::from(*sextet))) {
                (Some((found, after)), Some(expected)) if found == expected => rest = after,
                _ => return false,
            }
        }
        padding = pad;
    }
    rest.is_empty() || rest == padding
}

/// Reads one record into `applied`, where its keyword is one the reader
/// applies. A later record of a keyword replaces an earlier one, as POSIX
/// gives the last precedence.
fn apply(applied: &mut Applied, keyword: &[u8], value: &[u8]) -> Result<(), ErrorKind> {
    let Some(known) = Keyword::of(keyword) else {
        return Ok(());
    };
    let number = |problem| ErrorKind::PaxValue {
        keyword: known,
        problem,
    };
    match known {
        Keyword::Path => applied.path = Some(name(known, value)?),
        Keyword::Linkpath => applied.link_target = Some(name(known, value)?),
        Keyword::Uname => applied.uname = Some(name(known, value)?),
        Keyword::Gname => applied.gname = Some(name(known, value)?),
        Keyword::Size => {
            let size = decimal(value).map_err(number)?;
            // bsdtar stops at a member declaring 2^60 or more.
            if size >= SIZE_LIMIT {
                return Err(number(Numeric::OutOfRange));
            }
            applied.size = Some(size);
        }
        // GNU tar writes these where an id does not fit the header's octal
        // field, so an archive of a tree with high ids holds its ownership
        // here and nowhere else.
        Keyword::Uid | Keyword::Gid => {
            let id = decimal(value)
                .and_then(|id| u32::try_from(id).map_err(|_| Numeric::OutOfRange))
                .map_err(number)?;
            if known == Keyword::Uid {
                applied.uid = Some(id);
            } else {
                applied.gid = Some(id);
            }
        }
        Keyword::Mtime | Keyword::Atime | Keyword::Ctime => {
            let read = time(value).map_err(number)?;
            if before_epoch_with_fraction(value) {
                return Err(ErrorKind::FractionBeforeEpoch { keyword: known });
            }
            match known {
                Keyword::Atime => applied.atime = Some(read),
                Keyword::Ctime => applied.ctime = Some(read),
                _ => applied.mtime = Some(read),
            }
        }
    }
    Ok(())
}

/// The value of a text record the reader applies, which may not be empty.
///
/// An empty value is POSIX's deletion of the record, and the readers part ways
/// over it ([`ErrorKind::EmptyPaxValue`]). A record the reader does not apply
/// keeps an empty value: GNU tar writes an empty `SCHILY.acl.default` for a
/// directory with no default list.
fn text(keyword: Keyword, value: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    if value.is_empty() {
        return Err(ErrorKind::EmptyPaxValue { keyword });
    }
    Ok(value.to_vec())
}

/// The value of a `path`, `linkpath`, `uname` or `gname` record: a [`text`]
/// value holding no NUL.
///
/// The record's length frames the value, so a NUL in it is part of the name
/// rather than its end ([`ErrorKind::PaxNul`]).
fn name(keyword: Keyword, value: &[u8]) -> Result<Vec<u8>, ErrorKind> {
    let name = text(keyword, value)?;
    if name.contains(&0) {
        return Err(ErrorKind::PaxNul { keyword });
    }
    Ok(name)
}

/// A pax time: seconds since the epoch, optionally negative, with an optional
/// fraction, rounded down to the nanosecond.
///
/// The second is rounded down, as GNU tar rounds it. `-1.5` is an instant
/// between `-2` and `-1`, so the second holding it is `-2`, and the instant
/// is half a second past it.
fn time(value: &[u8]) -> Result<Timestamp, Numeric> {
    const NANOS_PER_SEC: u32 = 1_000_000_000;
    let (whole, fraction) = split_once(value, b'.').unwrap_or((value, &[]));
    let (negative, magnitude) = match whole.strip_prefix(b"-") {
        Some(magnitude) => (true, magnitude),
        None => (false, whole),
    };
    if !fraction.iter().all(u8::is_ascii_digit) {
        return Err(Numeric::Unreadable);
    }
    let magnitude = decimal(magnitude)?;
    // The fraction's first nine digits, as nanoseconds, missing ones zero,
    // and whether any digit past them is not.
    let (nanos, finer) = fraction.split_at_checked(9).unwrap_or((fraction, &[]));
    let mut fraction_nanos: u32 = 0;
    for place in 0..9 {
        let digit = nanos
            .get(place)
            .and_then(|digit| char::from(*digit).to_digit(10))
            .unwrap_or(0);
        fraction_nanos = fraction_nanos
            .checked_mul(10)
            .and_then(|nanos| nanos.checked_add(digit))
            .ok_or(Numeric::OutOfRange)?;
    }
    let finer = finer.iter().any(|digit| *digit != b'0');

    if !negative {
        // Dropping the digits past the nanosecond floors a positive time.
        let secs = i64::try_from(magnitude).map_err(|_| Numeric::OutOfRange)?;
        return Timestamp::new(secs, fraction_nanos).ok_or(Numeric::OutOfRange);
    }
    // A negative time is `-(magnitude + fraction)`, so its floor takes the
    // fraction's ceiling, then counts the nanoseconds forward from the second
    // below.
    let secs = 0i64
        .checked_sub_unsigned(magnitude)
        .ok_or(Numeric::OutOfRange)?;
    let ceiling = fraction_nanos
        .checked_add(u32::from(finer))
        .ok_or(Numeric::OutOfRange)?;
    if ceiling == 0 {
        // bsdtar ignores a time of -2^63 seconds as malformed, where GNU tar,
        // Go and Python read it (`ErrorKind::PaxValue`).
        if secs == i64::MIN {
            return Err(Numeric::OutOfRange);
        }
        return Ok(Timestamp::from_secs(secs));
    }
    // A ceiling of a whole second leaves no nanoseconds past the second below.
    let secs = secs.checked_sub(1).ok_or(Numeric::OutOfRange)?;
    let nanos = NANOS_PER_SEC
        .checked_sub(ceiling)
        .ok_or(Numeric::OutOfRange)?;
    Timestamp::new(secs, nanos).ok_or(Numeric::OutOfRange)
}

/// Whether a pax time, already read, is negative with a fraction that is not
/// zero.
///
/// bsdtar reads the fraction otherwise than the other readers
/// ([`ErrorKind::FractionBeforeEpoch`]).
fn before_epoch_with_fraction(value: &[u8]) -> bool {
    value.starts_with(b"-")
        && split_once(value, b'.')
            .is_some_and(|(_, fraction)| fraction.iter().any(|digit| *digit != b'0'))
}

/// `text` as a decimal number: a non-empty run of ASCII digits and nothing
/// else.
///
/// An integer parser also takes a leading `+`, which no pax writer emits. A
/// record's length decides where the next one begins, and a `size` decides
/// where the next header does. A reader more lenient than the format
/// therefore reads an archive differently from the tools that wrote it.
pub(crate) fn decimal(text: &[u8]) -> Result<u64, Numeric> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return Err(Numeric::Unreadable);
    }
    text.iter().try_fold(0u64, |value, byte| {
        let digit = char::from(*byte).to_digit(10).ok_or(Numeric::Unreadable)?;
        value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit)))
            .ok_or(Numeric::OutOfRange)
    })
}

/// A record's keyword and value.
type Record<'a> = (&'a [u8], &'a [u8]);

/// Appends the record `keyword=value` to `out`, framed as
/// [`split_record`] reads it: `<length> <keyword>=<value>` and a newline, the
/// length counting the whole record, its own digits included. `None` where
/// the record's length overflows.
pub(crate) fn push_record(out: &mut Vec<u8>, keyword: &[u8], value: &[u8]) -> Option<()> {
    // Everything but the length's digits: a space, the keyword, `=`, the
    // value and a newline.
    let rest = keyword.len().checked_add(value.len())?.checked_add(3)?;
    // Each pass counts the digits of the last guess; the count only grows, and
    // settles within two passes.
    let mut length = rest.checked_add(1)?;
    loop {
        let digits = usize::try_from(length.checked_ilog10()?.checked_add(1)?).ok()?;
        let total = rest.checked_add(digits)?;
        if total == length {
            break;
        }
        length = total;
    }
    push_decimal(out, u64::try_from(length).ok()?);
    out.push(b' ');
    out.extend_from_slice(keyword);
    out.push(b'=');
    out.extend_from_slice(value);
    out.push(b'\n');
    Some(())
}

/// Appends `value`'s decimal digits to `out`, without leading zeros.
pub(crate) fn push_decimal(out: &mut Vec<u8>, value: u64) {
    // `u64::MAX` has twenty digits.
    let mut digits = [0u8; 20];
    let mut rest = value;
    let mut start = digits.len();
    while let Some(at) = start.checked_sub(1)
        && let Some(slot) = digits.get_mut(at)
    {
        *slot = b'0'.saturating_add(u8::try_from(rest % 10).unwrap_or(0));
        rest /= 10;
        start = at;
        if rest == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(start..).unwrap_or_default());
}

/// The first record of `rest`, which is not empty, and the bytes after it.
fn split_record(rest: &[u8]) -> Result<(Record<'_>, &[u8]), PaxFraming> {
    let (digits, _) = split_once(rest, b' ').ok_or(PaxFraming::NoDelimiter)?;
    let length = match decimal(digits) {
        Ok(length) => usize::try_from(length).map_err(|_| PaxFraming::LengthOutOfBounds)?,
        Err(Numeric::Unreadable) => return Err(PaxFraming::BadLength),
        Err(Numeric::OutOfRange) => return Err(PaxFraming::LengthOutOfBounds),
    };
    // The length counts the whole record, its own digits and the space after
    // them included, so a length that ends before the keyword begins does not
    // frame.
    let (record, after) = rest
        .split_at_checked(length)
        .ok_or(PaxFraming::LengthOutOfBounds)?;
    // The record begins with the length's digits and the space after them.
    let line = record
        .get(digits.len().saturating_add(1)..)
        .filter(|line| !line.is_empty())
        .ok_or(PaxFraming::LengthOutOfBounds)?;
    let line = line.strip_suffix(b"\n").ok_or(PaxFraming::NoNewline)?;
    let field = split_once(line, b'=').ok_or(PaxFraming::NoEquals)?;
    let keyword = field.0;
    // bsdtar ends a keyword at a NUL, Python keeps the byte, GNU tar reports
    // the record and reads on, and Go refuses the archive.
    if keyword.contains(&0) {
        return Err(PaxFraming::KeywordNul);
    }
    // Python ends the archive at an empty keyword, where GNU tar and bsdtar
    // read on.
    if keyword.is_empty() {
        return Err(PaxFraming::EmptyKeyword);
    }
    // GNU tar passes over spaces and tabs before a keyword, and the others
    // keep them, so `21  path=x` names the member for GNU tar alone.
    if matches!(keyword.first(), Some(b' ' | b'\t')) {
        return Err(PaxFraming::BlankBeforeKeyword);
    }
    Ok((field, after))
}

/// `bytes` split at the first `delimiter`, which neither part holds.
fn split_once(bytes: &[u8], delimiter: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|byte| *byte == delimiter)?;
    let (before, from) = bytes.split_at_checked(at)?;
    Some((before, from.get(1..)?))
}
