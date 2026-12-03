# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html): while the
major version is 0, a breaking change bumps the minor version. An entry a
caller must act on is prefixed **Breaking.**

ferrotape's contract includes which archives it reads and refuses, what it
reports for their members, and the bytes it writes. A change to any of them
is recorded, with what it changes, even when no signature of the public API
does. The minimum supported Rust version is raised only in a new minor
version, with an entry here.

## [0.1.1] - 2026-12-02

Measured against GNU tar 1.35 and Python 3.12.3 as Ubuntu 24.04 packages them,
bsdtar 3.8.11 and Go 1.27.0.

### Added

- `Writer::abandon`, which returns the destination in any state, without
  flushing it or writing the end marker. After a failed `append`, `finish` and
  `into_inner` drop it.
- `TryFrom<&Entry>` for `Header`, for an archive rewritten member by member:
  the header of a member as it was read. `FromEntryError` names what a header
  does not hold.
- Accessors on `Header` for what is set on it. They are `kind`, `path`,
  `link_target`, `size`, `device`, `mode`, `uid`, `gid`, `uname`, `gname`,
  `mtime`, `atime`, `ctime`, `xattrs` and `records`.
- `TryFrom` both ways between `Timestamp` and `std::time::SystemTime`, with
  the `std` feature. `TimeRangeError` is a time one holds and the other does
  not.
- `Display` for `Timestamp`: the seconds since the epoch, with a fraction where
  there is one.

### Changed

- A member with a `SUN.holesdata` record is refused
  (`ErrorKind::HolesRecord`). bsdtar alone reads the record, as a map of holes,
  and extracts zeros there in place of the data stored. At a map it finds
  malformed it fails, on a directory or a link as on a file, and lists no
  member after it. GNU tar, Python and Go ignore the record, and so does 0.1.0.
  `Header` refuses the record as reserved.
- A regular member named with a trailing `/` is refused where its pax `path`,
  `uname` or `gname` is not ASCII (`ErrorKind::DirectoryWithRecord`). It is
  read where the pax header has `hdrcharset=BINARY`. bsdtar reads a regular
  file where it cannot convert the name to the locale. The C locale converts
  no name that is not ASCII, and a UTF-8 locale none that is not UTF-8. GNU tar
  reads a directory, and so does 0.1.0.
- At `Level::Compatible`, a pax sparse member whose header GNU tar reads in
  star's format is refused (`SparseFlaw::StarTrailer`). GNU tar goes by star's
  times, whatever the trailer. Byte 475 is NUL, bytes 476 and 488 are octal
  digits, and bytes 487 and 499 are spaces. GNU tar misreads the member, and
  lists none of the members after it. bsdtar, Python and Go read it as any
  other, and so does 0.1.0, which refuses it under star's trailer alone.
- At `Level::Strict`, a member is refused where a pax `uname` or `gname`
  record names another owner than its header (`ErrorKind::OwnerName`).
  Extracting as root, GNU tar sets the owner by the header's name, and bsdtar
  and Python by the record's. A setuid file can so be root's to one reader
  alone. A header with no name is read, and so is the start of a name too long
  for the field, as every writer cuts one. A name that is not ASCII, as Python
  and Go write it, is refused. `Compatible` reads each with the record's name,
  as 0.1.0 does.
- A pax `mtime`, `atime` or `ctime` of -2^63 seconds is refused
  (`ErrorKind::PaxValue`). bsdtar ignores such a record as malformed and takes
  the header's time, where 0.1.0 read it with GNU tar, Python and Go.
  `Header` refuses the time too (`HeaderError::TimeOutOfRange`).
- At `Level::Strict`, a sparse member in GNU's pax format 0.0 is refused as
  the other two pax formats are. The refusal is
  `ErrorKind::Sparse(SparseFlaw::PaxForm)`, at the member's header. 0.1.0
  refuses one of two or more regions as `ErrorKind::RepeatedKeyword`, at its
  extended header. `Strict` reads nothing it did not.
- `Header` writes an extended attribute whose name begins with a space or a
  tab, which 0.1.0 refuses. GNU tar, bsdtar and Go read the name as it is.
- A sparse member's map takes less memory to read. A format 0.1 map and
  the extended header that holds it take up to five times the header's size,
  and in 0.1.0 up to nine. A format 1.0 map takes up to eight
  times its own size, and in 0.1.0 up to twelve. `Limits::metadata` documents
  both.
- `ErrorKind` and `HeaderError` debug their byte strings as escaped text, such
  as `RepeatedKeyword { keyword: "k" }`, rather than as lists of numbers.
- `Writer<W>`, `Writer::get_ref` and `Writer`'s `Debug` no longer require
  `W: Write`. `new`, `append`, `finish` and `into_inner` still do, so code
  generic over a writer states the bound only where it calls them.
- The crate is listed under `no-std` on crates.io.

### Fixed

- `Reader::stored_data` and `Decoder::stored_data` read a sparse member to
  the end of its stored data. In 0.1.0 they end early, with no error, where
  the member's map has an empty region inside a hole. An extractor that keeps
  holes then writes a file missing every later region's data. Each level of
  0.1.0 reads such an archive, and GNU tar, bsdtar, Python and Go extract it
  whole. GNU tar and bsdtar place an empty region only at the file's end, so
  it takes an archive made to have the shape. `data` and `read_entry` are not
  affected.

### Agreement with the reference readers

- The case catalog's 352 archives. In each of the six settings, ferrotape
  gives every case its stated verdict. Wherever it reads one, it reads the
  members the readers that setting stands in for read. Each member's link
  target, size, data, device, mode, owner and times are compared, wherever a
  reader reports them.
- 10,000 archives made by changing the catalog's one to three ways (9,293
  distinct, 2,090 of them read by ferrotape in some setting). None is read
  otherwise than by the readers its setting stands in for.
- 4,362 tar streams in 3,996 published archives (Alpine, Debian and Gentoo
  packages and root filesystems, crates, npm packages, Python sdists,
  Homebrew bottles, container image layers, and release tarballs), 764,771
  members: every stream read at both levels and in every global-header mode,
  none refused.
- 618 members written by `Writer`, at each field's limits and generated: GNU
  tar, Python and Go read every field as written. bsdtar lists every field as
  written but one: a member with an access control list, whose mode it takes
  from the list.

## [0.1.0] - 2026-11-25

The first release, measured against GNU tar 1.35 and Python 3.12.3 as Ubuntu
24.04 packages them, bsdtar 3.8.11 and Go 1.27.0.

### Added

- `Reader`, a tar archive reader over any `Read`, for POSIX ustar and pax, GNU
  and pre-POSIX v7 archives. `next_entry` yields each member as an `Entry`,
  its GNU long name, long link and pax records applied. `data` reads the
  member's data as a `Read`, and `read_entry` reads it whole under a caller's
  limit. `finish` reads the rest of the archive and, under a limit, the
  stream after it, so a decoder beneath checks its trailer. `get_ref` shows
  the source, and `into_inner` returns it where the reader left it: the
  reader reads no further than it has framed.
- `Reader::seeking`, for a source that can seek: data the caller does not
  read is passed over by seeking, each seek held to the source's length.
- `Decoder`, the reader without I/O, for a source a `Read` does not fit (an
  asynchronous stream, a buffer filled as data arrives, an archive in memory
  in a build without `std`). `step` says what it needs next (`Step`: the
  stream's next bytes, read into a buffer it lends, or bytes to pass over),
  or yields a member or the archive's end. `data` and `stored_data` say what
  a member's data holds next (`Chunk`). `filled`, `skipped` and `data_read`
  report what the caller moved, a count of zero ending the stream. The
  decoder counts every byte, and itself frames each member's data and
  padding. Every rule, level, mode and limit of `Reader` applies, since a
  `Reader` is a decoder driven over a `Read`.
- A `std` feature, on by default, holding `Reader`, `Data`, `Writer`,
  `WriteError` and the conversions into `io::Error`. Without it the library
  builds on `core` and `alloc` alone.
- Sparse members, in GNU's old form (typeflag `S`) and pax formats 0.0, 0.1
  and 1.0. `data` delivers the file with its holes as zeros, and
  `Entry::size` is its real size. `Entry::sparse` gives its map (`Sparse`,
  `Region`), and `Reader::stored_data` the stored regions alone. A map is
  read only in the shapes GNU tar, bsdtar, Go and Python extract alike. Any
  other is refused with `ErrorKind::Sparse` and the `SparseFlaw` it shows. A
  real size of 2^60 or more is refused, as is a map larger than
  `Limits::metadata`.
- `Level`, set with `Reader::with_level`. `Strict`, the default, refuses an
  archive that any reader in wide use reads with other members than GNU tar,
  bsdtar, Go and Python do. `Compatible` refuses only one those four read
  apart.
- `GlobalHeaders`, set with `Reader::with_global_headers`: what is done with a
  global extended header holding any record but `comment`. `Refuse`, the
  default, refuses it. `Apply` applies it as GNU tar and Python do. Every
  member would hold a copy of a global `path`, `linkpath`, `uname` or
  `gname`, so `Apply` refuses one longer than 4,095 bytes. `Defer`
  applies nothing, as Go reads it, and bsdtar before libarchive 3.8.10. In
  every mode its records reach the caller once: on the member after it
  (`Entry::global`), or after the last member (`Reader::trailing_global`).
- `Entry` accessors for the member's fields: `path`, `link_target`, `kind`
  (an `EntryKind`, read from the typeflag as GNU tar and bsdtar read it),
  `typeflag` (the byte), `mode`, `uid`, `gid`, `uname`, `gname` and `device`
  (0,0 for a device in a header with no device fields). For its size, `size`
  (the data delivered, zero for the types that have none) and
  `declared_size`. For its times, `mtime`, `atime` and `ctime`, each a
  `Timestamp` rounded down to the nanosecond. For where it lies and what
  described it, `header_block`, `header_offset`, `data_offset`, `pax_records`
  and `global`.
- `PaxRecords`, every record of an extended header, iterated in order
  (`iter`, `Records`) or looked up with `get`. `xattrs` (`Xattrs`) and
  `xattr` give the extended attributes from `SCHILY.xattr.` records.
  `access_acl` and `default_acl` give each access control list in both forms
  an archive records it, as `AclRecords`.
- `Header`, a member to write: a constructor for each kind (`file`,
  `directory`, `symlink`, `hard_link`, `char_device`, `block_device`, `fifo`)
  and a setter for each field (mode, owner ids and names, modification,
  access and change times to the nanosecond, extended attributes, and records
  of the caller's own). `Header::encode` writes a POSIX ustar header block,
  preceded by a pax extended header for whatever the block cannot hold
  exactly. It refuses with a `HeaderError` a header that would not read back
  as set. A member with setuid, setgid or sticky beside an access control
  list is written as GNU tar writes it, and refused by `Level::Strict`.
- `Writer`, which appends each member's header, data and padding to any
  `Write`. `finish` ends the archive and returns the destination.
  `into_inner` returns it without the end marker, for a caller that writes
  what follows itself. `get_ref` shows the destination meanwhile. A failure
  inside a member is a `WriteError` that ends the writer, and converts into
  an `io::Error`.
- `Timestamp`: `new` and `from_secs`, and `secs` and `nanos`.
- `Limits`, set on the reader: the most data a metadata member may declare, 1
  MiB by default. No buffer the reader grows asks for more than one
  allocation can be. So a limit above a sixteenth of the largest allocation
  the target allows is read as that sixteenth: 128 MiB on a 32-bit target.
  `read_entry`'s limit is read likewise as at most half of it.
- `Error`, with the `ErrorKind` and the offset in the stream. A kind's
  details are `HeaderField`, `Keyword`, `Metadata`, `Numeric`, `PaxFraming`
  and `Truncation`, and a `HeaderError`'s `TextField`. A failing source's own
  error is kept as the source. A reader's `Error` converts into an
  `io::Error` that carries it, and a reader whose source fails with one
  returns it as it was. Once a call fails, every later call fails the same
  way, except a refusal of `read_entry`'s limit. A source's failure is
  repeated with its `io::ErrorKind` and message.
- The `differences` page of the documentation. It lists every kind of archive
  on which ferrotape reads otherwise than GNU tar, bsdtar, Go or Python. Each
  row gives what each reader does, what ferrotape does at each level, and the
  catalog cases that show it.

#### Refused at every level

Each refusal has an `ErrorKind`. A stream that is no archive at all is
`ErrorKind::NotATar`, told apart from a damaged one. The reader refuses:

- A header that fails its checksum. The checksum is octal, read as any
  numeric field is. GNU tar and bsdtar pass over a header whose sum is in
  base-256, which Python reads. bsdtar also passes over one with a byte
  after the digits that is not an octal digit, a space or a NUL.
- A numeric field that does not read, or reads negative where it cannot be,
  the device numbers of every header included, whatever its magic. Octal
  digits may follow spaces, and spaces and NULs alone may follow them.
  Anything else after the digits does not read, a NUL then a digit
  included. A field with no digit reads only as NULs alone, or spaces and
  NULs alone with a space first.

  The readers read the rest apart: after spaces and a NUL, Go reads the
  digits that follow, where the others read zero. GNU tar reads device
  numbers only for a device. So another member's blank ones are read as
  zero, where what follows their spaces and NULs reads.
- A declared size of 2^60 or more, in a header or a pax record.
- A pax record that does not frame, a keyword that is empty, holds a NUL, or
  begins with a space or a tab included. GNU tar passes over the space or
  tab, and applies the record that the others do not.
- A pax record the reader applies whose value is a number in any form but
  decimal digits, or an id above 2^32 - 1.
- An empty pax `path`, `linkpath`, `uname` or `gname`, or a NUL in any of
  them.
- An empty or unreadable pax time, or a time before 1970 with a fraction of a
  second.
- A second metadata member of one kind before a member.
- A pax name and a GNU long name that differ.
- A `SCHILY.xattr.` record whose name is empty or spelled with `%3D` or `%25`,
  or whose value is empty. Readers extract these as different attributes.
- A `LIBARCHIVE.xattr.` record that does not repeat a `SCHILY.xattr.` record.
- An `RHT.security.selinux` record beside another record of the label that
  it does not repeat as GNU tar writes the two. Where it is the only record
  of the label, one given twice, empty or holding a NUL.
- A device's `SCHILY.devmajor` or `SCHILY.devminor` record, a missing one
  taken as 0, stating other numbers than its header.
- A `hdrcharset` other than POSIX's two.
- A pax or global header with no records.
- A long link whose value is empty.
- A long name or long link holding no NUL whose padding begins with a byte
  that is not one.
- A pax or global header whose padding begins with a byte that is not NUL.
  Python reads records on into the padding, where the others stop at the
  header's size.
- A global header out of place, or holding a record its mode refuses. Where
  its records are applied, a keyword given twice with different values. In
  every mode, a global `path`, `linkpath`, `uname` or `gname` holding a NUL,
  at which Go fails.
- Typeflags `X`, `A`, `M` and `V`.
- A header without the POSIX magic with bytes in its prefix area.
- A GNU header that is not typeflag `S` holding old sparse slots, or a real
  size for a member that has data.
- A header with an owner name, or a device's number other than 0, whose
  magic and version are neither POSIX's nor GNU's exactly.
- A POSIX header that names its member with a prefix ending in `/`.
- A POSIX header ending in star's trailer that names its member with a
  prefix longer than star's 131 bytes.
- A POSIX header ending in star's trailer whose bytes where star keeps its
  access and change times do not read as numbers (`HeaderField::Atime`,
  `HeaderField::Ctime`). Go reads such a header in star's format, and fails
  at it.
- A member with an empty name.
- A member named as a directory that declares data, or that has a pax record
  other than those the reader applies, `comment` and `hdrcharset`.
- A member of a typeflag GNU tar does not know, named with a trailing `/`.
- A member that is not a link with a link target from a long link or a pax
  `linkpath`.
- A member that is not a directory with a default access control list
  (`SCHILY.acl.default`).
- A hard link with no target, or that declares a size.
- A file or a hard link that is not sparse with a `SCHILY.realsize` record
  other than its size, which bsdtar takes as the size.
- A symbolic link, directory, device or FIFO whose size a pax record
  declares.
- A sparse member whose map takes a shape the readers extract otherwise.
- A pax sparse member whose header ends in star's trailer, which GNU tar
  reads in star's format and misreads.
- An archive that ends early.

#### Refused at `Level::Strict` as well

- A long name or long link with a NUL before its last byte.
- Metadata in a header whose magic and version are not exactly POSIX's or
  GNU's.
- A symbolic link, directory, device or FIFO whose header declares a size.
- A keyword repeated with different values in one pax header.
- A member with setuid, setgid or sticky and an access control list.
  `Compatible` reads it with the header's mode, as GNU tar extracts it.
- A sparse member in a pax format, which Rust's `tar` reads as a plain file
  of its stored data.
- Anything but zeros after the archive's first zero block, in `next_entry`
  and in `finish`.

### Agreement with the reference readers

- The case catalog's 293 archives. In each of the six settings, ferrotape
  gives every case its stated verdict. Wherever it reads one, it reads the
  members the readers that setting stands in for read.
- 10,000 archives made by changing the catalog's one to three ways (9,176
  distinct, 2,213 of them read by ferrotape in some setting). None is read
  otherwise than by the readers its setting stands in for.
- 4,359 tar streams in 3,993 published archives (Alpine, Debian and Gentoo
  packages and root filesystems, crates, npm packages, Python sdists,
  Homebrew bottles, container image layers, and release tarballs), 764,311
  members: every stream read at both levels and in every global-header mode,
  none refused.
- 618 members written by `Writer`, at each field's limits and generated: GNU
  tar, Python and Go read every field as written. bsdtar lists every field as
  written but one: a member with an access control list, whose mode it takes
  from the list.

[0.1.1]: https://github.com/gregordinary/ferrotape/releases/tag/v0.1.1
[0.1.0]: https://github.com/gregordinary/ferrotape/releases/tag/v0.1.0
