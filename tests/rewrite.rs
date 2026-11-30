//! A header to write, made from a member as it was read, and what a header
//! holds.
//!
//! `harness/tests/rewrite.rs` makes one from every member of the catalog's
//! cases.

#![forbid(unsafe_code)]

mod support;

use ferrotape::{EntryKind, FromEntryError, GlobalHeaders, Header, HeaderError, Level, Timestamp};
use support::{Header as Block, Magic, Reader, Tar, first_at, pax_records};

/// The header made from the first member of `archive`.
fn made(archive: &[u8]) -> Result<Header, FromEntryError> {
    Header::try_from(&first_at(archive, Level::Compatible).unwrap())
}

#[test]
fn a_header_reports_what_is_set_on_it() {
    let mut header = Header::char_device("dev/c", 5, 1);
    header
        .set_mode(0o620)
        .set_owner(7, 8)
        .set_owner_names("u", "g")
        .set_mtime(Timestamp::from_secs(9))
        .set_atime(Timestamp::from_secs(10))
        .set_ctime(Timestamp::from_secs(11))
        .add_xattr("user.a", "1")
        .add_xattr("user.b", "2")
        .add_record("comment", "c");
    assert_eq!(header.kind(), EntryKind::CharDevice);
    assert_eq!(header.path(), b"dev/c");
    assert_eq!(header.link_target(), b"");
    assert_eq!(header.size(), 0);
    assert_eq!(header.device(), Some((5, 1)));
    assert_eq!(header.mode(), 0o620);
    assert_eq!((header.uid(), header.gid()), (7, 8));
    assert_eq!((header.uname(), header.gname()), (&b"u"[..], &b"g"[..]));
    assert_eq!(header.mtime(), Timestamp::from_secs(9));
    assert_eq!(header.atime(), Some(Timestamp::from_secs(10)));
    assert_eq!(header.ctime(), Some(Timestamp::from_secs(11)));
    let xattrs: Vec<_> = header.xattrs().collect();
    assert_eq!(
        xattrs,
        [(&b"user.a"[..], &b"1"[..]), (&b"user.b"[..], &b"2"[..])]
    );
    let records: Vec<_> = header.records().collect();
    assert_eq!(records, [(&b"comment"[..], &b"c"[..])]);

    let file = Header::file("f", 12);
    assert_eq!((file.size(), file.device()), (12, None));
    assert_eq!((file.atime(), file.ctime()), (None, None));
    assert_eq!(Header::symlink("l", "t").link_target(), b"t");
    assert_eq!(Header::hard_link("h", "t").kind(), EntryKind::HardLink);
}

#[test]
fn a_member_is_written_whole() {
    let records = pax_records(&[
        (b"path", b"a/long/path"),
        (b"mtime", b"1700000000.25"),
        (b"atime", b"-5"),
        (b"uid", b"4000000000"),
        (b"uname", b"\xc3\xa9"),
        (b"hdrcharset", b"BINARY"),
        (b"SCHILY.xattr.user.k", b"v"),
        (b"LIBARCHIVE.xattr.user.k", b"dg=="),
        (b"SCHILY.acl.access", b"user::rw-,group::r--,other::r--"),
        (b"SCHILY.realsize", b"2"),
        (b"VENDOR.thing", b"\0 = \n"),
        (b"comment", b""),
    ]);
    let archive = Tar::new().pax(b'x', &records).file("short", b"hi").finish();
    let header = made(&archive).unwrap();
    assert_eq!(header.path(), b"a/long/path");
    assert_eq!(header.size(), 2);
    assert_eq!(header.uid(), 4_000_000_000);
    assert_eq!(header.uname(), b"\xc3\xa9");
    assert_eq!(
        header.mtime(),
        Timestamp::new(1_700_000_000, 250_000_000).unwrap()
    );
    assert_eq!(header.atime(), Some(Timestamp::from_secs(-5)));
    assert_eq!(
        header.xattrs().collect::<Vec<_>>(),
        [(&b"user.k"[..], &b"v"[..])]
    );
    // The records that state more than the fields, in the archive's order.
    assert_eq!(
        header.records().collect::<Vec<_>>(),
        [
            (
                &b"SCHILY.acl.access"[..],
                &b"user::rw-,group::r--,other::r--"[..]
            ),
            (b"VENDOR.thing", b"\0 = \n"),
            (b"comment", b""),
        ]
    );
    assert!(header.encode().is_ok());
}

#[test]
fn a_keyword_given_twice_is_written_once_with_its_last_value() {
    let records = pax_records(&[
        (b"VENDOR.a", b"1"),
        (b"SCHILY.xattr.user.k", b"old"),
        (b"VENDOR.b", b"2"),
        (b"VENDOR.a", b"3"),
        (b"SCHILY.xattr.user.k", b"new"),
    ]);
    let archive = Tar::new().pax(b'x', &records).file("f", b"").finish();
    let header = made(&archive).unwrap();
    assert_eq!(
        header.records().collect::<Vec<_>>(),
        [(&b"VENDOR.b"[..], &b"2"[..]), (b"VENDOR.a", b"3")]
    );
    assert_eq!(
        header.xattrs().collect::<Vec<_>>(),
        [(&b"user.k"[..], &b"new"[..])]
    );
    assert!(header.encode().is_ok());
}

#[test]
fn every_kind_is_written_as_itself() {
    for (typeflag, name, kind) in [
        (b'0', "f", EntryKind::File),
        (0, "f", EntryKind::File),
        (b'7', "f", EntryKind::File),
        (b'1', "h", EntryKind::HardLink),
        (b'2', "s", EntryKind::Symlink),
        (b'3', "c", EntryKind::CharDevice),
        (b'4', "b", EntryKind::BlockDevice),
        (b'5', "d/", EntryKind::Directory),
        (b'0', "d/", EntryKind::Directory),
        (b'6', "p", EntryKind::Fifo),
    ] {
        let mut block = Block::new(name, typeflag, 0);
        if matches!(kind, EntryKind::HardLink | EntryKind::Symlink) {
            block.link = b"t".to_vec();
        }
        let mut block = block.block();
        block[329..336].copy_from_slice(b"0000010");
        block[337..344].copy_from_slice(b"0000011");
        support::seal(&mut block);
        let header = made(&Tar::new().block(&block).finish()).unwrap();
        assert_eq!(header.kind(), kind);
        assert_eq!(header.path(), name.as_bytes());
        let device = matches!(kind, EntryKind::CharDevice | EntryKind::BlockDevice);
        assert_eq!(header.device(), device.then_some((8, 9)));
        assert!(header.encode().is_ok());
    }
}

#[test]
fn what_a_header_cannot_hold_is_refused() {
    let member = |typeflag, name: &str, data: &[u8]| {
        let mut block = Block::new(name, typeflag, data.len() as u64);
        block.magic = Magic::Gnu;
        Tar::new().entry(block, data).finish()
    };
    // A typeflag no reader knows, a regular file to each.
    for typeflag in *b"ZENI" {
        assert_eq!(
            made(&member(typeflag, "f", b"")),
            Err(FromEntryError::Typeflag(typeflag))
        );
    }
    // A directory with data, and one of the same type with none.
    assert_eq!(
        made(&member(b'D', "d/", b"Yf\0\0")),
        Err(FromEntryError::DirectoryData { size: 4 })
    );
    assert_eq!(
        made(&member(b'D', "d/", b"")).unwrap().kind(),
        EntryKind::Directory
    );
    // A target in the header of a member that is not a link.
    let mut block = Block::new("f", b'0', 0);
    block.link = b"t".to_vec();
    assert_eq!(
        made(&Tar::new().header(&block).finish()),
        Err(FromEntryError::LinkTarget {
            kind: EntryKind::File
        })
    );
    // Records the writer reserves and the fields do not restate.
    for (typeflag, name, keyword, value) in [
        (b'0', "f", &b"RHT.security.selinux"[..], &b"u:r:t:s0"[..]),
        (b'5', "d/", b"GNU.dumpdir", b"Yf\0\0"),
        (b'5', "d/", b"SCHILY.realsize", b"1024"),
        (b'0', "f", b"SCHILY.devmajor", b"1"),
    ] {
        let archive = Tar::new()
            .pax(b'x', &pax_records(&[(keyword, value)]))
            .header(&Block::new(name, typeflag, 0))
            .finish();
        let err = made(&archive).unwrap_err();
        assert_eq!(
            err,
            FromEntryError::Record {
                keyword: keyword.to_vec()
            }
        );
    }
    let text = FromEntryError::Record {
        keyword: b"GNU.dumpdir".to_vec(),
    };
    assert_eq!(
        text.to_string(),
        "the pax record `GNU.dumpdir` is not written"
    );
    assert_eq!(format!("{text:?}"), r#"Record { keyword: "GNU.dumpdir" }"#);
    assert_eq!(
        FromEntryError::Typeflag(b'Z').to_string(),
        "a member of typeflag `Z` is not written"
    );
    assert_eq!(
        FromEntryError::DirectoryData { size: 4 }.to_string(),
        "a directory's 4 bytes of data are not written"
    );
    assert_eq!(
        FromEntryError::LinkTarget {
            kind: EntryKind::Fifo
        }
        .to_string(),
        "a link target is not written for a FIFO"
    );
}

#[test]
fn a_value_the_writer_does_not_write_is_refused_as_it_is_encoded() {
    // A symbolic link with no target, and one named as a directory, are read.
    let link = Tar::new().header(&Block::new("l", b'2', 0)).finish();
    assert_eq!(
        made(&link).unwrap().encode(),
        Err(HeaderError::EmptyLinkTarget)
    );
    let mut block = Block::new("l/", b'2', 0);
    block.link = b"t".to_vec();
    let slash = Tar::new().header(&block).finish();
    assert_eq!(
        made(&slash).unwrap().encode(),
        Err(HeaderError::TrailingSlash)
    );
}

#[test]
fn a_sparse_member_is_written_as_its_file() {
    let records = pax_records(&[
        (b"GNU.sparse.major", b"1"),
        (b"GNU.sparse.minor", b"0"),
        (b"GNU.sparse.name", b"sp"),
        (b"GNU.sparse.realsize", b"2048"),
        (b"SCHILY.realsize", b"9"),
        (b"VENDOR.k", b"v"),
    ]);
    let mut body = b"2\n1024\n512\n2048\n0\n".to_vec();
    body.resize(512, 0);
    body.extend([b'S'; 512]);
    let archive = Tar::new()
        .pax(b'x', &records)
        .entry(
            Block::new("GNUSparseFile.0/sp", b'0', body.len() as u64),
            &body,
        )
        .finish();
    let header = made(&archive).unwrap();
    assert_eq!((header.path(), header.size()), (&b"sp"[..], 2048));
    assert_eq!(
        header.records().collect::<Vec<_>>(),
        [(&b"VENDOR.k"[..], &b"v"[..])]
    );
}

#[test]
fn a_global_header_s_records_are_written_where_the_reader_applies_them() {
    let archive = Tar::new()
        .pax(b'g', &pax_records(&[(b"uid", b"77"), (b"gname", b"g")]))
        .file("f", b"")
        .finish();
    for (mode, owner, gname) in [
        (GlobalHeaders::Apply, 77, &b"g"[..]),
        (GlobalHeaders::Defer, 0, b""),
    ] {
        let mut reader = Reader::new(&archive[..])
            .with_level(Level::Compatible)
            .with_global_headers(mode);
        let entry = reader.next_entry().unwrap().unwrap();
        let header = Header::try_from(&entry).unwrap();
        assert_eq!((header.uid(), header.gname()), (owner, gname));
        assert_eq!(header.records().count(), 0);
    }
}
