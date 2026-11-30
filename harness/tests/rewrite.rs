//! Every case rewritten member by member.
//!
//! Each member ferrotape reads of a case, in each setting, is made into a
//! header to write. Where that is refused, the refusal names something the
//! member has. Otherwise the header, written with the member's data and read
//! back, reports what the member did.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

use ferrotape::{Entry, FromEntryError, GlobalHeaders, Header, HeaderError, Level, Reader, Writer};
use ferrotape_harness::case::Case;
use ferrotape_harness::{case_files, catalog_dir};

/// The largest member rewritten; a sparse file can be far larger than its
/// archive.
const LARGEST: u64 = 1 << 20;

/// The records that say how an archive spells a member, and are written as
/// the writer spells it.
fn spelling(keyword: &[u8]) -> bool {
    const FIELDS: [&[u8]; 11] = [
        b"path",
        b"linkpath",
        b"size",
        b"uid",
        b"gid",
        b"uname",
        b"gname",
        b"mtime",
        b"atime",
        b"ctime",
        b"hdrcharset",
    ];
    FIELDS.contains(&keyword)
        || [
            &b"GNU.sparse."[..],
            b"LIBARCHIVE.xattr.",
            b"SCHILY.dev",
            b"SCHILY.realsize",
        ]
        .iter()
        .any(|prefix| keyword.starts_with(prefix))
}

/// The records of `entry` that state more than its fields, the last of each
/// keyword.
fn stated(entry: &Entry) -> BTreeMap<Vec<u8>, Vec<u8>> {
    entry
        .pax_records()
        .iter()
        .filter(|(keyword, _)| !spelling(keyword))
        .map(|(keyword, value)| (keyword.to_vec(), value.to_vec()))
        .collect()
}

/// Holds `written`, read back, to `read`, the member it was made from.
fn same(read: &Entry, written: &Entry, name: &str) {
    assert_eq!(written.path(), read.path(), "{name}");
    assert_eq!(written.kind(), read.kind(), "{name}");
    assert_eq!(written.link_target(), read.link_target(), "{name}");
    assert_eq!(written.size(), read.size(), "{name}");
    assert_eq!(written.mode(), read.mode(), "{name}");
    assert_eq!(written.uid(), read.uid(), "{name}");
    assert_eq!(written.gid(), read.gid(), "{name}");
    assert_eq!(written.uname(), read.uname(), "{name}");
    assert_eq!(written.gname(), read.gname(), "{name}");
    assert_eq!(written.mtime(), read.mtime(), "{name}");
    assert_eq!(written.atime(), read.atime(), "{name}");
    assert_eq!(written.ctime(), read.ctime(), "{name}");
    assert_eq!(written.device(), read.device(), "{name}");
    assert_eq!(stated(written), stated(read), "{name}");
    assert!(written.sparse().is_none() && written.global().is_empty());
}

#[test]
fn every_member_read_is_written_back_as_it_was_read_or_refused() {
    let mut written = 0;
    let mut refused = BTreeMap::new();
    for path in case_files(&catalog_dir()).unwrap() {
        let case = Case::parse(&fs::read_to_string(&path).unwrap()).unwrap();
        let archive = case.archive.build();
        let name = path.strip_prefix(catalog_dir()).unwrap_or(&path);
        for level in [Level::Strict, Level::Compatible] {
            for mode in [
                GlobalHeaders::Refuse,
                GlobalHeaders::Apply,
                GlobalHeaders::Defer,
            ] {
                let mut reader = Reader::new(&archive[..])
                    .with_level(level)
                    .with_global_headers(mode);
                while let Ok(Some(entry)) = reader.next_entry() {
                    if entry.size() > LARGEST {
                        continue;
                    }
                    let mut data = Vec::new();
                    if reader.data().read_to_end(&mut data).is_err() {
                        break;
                    }
                    let header = match Header::try_from(&entry) {
                        Ok(header) => header,
                        Err(err) => {
                            let what = match err {
                                FromEntryError::Record { .. } => format!("{err:?}"),
                                FromEntryError::Typeflag(flag) => {
                                    assert_eq!(flag, entry.typeflag());
                                    "Typeflag".to_owned()
                                }
                                FromEntryError::DirectoryData { size } => {
                                    assert_eq!(size, entry.size());
                                    "DirectoryData".to_owned()
                                }
                                FromEntryError::LinkTarget { kind } => {
                                    assert_eq!(kind, entry.kind());
                                    assert!(!entry.link_target().is_empty());
                                    "LinkTarget".to_owned()
                                }
                                other => format!("{other:?}"),
                            };
                            *refused.entry(what).or_insert(0) += 1;
                            continue;
                        }
                    };
                    let mut writer = Writer::new(Vec::new());
                    if let Err(err) = writer.append(&header, &data[..]) {
                        let err: HeaderError = match err {
                            ferrotape::WriteError::Header(err) => err,
                            other => panic!("{}: {other}", name.display()),
                        };
                        *refused.entry(format!("{err:?}")).or_insert(0) += 1;
                        continue;
                    }
                    let out = writer.finish().unwrap();
                    let mut back = Reader::new(&out[..]).with_level(Level::Compatible);
                    let again = back.next_entry().unwrap().unwrap();
                    same(&entry, &again, &name.display().to_string());
                    assert_eq!(back.read_entry(LARGEST).unwrap(), data);
                    assert!(back.next_entry().unwrap().is_none());
                    written += 1;
                }
            }
        }
    }
    eprintln!("{written} members written back; refused: {refused:#?}");
    assert!(written >= 1300, "{written} members written back");
    // Each way a conversion is refused is reached.
    for what in ["Typeflag", "DirectoryData", "LinkTarget"] {
        assert!(refused.contains_key(what), "{what}");
    }
    assert!(refused.keys().any(|what| what.starts_with("Record")));
}
