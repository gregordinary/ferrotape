//! The reader over arbitrary input: reading never panics, and what it
//! reports depends on neither how it is driven nor a setting that ought not
//! to change it.
//!
//! The input is read as an archive at each level in each global-header mode,
//! five ways: from a `Read`, and by seeking, each once reading every member's
//! data and once skipping it; and by a `Decoder` handed the input in pieces
//! whose sizes the input chooses. Checked:
//!
//! - the five ways list the same members, data aside, and end alike, a
//!   refusal with the same kind at the same offset; the decoder lists the
//!   same data as the reader;
//! - a refusal is final: the next call fails with the same kind and offset;
//! - a member's path is not empty, and no name a member has holds a NUL;
//! - no member has a holes record, and none named as a directory has a name
//!   some reader may fail to convert, and no pax sparse member a header GNU
//!   tar reads as star's;
//! - at Strict, the owner a member's header names is the one reported;
//! - each member's data is its size, from its data offset, within the input,
//!   and each member's header follows the last one's; a sparse member's
//!   stored data is its regions' lengths, within the input. Where its file
//!   is at most [`EXPAND`] bytes, it is read both ways, and the stored data
//!   placed at the regions in a file of zeros is the file;
//! - [`Level::Strict`] reads nothing [`Level::Compatible`] reads otherwise:
//!   the members Strict lists are the first Compatible lists, and where
//!   Strict reads the whole archive, Compatible reads the same. Likewise
//!   [`GlobalHeaders::Refuse`] against `Apply` and `Defer`;
//! - a member whose header converts to one to write, and encodes, reads back
//!   as it was.
//!
//! A header is read only where its checksum matches, which a mutation almost
//! never leaves it doing. Most mutants therefore have the checksum of every
//! header in them computed again ([`reseal`]).

#![no_main]
#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use ferrotape::{
    Chunk, Decoder, Entry, EntryKind, Error, ErrorKind, GlobalHeaders, Header, Level, Reader, Step,
    Writer,
};
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};

/// The most `finish` reads after the archive: more than any input holds.
const TRAILING: u64 = 1 << 32;

/// A block's length.
const BLOCK: u64 = 512;

/// The largest sparse file read whole; a larger one's stored data alone is
/// read, since a map of a few blocks can describe 2^60 - 1 bytes.
const EXPAND: u64 = 1 << 20;

/// How one way of reading reads each member's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    /// As its file, or, for a sparse file past [`EXPAND`], as stored.
    File,
    /// As the archive stores it.
    Stored,
    /// Not at all.
    Skipped,
}

impl View {
    /// Whether `entry`'s data is read as the archive stores it.
    fn stored(self, entry: &Entry) -> bool {
        self == View::Stored || entry.sparse().is_some_and(|map| map.real_size() > EXPAND)
    }

    /// How many bytes `entry`'s data holds, read this way.
    fn length(self, entry: &Entry) -> u64 {
        if self.stored(entry) {
            stored(entry)
        } else {
            entry.size()
        }
    }
}

/// The bytes of a member's data the archive stores.
fn stored(entry: &Entry) -> u64 {
    entry.sparse().map_or(entry.size(), |map| map.stored_size())
}

/// A member as one way of reading lists it: its data where that way read it
/// whole.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    entry: Entry,
    data: Option<Vec<u8>>,
}

/// How one way of reading ended: the records of a global header after the
/// last member, or a refusal.
type End = Result<Vec<(Vec<u8>, Vec<u8>)>, (ErrorKind, u64)>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Listing {
    members: Vec<Member>,
    end: End,
}

impl Listing {
    /// Whether a sparse member is listed.
    fn sparse(&self) -> bool {
        self.members
            .iter()
            .any(|member| member.entry.sparse().is_some())
    }

    fn without_data(&self) -> Listing {
        Listing {
            members: self
                .members
                .iter()
                .map(|member| Member {
                    entry: member.entry.clone(),
                    data: None,
                })
                .collect(),
            end: self.end.clone(),
        }
    }
}

fn refusal(err: &Error) -> (ErrorKind, u64) {
    (err.kind().clone(), err.offset())
}

/// Every member `reader` yields, each one's data read as `view` says, then
/// `finish`.
fn list<R: Read>(mut reader: Reader<R>, view: View, input: u64) -> Listing {
    let mut members: Vec<Member> = Vec::new();
    let end = loop {
        let entry = match reader.next_entry() {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                break match reader.finish(TRAILING) {
                    Ok(()) => Ok(reader
                        .trailing_global()
                        .iter()
                        .map(|(keyword, value)| (keyword.to_vec(), value.to_vec()))
                        .collect()),
                    Err(err) => Err(refusal(&err)),
                };
            }
            Err(err) => break Err(refusal(&err)),
        };
        assert!(!entry.path().is_empty());
        for name in [
            entry.path(),
            entry.link_target(),
            entry.uname(),
            entry.gname(),
        ] {
            assert!(!name.contains(&0));
        }
        assert_eq!(entry.header_offset() % BLOCK, 0);
        assert_eq!(entry.data_offset() % BLOCK, 0);
        assert!(entry.data_offset() >= entry.header_offset() + BLOCK);
        if let Some(last) = members.last() {
            let past = last.entry.data_offset() + stored(&last.entry).next_multiple_of(BLOCK);
            assert!(entry.header_offset() >= past);
        }
        if view == View::Skipped {
            members.push(Member { entry, data: None });
            continue;
        }
        let mut data = Vec::new();
        let want = view.length(&entry);
        // One byte past what the data holds, so data that runs on fails the
        // length check below rather than filling memory.
        let read = if view.stored(&entry) {
            reader.stored_data().take(want + 1).read_to_end(&mut data)
        } else {
            reader.data().take(want + 1).read_to_end(&mut data)
        };
        match read {
            Ok(_) => {
                assert_eq!(data.len() as u64, want);
                assert!(entry.data_offset() + stored(&entry) <= input);
                if let Some(map) = entry.sparse() {
                    let mut at = 0;
                    for region in map.regions() {
                        assert!(region.offset() >= at);
                        at = region.end();
                    }
                    assert_eq!(at, map.real_size());
                }
                members.push(Member {
                    entry,
                    data: Some(data),
                });
            }
            Err(failure) => {
                members.push(Member { entry, data: None });
                let err = reader
                    .next_entry()
                    .expect_err("a failed read of a member's data is final");
                // The data's failure carries the reader's error.
                let carried = failure
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<Error>())
                    .expect("the reader's error, carried");
                assert_eq!(refusal(carried), refusal(&err));
                break Err(refusal(&err));
            }
        }
    };
    if let Err((kind, offset)) = &end {
        let again = reader.next_entry().expect_err("a refusal is final");
        assert_eq!((again.kind(), again.offset()), (kind, *offset));
    }
    Listing { members, end }
}

/// The sizes a decoder's driver hands it the input in, cycling: chosen by
/// the input, from a byte at a time to more than a block.
fn split(input: &[u8]) -> [usize; 4] {
    let seed = input.iter().fold(0x811c_9dc5_u32, |h, byte| {
        (h ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    });
    let at = |shift: u32, most: u32| ((seed >> shift) % most) as usize + 1;
    [at(0, 13), at(8, 1031), 512, at(16, 4099)]
}

/// Every member `decoder` yields over `input`, handed the input in pieces of
/// `sizes`, each member's data read as `view` says, then `finish`.
fn decode(input: &[u8], decoder: Decoder, sizes: [usize; 4], view: View) -> Listing {
    let mut decoder = decoder;
    let mut rest = input;
    let mut turn = 0;
    let mut piece = |want: u64, rest: &[u8]| {
        turn += 1;
        usize::try_from(want)
            .unwrap_or(usize::MAX)
            .min(sizes[turn % sizes.len()])
            .min(rest.len())
    };
    let mut members = Vec::new();
    let mut finishing = false;
    let end = loop {
        let step = match decoder.step() {
            Ok(step) => step,
            Err(err) => break Err(refusal(&err)),
        };
        match step {
            Step::Read(buf) => {
                let count = piece(buf.len() as u64, rest);
                buf[..count].copy_from_slice(&rest[..count]);
                rest = &rest[count..];
                decoder.filled(count);
            }
            Step::Skip(count) => {
                let count = piece(count, rest);
                rest = &rest[count..];
                decoder.skipped(count as u64);
            }
            Step::Entry(entry) => {
                assert!(!finishing, "finishing delivers no member");
                let want = view.length(&entry);
                let mut data = Vec::new();
                let read = loop {
                    assert!(data.len() as u64 <= want, "the data runs past its size");
                    let chunk = if view.stored(&entry) {
                        decoder.stored_data()
                    } else {
                        decoder.data()
                    };
                    match chunk {
                        Ok(Chunk::Read(count)) => {
                            let count = piece(count, rest);
                            data.extend_from_slice(&rest[..count]);
                            rest = &rest[count..];
                            decoder.data_read(count as u64);
                        }
                        Ok(Chunk::Zeros(count)) => {
                            let count = piece(count, &[0; 4096]).max(1);
                            data.resize(data.len() + count, 0);
                            decoder.data_read(count as u64);
                        }
                        Ok(Chunk::End) => break Ok(()),
                        Err(err) => break Err(err),
                    }
                };
                match read {
                    Ok(()) => members.push(Member {
                        entry,
                        data: Some(data),
                    }),
                    Err(err) => {
                        members.push(Member { entry, data: None });
                        let again = decoder.step().expect_err("a refusal is final");
                        assert_eq!(refusal(&again), refusal(&err));
                        break Err(refusal(&err));
                    }
                }
            }
            Step::End if finishing => {
                break Ok(decoder
                    .trailing_global()
                    .iter()
                    .map(|(keyword, value)| (keyword.to_vec(), value.to_vec()))
                    .collect());
            }
            Step::End => {
                decoder.finish(TRAILING);
                finishing = true;
            }
        }
    };
    if let Err((kind, offset)) = &end {
        let again = decoder.step().expect_err("a refusal is final");
        assert_eq!((again.kind(), again.offset()), (kind, *offset));
    }
    Listing { members, end }
}

/// The sparse members of `file` and `stored`, one archive listed in the two
/// views, whose files are read whole. The stored data, placed at the map's
/// regions in a file of zeros, is the file.
fn views_agree(file: &Listing, stored: &Listing) {
    for (whole, regions) in file.members.iter().zip(&stored.members) {
        let Some(map) = whole.entry.sparse().filter(|map| map.real_size() <= EXPAND) else {
            continue;
        };
        let (Some(whole), Some(regions)) = (&whole.data, &regions.data) else {
            continue;
        };
        let mut placed = vec![0u8; whole.len()];
        let mut rest = regions.as_slice();
        for region in map.regions() {
            let (bytes, after) = rest.split_at(region.length() as usize);
            placed[region.offset() as usize..region.end() as usize].copy_from_slice(bytes);
            rest = after;
        }
        assert!(rest.is_empty());
        assert!(placed == *whole, "{map:?}");
    }
}

/// The member, written again from what was read of it, where its header
/// converts and encodes, reads back as it was.
fn rewritten(member: &Member) {
    let (entry, Some(data)) = (&member.entry, &member.data) else {
        return;
    };
    if data.len() as u64 != entry.size() {
        // A sparse file read as stored.
        return;
    }
    let Ok(header) = Header::try_from(entry) else {
        return;
    };
    let mut writer = Writer::new(Vec::new());
    if writer.append(&header, data.as_slice()).is_err() {
        return;
    }
    let archive = writer.finish().expect("writing to memory");
    let mut reader = Reader::new(archive.as_slice()).with_level(Level::Compatible);
    let again = reader
        .next_entry()
        .expect("what the writer writes is read")
        .expect("the member");
    let fields = |entry: &Entry| {
        (
            (
                entry.path().to_vec(),
                entry.link_target().to_vec(),
                entry.uname().to_vec(),
                entry.gname().to_vec(),
            ),
            (entry.kind(), entry.size(), entry.mode(), entry.device()),
            (entry.uid(), entry.gid()),
            (entry.mtime(), entry.atime(), entry.ctime()),
        )
    };
    assert_eq!(fields(&again), fields(entry), "{entry:#?}");
    for (name, _) in entry.pax_records().xattrs() {
        assert_eq!(
            again.pax_records().xattr(name),
            entry.pax_records().xattr(name),
            "{entry:#?}"
        );
    }
    for (keyword, value) in header.records() {
        assert_eq!(again.pax_records().get(keyword), Some(value), "{entry:#?}");
        assert_eq!(entry.pax_records().get(keyword), Some(value), "{entry:#?}");
    }
    let mut back = Vec::new();
    reader.data().read_to_end(&mut back).expect("its data");
    assert!(back == *data, "{entry:#?}");
}

/// No member has a record bsdtar alone reads as a map of holes, and a regular
/// member named as a directory has no name bsdtar may fail to convert, after
/// which it reads a regular file.
fn records_agree(entry: &Entry) {
    let records = entry.pax_records();
    assert!(records.get(b"SUN.holesdata").is_none(), "{entry:#?}");
    if matches!(entry.typeflag(), b'0' | 0 | b'7')
        && entry.kind() == EntryKind::Directory
        && records.get(b"hdrcharset") != Some(b"BINARY")
    {
        for keyword in [&b"path"[..], b"uname", b"gname"] {
            assert!(
                records.get(keyword).is_none_or(<[u8]>::is_ascii),
                "{entry:#?}"
            );
        }
    }
}

/// No pax sparse member has a header GNU tar reads in star's format, misreading
/// the member and losing those after it.
fn star_agrees(entry: &Entry) {
    let block = entry.header_block();
    let time = |field: &[u8]| matches!(field, [b'0'..=b'7', .., b' ']);
    let star = block[475] == 0 && time(&block[476..488]) && time(&block[488..500]);
    assert!(
        !(entry.sparse().is_some() && entry.typeflag() == b'0' && star),
        "{entry:#?}"
    );
}

/// At Strict, the owner's names a member's own header holds are those
/// reported, the starts of them, or none: GNU tar extracts by the header's,
/// and bsdtar and Python by a record's.
fn owner_agrees(entry: &Entry) {
    let block = entry.header_block();
    if !matches!(&block[257..263], b"ustar\0" | b"ustar ") {
        return;
    }
    for (field, name) in [(265..297, entry.uname()), (297..329, entry.gname())] {
        let own = block[field].split(|byte| *byte == 0).next().unwrap_or(&[]);
        assert!(
            own.is_empty() || own == name || (own.len() >= 31 && name.starts_with(own)),
            "{entry:#?}"
        );
    }
}

/// `narrow`'s members are `wide`'s first, and where `narrow` reads the whole
/// archive, `wide` reads the same.
fn contained(narrow: &Listing, wide: &Listing, what: &str) {
    assert!(
        wide.members.starts_with(&narrow.members),
        "{what}: {narrow:#?} against {wide:#?}",
    );
    if narrow.end.is_ok() {
        assert_eq!(narrow, wide, "{what}");
    }
}

const LEVELS: [Level; 2] = [Level::Strict, Level::Compatible];
const MODES: [GlobalHeaders; 3] = [
    GlobalHeaders::Refuse,
    GlobalHeaders::Apply,
    GlobalHeaders::Defer,
];

/// Where a header block keeps its size, its checksum and its typeflag.
const SIZE: std::ops::Range<usize> = 124..136;
const CHECKSUM: std::ops::Range<usize> = 148..156;
const TYPEFLAG: usize = 156;

/// Computes the checksum of each header block of `archive` again: each block
/// past the data the header before it declares, as far as a block of zeros or
/// a size that is not octal digits.
fn reseal(archive: &mut [u8]) {
    let mut at = 0;
    while let Some(block) = archive.get_mut(at..at + BLOCK as usize) {
        if block.iter().all(|byte| *byte == 0) {
            return;
        }
        block[CHECKSUM].fill(b' ');
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        // A link, a device, a directory and a FIFO have no data after them.
        let size = if matches!(block[TYPEFLAG], b'1'..=b'6') {
            0
        } else {
            let digits = block[SIZE].trim_ascii_end();
            let digits = digits.strip_suffix(b"\0").unwrap_or(digits);
            let Some(size) = std::str::from_utf8(digits)
                .ok()
                .and_then(|digits| usize::from_str_radix(digits, 8).ok())
            else {
                return;
            };
            size
        };
        let Some(next) = size
            .checked_next_multiple_of(BLOCK as usize)
            .and_then(|data| data.checked_add(at + BLOCK as usize))
        else {
            return;
        };
        at = next;
    }
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let size = fuzzer_mutate(data, size, max_size);
    // One mutant in eight is left as it is, its checksums as they fall.
    if !seed.is_multiple_of(8) {
        reseal(&mut data[..size]);
    }
    size
});

fuzz_target!(|input: &[u8]| {
    let length = input.len() as u64;
    let mut listings = Vec::new();
    for level in LEVELS {
        for mode in MODES {
            let set = |reader: Reader<_>| reader.with_level(level).with_global_headers(mode);
            let reading = list(set(Reader::new(input)), View::File, length);
            let skipping = list(set(Reader::new(input)), View::Skipped, length);
            let seeking = list(
                Reader::seeking(Cursor::new(input))
                    .with_level(level)
                    .with_global_headers(mode),
                View::File,
                length,
            );
            let seeking_skipping = list(
                Reader::seeking(Cursor::new(input))
                    .with_level(level)
                    .with_global_headers(mode),
                View::Skipped,
                length,
            );
            let decoder = || Decoder::new().with_level(level).with_global_headers(mode);
            let decoding = decode(input, decoder(), split(input), View::File);
            if reading.sparse() {
                let regions = list(set(Reader::new(input)), View::Stored, length);
                assert_eq!(regions.without_data(), skipping, "{level:?} {mode:?}");
                views_agree(&reading, &regions);
                let decoding = decode(input, decoder(), split(input), View::Stored);
                assert_eq!(regions, decoding, "{level:?} {mode:?}, {:?}", split(input));
            }
            assert_eq!(reading, seeking, "{level:?} {mode:?}");
            assert_eq!(reading, decoding, "{level:?} {mode:?}, {:?}", split(input));
            assert_eq!(reading.without_data(), skipping, "{level:?} {mode:?}");
            assert_eq!(skipping, seeking_skipping, "{level:?} {mode:?}");
            if level == Level::Compatible {
                reading.members.iter().for_each(rewritten);
            }
            reading.members.iter().for_each(|member| {
                records_agree(&member.entry);
                star_agrees(&member.entry);
            });
            if level == Level::Strict {
                reading
                    .members
                    .iter()
                    .for_each(|member| owner_agrees(&member.entry));
            }
            listings.push(((level, mode), reading));
        }
    }
    let at = |level, mode| {
        &listings
            .iter()
            .find(|(setting, _)| *setting == (level, mode))
            .expect("every setting is read")
            .1
    };
    for mode in MODES {
        contained(
            at(Level::Strict, mode),
            at(Level::Compatible, mode),
            &format!("Strict within Compatible, {mode:?}"),
        );
    }
    for level in LEVELS {
        for mode in [GlobalHeaders::Apply, GlobalHeaders::Defer] {
            contained(
                at(level, GlobalHeaders::Refuse),
                at(level, mode),
                &format!("Refuse within {mode:?}, {level:?}"),
            );
        }
    }
});
