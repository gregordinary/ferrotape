//! ferrotape's reading of a case, and how it is held to the reference
//! readers' readings.

use std::fmt;
use std::io::Read as _;

use ferrotape::{EntryKind, GlobalHeaders, Reader as TarReader};

use crate::case::{Case, Level, Mode, Reader, Verdict};
use crate::reading::{Data, End, Member, Reading};

/// How far past the end marker `finish` reads.
const TRAILING_LIMIT: u64 = 1 << 20;

/// One member as ferrotape reads it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Read {
    /// The member's kind.
    pub kind: EntryKind,
    /// Its typeflag byte.
    pub typeflag: u8,
    /// Its path.
    pub path: Vec<u8>,
    /// Its link target.
    pub link: Vec<u8>,
    /// Its size.
    pub size: u64,
    /// The size its archive declares for it.
    pub declared: u64,
    /// A device's major and minor numbers.
    pub device: Option<(u32, u32)>,
    /// Its mode.
    pub mode: u32,
    /// Its modification time, in whole seconds, floored.
    pub mtime: i64,
    /// Its modification time as Python holds a pax record's, where one of
    /// its own or an applied global one states it: as a floating-point
    /// number, floored.
    pub float_mtime: Option<i128>,
    /// Its access time, in whole seconds, floored.
    pub atime: Option<i64>,
    /// Its change time, in whole seconds, floored.
    pub ctime: Option<i64>,
    /// Its owner's id.
    pub uid: u32,
    /// Its group's id.
    pub gid: u32,
    /// Its owner's name.
    pub uname: Vec<u8>,
    /// Its group's name.
    pub gname: Vec<u8>,
    /// Its data.
    pub data: Vec<u8>,
    /// For a sparse member, its data again from the stored data alone: each
    /// region's bytes placed in a file of zeros. `None` for any other, and
    /// where reading the data failed.
    pub placed: Option<Vec<u8>>,
    /// Whether its pax records hold a list's text, POSIX.1e's access or
    /// default list or an NFSv4 list (`SCHILY.acl.access`,
    /// `SCHILY.acl.default`, `SCHILY.acl.ace`), from which bsdtar takes its
    /// mode.
    pub lists: bool,
    /// Whether its pax records hold a `SCHILY.realsize` record, from which
    /// bsdtar lists a GNU dumpdir's size.
    pub real_size: bool,
    /// Whether its header ends in star's trailer, under which Go reports
    /// star's access and change times.
    pub star: bool,
    /// Whether its header has GNU's magic, under which bsdtar and Go report
    /// the change time GNU's layout keeps at byte 357.
    pub gnu: bool,
    /// Whether GNU tar reads its header as a v7 one, and so lists its owner by
    /// id alone.
    pub v7: bool,
}

impl Read {
    /// Whether its type has data. Go and Python report what a member of any
    /// other declares as its size, and read none.
    fn has_data(&self) -> bool {
        !matches!(self.typeflag, b'1'..=b'6')
    }
}

/// The `ErrorKind` variant's name, which a verdict states; for a sparse
/// member, with its `SparseFlaw` in parentheses.
pub fn kind_name(error: &ferrotape::Error) -> String {
    // A sparse member's refusal names the rule it breaks.
    if let ferrotape::ErrorKind::Sparse(flaw) = error.kind() {
        return format!("Sparse({flaw:?})");
    }
    let debug = format!("{:?}", error.kind());
    debug
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// A pax record's time as a floating-point number, floored.
fn float(record: &[u8]) -> Option<i128> {
    let time = std::str::from_utf8(record).ok()?.parse::<f64>().ok()?;
    Some(time.floor() as i128)
}

/// Reads `archive` in one setting, as a program would: each member and its
/// data, then `finish`. The members are those read before a refusal.
pub fn read(archive: &[u8], level: Level, mode: Mode) -> (Vec<Read>, Verdict) {
    let level = match level {
        Level::Strict => ferrotape::Level::Strict,
        Level::Compatible => ferrotape::Level::Compatible,
    };
    let mode = match mode {
        Mode::Refuse => GlobalHeaders::Refuse,
        Mode::Apply => GlobalHeaders::Apply,
        Mode::Defer => GlobalHeaders::Defer,
    };
    let refused = |error: &ferrotape::Error| Verdict::Refused {
        kind: kind_name(error),
        offset: error.offset(),
    };
    let opened = || {
        TarReader::new(archive)
            .with_level(level)
            .with_global_headers(mode)
    };
    let mut reader = opened();
    // The same archive again, moved member by member beside the first, for
    // each sparse member's data as stored.
    let mut regions = opened();
    let mut members = Vec::new();
    // The time the global headers so far state, where they are applied.
    let mut global_mtime = None;
    loop {
        match reader.next_entry() {
            Ok(None) => break,
            Ok(Some(entry)) => {
                if matches!(mode, GlobalHeaders::Apply)
                    && let Some(record) = entry.global().get(b"mtime")
                {
                    global_mtime = float(record);
                }
                // One byte past the size, which no member's data reaches, so
                // data that runs on shows as a difference rather than
                // filling memory.
                let mut data = Vec::new();
                let failed = reader
                    .data()
                    .take(entry.size().saturating_add(1))
                    .read_to_end(&mut data)
                    .err();
                let _ = regions.next_entry();
                let placed = entry
                    .sparse()
                    .filter(|_| failed.is_none())
                    .map(|map| place(map, regions.stored_data()));
                members.push(Read {
                    kind: entry.kind(),
                    typeflag: entry.typeflag(),
                    path: entry.path().to_vec(),
                    link: entry.link_target().to_vec(),
                    size: entry.size(),
                    declared: entry.declared_size(),
                    device: entry.device(),
                    mode: entry.mode(),
                    mtime: entry.mtime().secs(),
                    float_mtime: entry
                        .pax_records()
                        .get(b"mtime")
                        .map_or(global_mtime, float),
                    atime: entry.atime().map(|time| time.secs()),
                    ctime: entry.ctime().map(|time| time.secs()),
                    uid: entry.uid(),
                    gid: entry.gid(),
                    uname: entry.uname().to_vec(),
                    gname: entry.gname().to_vec(),
                    data,
                    placed,
                    lists: [
                        &b"SCHILY.acl.access"[..],
                        b"SCHILY.acl.default",
                        b"SCHILY.acl.ace",
                    ]
                    .iter()
                    .any(|keyword| entry.pax_records().get(keyword).is_some()),
                    real_size: entry.pax_records().get(b"SCHILY.realsize").is_some(),
                    star: entry.header_block()[257..263] == *b"ustar\0"
                        && entry.header_block()[508..] == *b"tar\0",
                    gnu: entry.header_block()[257..263] == *b"ustar ",
                    v7: entry.header_block()[257..263] != *b"ustar\0"
                        && entry.header_block()[257..265] != *b"ustar  \0",
                });
                if let Some(error) = failed {
                    let verdict = match error.downcast::<ferrotape::Error>() {
                        Ok(error) => refused(&error),
                        Err(error) => Verdict::Refused {
                            kind: format!("Io({error})"),
                            offset: 0,
                        },
                    };
                    return (members, verdict);
                }
            }
            Err(error) => return (members, refused(&error)),
        }
    }
    match reader.finish(TRAILING_LIMIT) {
        Ok(()) => (members, Verdict::Read),
        Err(error) => (members, refused(&error)),
    }
}

/// The file `map` describes, from its stored data alone: each region's bytes
/// at the region's offset, and zeros elsewhere. Shorter where the stored data
/// is.
fn place(map: &ferrotape::Sparse, mut stored: impl std::io::Read) -> Vec<u8> {
    let mut file = Vec::new();
    for region in map.regions() {
        let at = usize::try_from(region.offset()).unwrap_or(usize::MAX);
        if region.length() > 0 {
            file.resize(at, 0);
            let read = (&mut stored).take(region.length()).read_to_end(&mut file);
            if read.ok().map(|n| n as u64) != Some(region.length()) {
                return file;
            }
        }
    }
    file.resize(usize::try_from(map.real_size()).unwrap_or(usize::MAX), 0);
    file
}

/// Whether `theirs`, the path `reader` reports, names the member `ours`
/// does. Python drops a directory's trailing slashes from its name, and
/// extracts the same directory.
fn same_path(reader: Reader, ours: &[u8], theirs: &[u8]) -> bool {
    if reader != Reader::Python {
        return ours == theirs;
    }
    let trim = |path: &[u8]| -> Vec<u8> {
        let end = path.iter().rposition(|b| *b != b'/').map_or(0, |at| at + 1);
        path[..end].to_vec()
    };
    ours == theirs || (ours.ends_with(b"/") && trim(ours) == theirs)
}

/// The kind a listing's mode column shows, as the reader extracts it. GNU tar
/// lists a contiguous file as `C` and extracts it as a regular file, or as a
/// directory where its name ends in `/`; it lists an unknown typeflag as `?`
/// and extracts a regular file.
fn listed_kind(reader: Reader, listed: u8, path: &[u8]) -> Option<EntryKind> {
    let gnu = reader == Reader::GnuTar;
    Some(match listed {
        b'-' => EntryKind::File,
        b'd' => EntryKind::Directory,
        b'l' => EntryKind::Symlink,
        b'h' => EntryKind::HardLink,
        b'c' => EntryKind::CharDevice,
        b'b' => EntryKind::BlockDevice,
        b'p' => EntryKind::Fifo,
        b'C' if gnu && path.ends_with(b"/") => EntryKind::Directory,
        b'C' | b'?' if gnu => EntryKind::File,
        _ => return None,
    })
}

/// The members of a reading that are members: Go yields a global header as
/// one, typeflag `g`.
fn members(reading: &Reading) -> Vec<&Member> {
    reading
        .members
        .iter()
        .filter(|m| m.typeflag != Some(b'g'))
        .collect()
}

/// One way ferrotape's members differ from what a reader read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Difference {
    /// The reader.
    pub reader: Reader,
    /// What differs: `members` where the member lists do not name the same
    /// members in the same order, or ferrotape lists members past those a
    /// reader listed before it failed, and otherwise the field (`link
    /// target`, `size`, `data`, `kind`, `device`, `mode`, `uid`, `gid`,
    /// `owner`, `uname`, `gname`, `mtime`, `atime`, `ctime`), or `stored
    /// data`, where a sparse member's stored data is not its file's.
    pub what: &'static str,
    /// The member, and each side's value, as a message.
    pub detail: String,
    /// Whether the documentation states the difference, so that a check
    /// passes over it. It states five:
    ///
    /// - bsdtar's mode for a member carrying a list's text, which bsdtar
    ///   takes from the lists and ferrotape from the header
    /// - bsdtar's size for a GNU dumpdir with a `SCHILY.realsize` record,
    ///   which bsdtar lists and ferrotape does not read
    /// - Go's access and change times under star's trailer, which Go reads
    ///   from the header and ferrotape from pax records alone
    /// - bsdtar's and Go's change time under GNU's magic, which they read from
    ///   the header and ferrotape from pax records alone
    /// - Python's modification time from a pax record, which Python holds as
    ///   a floating-point number and ferrotape exactly
    ///
    /// A case that shows one is still read otherwise ([`undisputed`] counts
    /// it).
    pub stated: bool,
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.what == "members" {
            write!(f, "{}: members {}", self.reader.name(), self.detail)
        } else {
            write!(
                f,
                "{}: {} of {}",
                self.reader.name(),
                self.what,
                self.detail
            )
        }
    }
}

/// Every way ferrotape's members differ from what `reader` read. Empty where
/// they agree, or where the reader refused the archive before listing a
/// member, since a refusal reads nothing.
///
/// Go or Python failing after listing members is compared by what it
/// listed: ferrotape must list the same members, and none past them. Where it
/// lists those members and ends, the failure alone differs, which the
/// documentation states where it happens.
pub fn differences(ours: &[Read], reader: Reader, reading: &Reading) -> Vec<Difference> {
    let failed = matches!(reading.end, End::Error(_)) && !members(reading).is_empty();
    if reading.refused() && !failed {
        return Vec::new();
    }
    let theirs = members(reading);
    let mut out = Vec::new();
    let paths = |m: &[&Member]| -> Vec<String> {
        m.iter().map(|m| crate::value::render(&m.path)).collect()
    };
    if ours.len() != theirs.len()
        || ours
            .iter()
            .zip(&theirs)
            .any(|(a, b)| !same_path(reader, &a.path, &b.path))
    {
        let mine: Vec<String> = ours.iter().map(|m| crate::value::render(&m.path)).collect();
        let then = if failed { " and a failure" } else { "" };
        out.push(Difference {
            reader,
            what: "members",
            detail: format!("{mine:?}, theirs {:?}{then}", paths(&theirs)),
            stated: false,
        });
        return out;
    }
    for (a, b) in ours.iter().zip(&theirs) {
        let name = crate::value::render(&a.path);
        let mut differ = |what: &'static str, mine: String, them: String, stated: bool| {
            out.push(Difference {
                reader,
                what,
                detail: format!("{name}: {mine}, theirs {them}"),
                stated,
            });
        };
        // A listing shows a link target for a link alone. GNU tar lists a
        // hard link's target as it extracts it, without a prefix it reports
        // removing.
        let is_link = matches!(a.kind, EntryKind::HardLink | EntryKind::Symlink);
        let theirs = b.link.as_deref().unwrap_or_default();
        let stripped = reader == Reader::GnuTar
            && a.kind == EntryKind::HardLink
            && reading
                .removed_prefixes("hard link targets")
                .iter()
                .any(|prefix| a.link.strip_prefix(prefix.as_slice()) == Some(theirs));
        if is_link && theirs != a.link.as_slice() && !stripped {
            differ(
                "link target",
                crate::value::render(&a.link),
                crate::value::render(b.link.as_deref().unwrap_or_default()),
                false,
            );
        }
        if let Some(size) = b.size {
            let ours = match reader {
                Reader::Go | Reader::Python if !a.has_data() => a.declared,
                _ => a.size,
            };
            if size != i128::from(ours) {
                let stated = reader == Reader::Bsdtar && a.typeflag == b'D' && a.real_size;
                differ("size", ours.to_string(), size.to_string(), stated);
            }
        }
        if let Some(data) = &b.data
            && !data.matches(&a.data)
        {
            differ(
                "data",
                Data::of(&a.data).to_string(),
                data.to_string(),
                false,
            );
        }
        if let Some(placed) = &a.placed
            && *placed != a.data
        {
            differ(
                "stored data",
                Data::of(placed).to_string(),
                Data::of(&a.data).to_string(),
                false,
            );
        }
        if let Some(listed) = b.listed {
            let kind = listed_kind(reader, listed, &b.path);
            if kind != Some(a.kind) {
                differ(
                    "kind",
                    format!("{:?}", a.kind),
                    format!("listed {}", char::from(listed)),
                    false,
                );
            }
        }
        if let Some((major, minor)) = b.device {
            let ours = a.device.map(|(x, y)| (i128::from(x), i128::from(y)));
            if ours != Some((major, minor)) {
                differ(
                    "device",
                    format!("{ours:?}"),
                    format!("{major},{minor}"),
                    false,
                );
            }
        }
        // A mode field's bits above the twelve permission bits are applied
        // by no reader, though Go and Python report them. bsdtar takes the
        // mode of a member carrying a list's text from the lists.
        if let Some(mode) = b.mode
            && mode & 0o7777 != i128::from(a.mode)
        {
            let stated = reader == Reader::Bsdtar && a.lists;
            differ(
                "mode",
                format!("0o{:o}", a.mode),
                format!("{mode:#o}"),
                stated,
            );
        }
        if let Some(uid) = b.uid
            && uid != i128::from(a.uid)
        {
            differ("uid", a.uid.to_string(), uid.to_string(), false);
        }
        if let Some(gid) = b.gid
            && gid != i128::from(a.gid)
        {
            differ("gid", a.gid.to_string(), gid.to_string(), false);
        }
        // GNU tar shows an id in place of a name that is empty, and of any
        // name under a v7 header, whatever a pax record states.
        if let Some(owner) = &b.owner {
            let named = |name: &[u8], id: u32| match name {
                name if name.is_empty() || a.v7 => id.to_string().into_bytes(),
                name => name.to_vec(),
            };
            let ours = [named(&a.uname, a.uid), named(&a.gname, a.gid)].join(&b'/');
            if *owner != ours {
                differ(
                    "owner",
                    crate::value::render(&ours),
                    crate::value::render(owner),
                    false,
                );
            }
        }
        if let Some(uname) = &b.uname
            && *uname != a.uname
        {
            differ(
                "uname",
                crate::value::render(&a.uname),
                crate::value::render(uname),
                false,
            );
        }
        if let Some(gname) = &b.gname
            && *gname != a.gname
        {
            differ(
                "gname",
                crate::value::render(&a.gname),
                crate::value::render(gname),
                false,
            );
        }
        if let Some(mtime) = b.mtime
            && mtime != i128::from(a.mtime)
        {
            let stated = reader == Reader::Python && a.float_mtime == Some(mtime);
            differ("mtime", a.mtime.to_string(), mtime.to_string(), stated);
        }
        // bsdtar and Go report these times, so that one they report none for
        // is one they read none for. GNU tar's listing and Python do not.
        if matches!(reader, Reader::Bsdtar | Reader::Go) {
            for (what, ours, theirs) in [("atime", a.atime, b.atime), ("ctime", a.ctime, b.ctime)] {
                let ours = ours.map(i128::from);
                if ours != theirs {
                    let shown = |time: Option<i128>| {
                        time.map_or_else(|| "none".to_owned(), |time| time.to_string())
                    };
                    let stated = ours.is_none()
                        && (reader == Reader::Go && a.star || what == "ctime" && a.gnu);
                    differ(what, shown(ours), shown(theirs), stated);
                }
            }
        }
    }
    out
}

/// What checking a case found.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Checked {
    /// Every way the case fails: a verdict ferrotape does not give, and
    /// wherever it reads the archive, a difference from a reference reader
    /// the setting's mode stands in for.
    pub failures: Vec<String>,
    /// How many readings ferrotape's members were compared with: one for
    /// each setting it reads the case in and each reader of that setting's
    /// mode that did not refuse it.
    pub compared: usize,
}

/// Checks a case in every setting.
pub fn check(case: &Case) -> Checked {
    let archive = case.archive.build();
    let mut out = Vec::new();
    let mut compared = 0;
    for (level, mode) in crate::case::SETTINGS {
        let setting = format!("{} {}", level.name(), mode.name());
        let (ours, verdict) = read(&archive, level, mode);
        let want = case.verdict(level, mode);
        if verdict != *want {
            out.push(format!(
                "{setting}: {verdict}, where the case states {want}"
            ));
            continue;
        }
        if verdict != Verdict::Read {
            continue;
        }
        for &reader in mode.readers() {
            let Some(reading) = case.reading(reader) else {
                out.push(format!("{setting}: no reading from {}", reader.name()));
                continue;
            };
            if !reading.refused() {
                compared += 1;
            }
            for difference in differences(&ours, reader, reading) {
                if !difference.stated {
                    out.push(format!("{setting}: {difference}"));
                }
            }
        }
    }
    Checked {
        failures: out,
        compared,
    }
}

/// The kind a typeflag is to a reader that reports typeflags and extracts
/// any it does not know as a regular file, as Go and Python do.
fn typeflag_kind(typeflag: u8) -> EntryKind {
    match typeflag {
        b'1' => EntryKind::HardLink,
        b'2' => EntryKind::Symlink,
        b'3' => EntryKind::CharDevice,
        b'4' => EntryKind::BlockDevice,
        b'5' => EntryKind::Directory,
        b'6' => EntryKind::Fifo,
        _ => EntryKind::File,
    }
}

/// Whether ferrotape and the reference readers read a case all alike:
/// either every reader reads it to the end, ferrotape reads it in every
/// setting, and every reader's members are ferrotape's, their kinds
/// included, as far as each reader reports them; or every reader refuses it,
/// and so does ferrotape in every setting. Every other case is a difference
/// the documentation states.
pub fn undisputed(case: &Case) -> bool {
    let readings: Option<Vec<&Reading>> = Reader::ALL.iter().map(|&r| case.reading(r)).collect();
    let Some(readings) = readings else {
        return false;
    };
    if case.verdicts.iter().all(|v| *v != Verdict::Read) {
        return readings.iter().all(|r| r.refused());
    }
    if case.verdicts.iter().any(|v| *v != Verdict::Read) {
        return false;
    }
    let (ours, _) = read(&case.archive.build(), Level::Strict, Mode::Refuse);
    Reader::ALL.iter().zip(readings).all(|(&reader, reading)| {
        let finished = matches!(
            reading.end,
            crate::reading::End::Ok | crate::reading::End::Exit(0)
        );
        let kinds = members(reading)
            .iter()
            .zip(&ours)
            .all(|(m, a)| m.typeflag.is_none_or(|t| typeflag_kind(t) == a.kind));
        finished && kinds && differences(&ours, reader, reading).is_empty()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::Archive;

    /// ferrotape's members of an archive of three empty files, at Strict in
    /// the Refuse mode.
    fn three() -> Vec<Read> {
        let lines = ["header name=a", "header name=b", "header name=c", "end"];
        let (ours, verdict) = read(
            &Archive::parse(&lines).unwrap().build(),
            Level::Strict,
            Mode::Refuse,
        );
        assert_eq!(verdict, Verdict::Read);
        ours
    }

    fn go(lines: &[&str]) -> Reading {
        Reading::parse(lines).unwrap()
    }

    const A: &str = "member type=0 path=a size=0 mode=0o644 mtime=0 uid=0 gid=0 uname=root gname=root data=\"\"";

    /// What differs between ferrotape's members of `archive` and `reader`'s
    /// reading, and whether each is stated.
    fn found(archive: &[&str], reader: Reader, reading: &[&str]) -> Vec<(&'static str, bool)> {
        let archive = Archive::parse(archive).unwrap().build();
        let (ours, verdict) = read(&archive, Level::Compatible, Mode::Refuse);
        assert_eq!(verdict, Verdict::Read);
        differences(&ours, reader, &go(reading))
            .iter()
            .map(|difference| (difference.what, difference.stated))
            .collect()
    }

    const FILE: &[&str] = &["header name=a", "data \"hello\\n\"", "end"];

    #[test]
    fn sizes_are_compared_for_every_reader() {
        for (reader, member) in [
            (Reader::GnuTar, "member listed=- path=a size="),
            (Reader::Bsdtar, "member listed=- path=a size="),
            (Reader::Python, "member type=0 path=a size="),
            (Reader::Go, "member type=0 path=a size="),
        ] {
            let reading = |size: u64| {
                let end = match reader {
                    Reader::GnuTar | Reader::Bsdtar => "exit 0",
                    _ => "ok",
                };
                found(FILE, reader, &[&format!("{member}{size}"), end])
            };
            assert_eq!(reading(6), []);
            assert_eq!(reading(5), [("size", false)]);
        }
        // Go and Python report what a member with no data declares.
        let link = &["header name=l typeflag=2 linkname=t size=1024", "end"];
        for reader in [Reader::Python, Reader::Go] {
            let says = |size: u64| {
                let member = format!("member type=2 path=l link=t size={size}");
                found(link, reader, &[&member, "ok"])
            };
            assert_eq!(says(1024), []);
            assert_eq!(says(0), [("size", false)]);
        }
        let listed = "member listed=l path=l link=t size=0";
        assert_eq!(found(link, Reader::GnuTar, &[listed, "exit 0"]), []);
    }

    #[test]
    fn a_trailing_slash_is_passed_over_for_python_s_directories_alone() {
        let directory = &["header name=d/ typeflag=5", "end"];
        assert_eq!(
            found(directory, Reader::Python, &["member type=5 path=d", "ok"]),
            []
        );
        for (reader, end) in [
            (Reader::GnuTar, "exit 0"),
            (Reader::Bsdtar, "exit 0"),
            (Reader::Go, "ok"),
        ] {
            assert_eq!(found(directory, reader, &["member path=d/", end]), []);
            for path in ["d", "d//"] {
                let member = format!("member path={path}");
                assert_eq!(
                    found(directory, reader, &[&member, end]),
                    [("members", false)]
                );
            }
        }
        // Python drops slashes from a directory's name, and adds none.
        assert_eq!(
            found(FILE, Reader::Python, &["member type=0 path=a/", "ok"]),
            [("members", false)]
        );
    }

    #[test]
    fn owners_and_times_are_compared_for_every_reader() {
        let archive = &[
            "pax atime=7 ctime=8",
            "header name=a uid=1 gid=2 uname=u gname=\"\" mtime=9",
            "end",
        ];
        assert_eq!(
            found(
                archive,
                Reader::GnuTar,
                &[
                    "member listed=- path=a size=0 mtime=9 uid=1 gid=2 owner=u/2",
                    "exit 0"
                ],
            ),
            []
        );
        assert_eq!(
            found(
                archive,
                Reader::GnuTar,
                &[
                    "member listed=- path=a size=0 mtime=8 uid=2 gid=1 owner=u/g",
                    "exit 0"
                ],
            ),
            [
                ("uid", false),
                ("gid", false),
                ("owner", false),
                ("mtime", false)
            ]
        );
        let bsdtar = |times: &str| {
            let member = format!(
                "member listed=- path=a size=0 mtime=9 {times} uid=1 gid=2 uname=u gname=\"\""
            );
            found(archive, Reader::Bsdtar, &[&member, "exit 0"])
        };
        assert_eq!(bsdtar("atime=7 ctime=8"), []);
        assert_eq!(bsdtar("atime=6"), [("atime", false), ("ctime", false)]);
    }

    #[test]
    fn gnu_tar_lists_a_v7_header_s_owner_by_id() {
        let v7 = &[
            "pax uname=u gname=g",
            "header name=a uid=1 gid=2 magic=v7",
            "end",
        ];
        for (owner, differs) in [("1/2", &[][..]), ("u/g", &[("owner", false)])] {
            let member = format!("member listed=- path=a size=0 uid=1 gid=2 owner={owner}");
            assert_eq!(found(v7, Reader::GnuTar, &[&member, "exit 0"]), differs);
        }
    }

    #[test]
    fn the_stated_differences_are_passed_over_and_no_others() {
        let dumpdir = &[
            "pax SCHILY.realsize=1024",
            "header name=d/ typeflag=D magic=gnu size=6",
            "data \"Ya\\0\\0\\0\\0\"",
            "end",
        ];
        for (reader, size, stated) in [(Reader::Bsdtar, 1024, true), (Reader::GnuTar, 1024, false)]
        {
            let member = format!("member listed=d path=d/ size={size}");
            assert_eq!(
                found(dumpdir, reader, &[&member, "exit 0"]),
                [("size", stated)]
            );
        }
        let star = &[
            "header name=a @476=\"00000001750 \" @488=\"00000003720 \" @508=\"tar\\0\"",
            "end",
        ];
        let member = "member type=0 path=a size=0 atime=1000 ctime=2000";
        assert_eq!(
            found(star, Reader::Go, &[member, "ok"]),
            [("atime", true), ("ctime", true)]
        );
        let gnu = &["header name=a magic=gnu @357=\"00000001750\\0\"", "end"];
        for (reader, member, end) in [
            (Reader::Go, "member type=0 path=a size=0", "ok"),
            (Reader::Bsdtar, "member listed=- path=a size=0", "exit 0"),
        ] {
            let with = |times: &str| found(gnu, reader, &[&format!("{member} {times}"), end]);
            assert_eq!(with("ctime=1000"), [("ctime", true)]);
            assert_eq!(with("atime=1000"), [("atime", false)]);
        }
        // Python rounds a pax record's time, and not a header's.
        for (archive, stated) in [
            (
                &["pax mtime=9007199254740993", "header name=a", "end"],
                true,
            ),
            (
                &[
                    "data \"\"",
                    "header name=a mtime=base256:9007199254740993",
                    "end",
                ],
                false,
            ),
        ] {
            let member = "member type=0 path=a size=0 mtime=9007199254740992";
            assert_eq!(
                found(archive, Reader::Python, &[member, "ok"]),
                [("mtime", stated)]
            );
        }
        // A global record's time, where it is applied, for each member after
        // it, until the next or the member's own.
        let archive = Archive::parse(&[
            "global mtime=9007199254740993",
            "header name=a",
            "header name=b",
            "pax mtime=5",
            "header name=c",
            "end",
        ])
        .unwrap()
        .build();
        for (mode, stated) in [
            (
                Mode::Apply,
                [
                    Some(9_007_199_254_740_992),
                    Some(9_007_199_254_740_992),
                    Some(5),
                ],
            ),
            (Mode::Defer, [None, None, Some(5)]),
        ] {
            let (ours, verdict) = read(&archive, Level::Compatible, mode);
            assert_eq!(verdict, Verdict::Read);
            let times: Vec<_> = ours.iter().map(|member| member.float_mtime).collect();
            assert_eq!(times, stated);
        }
        let plain = &["header name=a", "end"];
        assert_eq!(
            found(plain, Reader::Go, &[member, "ok"]),
            [("atime", false), ("ctime", false)]
        );
    }

    #[test]
    fn stored_data_that_is_not_the_file_s_is_a_difference() {
        let archive = &[
            "pax GNU.sparse.size=1024 GNU.sparse.numblocks=1 GNU.sparse.name=sp GNU.sparse.map=512,512",
            "header name=sp size=512",
            "data \"S\"*512",
            "end",
        ];
        let archive = Archive::parse(archive).unwrap().build();
        let (mut ours, verdict) = read(&archive, Level::Compatible, Mode::Refuse);
        assert_eq!(verdict, Verdict::Read);
        let file = [[0; 512], [b'S'; 512]].concat();
        assert_eq!(ours[0].data, file);
        assert_eq!(ours[0].placed.as_ref(), Some(&file));
        let reading = go(&["member type=0 path=sp size=1024", "ok"]);
        assert!(differences(&ours, Reader::Go, &reading).is_empty());
        // Stored data ending early, as `stored_data` would deliver it.
        ours[0].placed = Some(file[..700].to_vec());
        let found = differences(&ours, Reader::Go, &reading);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].what, found[0].stated), ("stored data", false));
    }

    #[test]
    fn data_a_reader_fails_to_read_is_a_difference() {
        let member = "member listed=- path=a size=6 data=failed";
        assert_eq!(
            found(FILE, Reader::Bsdtar, &[member, "exit 1"]),
            [("data", false)]
        );
    }

    #[test]
    fn a_reader_failing_after_members_is_compared_by_what_it_listed() {
        let ours = three();
        // Members past those listed before the failure differ.
        let failed = go(&[A, "error \"archive/tar: invalid tar header\""]);
        let found = differences(&ours, Reader::Go, &failed);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].what, "members");
        assert!(
            found[0].detail.ends_with("and a failure"),
            "{}",
            found[0].detail
        );
        // The same members, then the failure: the failure alone differs,
        // which a row of the documentation states where it happens.
        assert!(differences(&ours[..1], Reader::Go, &failed).is_empty());
        // A failure before any member is a refusal, which reads nothing.
        let refused = go(&["error \"archive/tar: invalid tar header\""]);
        assert!(differences(&ours, Reader::Go, &refused).is_empty());
    }
}
