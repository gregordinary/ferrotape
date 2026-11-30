# Contributing

ferrotape is maintained in spare time. This document sets out how changes are
handled, and what you need to build and test the code.

## Reporting a security issue

Report a security issue privately, through the channel
[SECURITY.md](SECURITY.md) describes, and please do not open a public issue
for one. The chief one is an archive read with members other than the
reference readers see. SECURITY.md lists the others.

## Proposing a change

Open an issue before writing code, so the design can be agreed before anyone
spends time on it. ferrotape's contract includes its API, which archives it
accepts, what it reports for their members, and the bytes it writes. A
change to any of them is recorded in the changelog with what it changes,
even one that fixes a difference from a reference reader.

## Matching the reference readers

ferrotape's reference readers are GNU tar, bsdtar (libarchive), Go's
`archive/tar` and Python's `tarfile`. It reads an archive as they read it, or
refuses it, and its documentation states the rule that decides each case
where they disagree. Each rule is specified by measurement, and a question
about what a reference reader does is answered by running it.

GNU tar is licensed GPL-3.0-or-later, the others under licenses of their own,
and ferrotape is MIT or Apache-2.0. No part of any reference reader is
translated into ferrotape. Their source is not read while ferrotape's code is
written. Please follow the same rule in any contribution.

A difference between ferrotape and the reference readers on any archive is a
defect, unless the documentation states it.

The case catalog in [`catalog/`](catalog/README.md) holds the archives the
rules rest on. Each case records the rule, ferrotape's verdict in every
setting, and each reference reader's reading, taken by running the reader.
`cargo test` holds ferrotape to every case. A change to what ferrotape reads
comes with a case that shows it. The harness in `harness/` records the case's
readings, running the readers at the versions the catalog pins.

## Building and testing

The toolchain is pinned in `rust-toolchain.toml`, so `rustup` provisions the
right version, components, and targets automatically.

```sh
cargo build
cargo test
```

The library has no dependencies. The fuzzing harness in `fuzz/` has its own
(see "Fuzzing").

`cargo test --workspace` also checks the case catalog, and needs no
reference reader installed. Recording a case's readings needs GNU tar,
bsdtar, Python and Go at the pinned versions, and a C compiler. So does
checking that the readers still give the recorded ones. The catalog's README
names each version and build, and shows how to install them:

```sh
cargo run -p ferrotape-harness -- record catalog/pax/a-new-rule.case
cargo run -p ferrotape-harness -- check catalog
```

## Before opening a pull request

CI runs all of these, and running them locally first is faster than a round
trip.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo clippy -p ferrotape --all-targets --no-default-features -- -D warnings
cargo test -p ferrotape --no-default-features
cargo doc --workspace --all-features --no-deps    # RUSTDOCFLAGS='-D warnings'
cargo build --lib --target wasm32-unknown-unknown
cargo build --lib --target x86_64-pc-windows-msvc
cargo build --lib --no-default-features --target thumbv7em-none-eabihf
cargo clippy --lib --target wasm32-unknown-unknown -- -D warnings
cargo clippy --lib --no-default-features --target thumbv7em-none-eabihf -- -D warnings
cargo package --locked
cargo +1.91 test --workspace --all-features    # RUSTFLAGS='-D warnings'
cargo deny check licenses advisories sources
cargo deny --manifest-path fuzz/Cargo.toml check licenses advisories sources
```

The tests without the `std` feature are those of what the reader reads, run
through a `Decoder`. The builds for WebAssembly, with no operating system
beneath it, and for Windows show that the library uses nothing particular to
Unix. A stray use of a Unix-only interface fails to build there, where on
Linux it would compile. The build for `thumbv7em-none-eabihf`, a target with
no standard library, shows that without its `std` feature the library needs
only `core` and `alloc`. Clippy runs again on the two 32-bit targets, since
some lints turn on the width of a pointer.

`cargo package` builds the crate from the files it publishes, and refuses a
tree with uncommitted changes unless given `--allow-dirty`.

The `+1.91` run is the tests under the minimum supported Rust version, which
sits below the pinned toolchain, and needs that toolchain installed. The
minimum is raised only in a new minor version, such as 0.2.0 after 0.1.x, and
the changelog records it. Every 0.1.x release, one that fixes a security
issue included, builds on the version that 0.1.0 does.

The two `cargo deny` runs check the licenses, advisories and sources of the
library's dependency graph and of the fuzzing harness's. The harness holds
the only third-party crates. Both runs need
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny).

CI also runs the tests on a 32-bit target and on a big-endian one. The first
needs no 32-bit compiler, since the toolchain's own linker links it:

```sh
rustup target add i686-unknown-linux-musl
CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    cargo test --workspace --all-features --target i686-unknown-linux-musl
```

The second runs under qemu-user. On Debian or Ubuntu, with
`gcc-s390x-linux-gnu`, `libc6-dev-s390x-cross` and `qemu-user` installed:

```sh
rustup target add s390x-unknown-linux-gnu
CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc \
    CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_RUNNER='qemu-s390x -L /usr/s390x-linux-gnu' \
    cargo test --workspace --all-features --target s390x-unknown-linux-gnu
```

The public API is recorded in `public-api.txt`, and CI fails on any change to
it that the file does not show. A change that adds to or alters the API
regenerates it with
[cargo-public-api](https://github.com/cargo-public-api/cargo-public-api),
under the nightly the CI job pins:

```sh
RUSTUP_TOOLCHAIN=nightly-2026-07-09 cargo public-api -p ferrotape --all-features \
    --omit blanket-impls,auto-derived-impls > public-api.txt
```

CI's `semver` job documents the newest release tag and the tree, and runs
[cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks)
between them. While `version` still names the last release, the job fails on
a breaking change and lists the items it breaks. Bumping the version to the
next breaking release, such as 0.1.x to 0.2.0, turns it green. Each item it
listed then takes a **Breaking.** entry in CHANGELOG.md.

The job sees only the API's signatures. A change in what ferrotape reads or
writes passes it, and is still recorded in the changelog. Run locally,
`cargo semver-checks` compares the tree with the newest release on crates.io.

## Fuzzing

`fuzz/` holds two [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
targets, in a workspace of their own, so the harness never joins the
library's build:

- `read` reads arbitrary input as an archive at each level and in each
  global-header mode. It reads from a `Read` and by seeking, and reads each
  member's data or skips it. It checks that the four ways agree, that a
  refusal is final, and that every offset and size stays within the input.
  It reads a sparse member both as its file and as stored, and checks that
  the two agree. It also checks that `Strict` reads nothing `Compatible`
  reads otherwise, and `Refuse` nothing `Apply` or `Defer` does. Most of its
  mutants have their headers' checksums computed again, since a header is
  read only where its checksum matches.
- `round_trip` generates headers from its input and writes them. It checks
  that a header it refuses writes nothing, and that every other reads back as
  set at each level and in each mode. The one exception is a member whose mode
  has setuid, setgid or sticky beside an access control list, which `Strict`
  refuses.

The targets need a nightly toolchain. CI builds both and runs each for a
fixed number of runs, `read` from the catalog's archives. After changing the
reader or the writer, run the target that drives it for a while before
opening the pull request. The first command below builds the archives into
the corpus, which is not tracked:

```sh
cargo run -p ferrotape-harness -- build catalog fuzz/corpus/read
cd fuzz
cargo +nightly fuzz run read
cargo +nightly fuzz run read -- -jobs=4 -workers=4
```

`cargo fuzz list` names the targets. With `-jobs`, libFuzzer writes each
job's log to `fuzz-<n>.log` in the directory it runs in. Running from `fuzz/`
keeps the logs beside the corpus and out of the repository's status. An
input that fails is saved under `fuzz/artifacts/` and replays with
`cargo +nightly fuzz run <target> <file>`.

## Code conventions

- **No `unsafe`.** The crate forbids it, its tests included.
- **No panics in library code.** Archives come from sources the caller does
  not control, so a reachable panic is a denial of service waiting for an
  input to find it. The lints at the top of `src/lib.rs` deny the common ways
  to panic or to compute a wrong length silently (indexing, unchecked
  arithmetic, truncating casts, `unwrap`, `expect`, the panicking macros). A
  site that genuinely cannot fail, and is clearer written
  directly, has `#[expect(lint, reason = "...")]` on the smallest item that
  holds it. The reason states the invariant that makes it safe. Tests are
  exempt.
- **Bounded resources.** Every allocation an archive can drive has a ceiling,
  documented and configurable. Reading takes time linear in the archive,
  apart from sorting a pax extended header's records to compare them (n log n
  in the header's length). Nothing recurses on the archive.
- **`std` for I/O and the system's clock only.** Items the standard library re-exports from `core`
  and `alloc` are named from those crates, as lints require. Paths and names
  are bytes: nothing in the API is an `OsStr` or a `Path`.
- **Room to grow.** A public struct or enum that can gain a field or variant
  is `#[non_exhaustive]`, and a member's properties are read through methods
  rather than fields. An addition is then not a breaking change. The
  decoder's `Step` and `Chunk` are the exception. A driver cannot act on a
  variant it does not know, so both are exhaustive. A new variant is then a
  breaking change, which every driver's `match` reports.
- **Errors are typed and say what.** An error names the rule an archive
  breaks and its offset in the stream, as structured fields rather than
  strings. A refusal names what the reference readers disagree about, in a
  kind a program can match on. Error enums are `#[non_exhaustive]`, and their
  `Display` is written by hand.
- **Documentation is part of the change.** Public items have rustdoc, and
  internal items have it wherever the behavior is not obvious. Comments
  explain *why*, not *what*. A difference from a reference reader is listed
  on the `differences` page, with the catalog cases that show it.
- **No emoji** in code, comments, documentation, or commit messages.

## Commit messages

Write in the imperative mood, describing the change in the repository's own
terms. A body explaining the reasoning is welcome where the reasoning is not
obvious.

## License

The project is dual-licensed under Apache-2.0 and MIT. Unless you state
otherwise, any contribution you intentionally submit for inclusion, as defined
in the Apache-2.0 license, is dual-licensed the same way, with no additional
terms or conditions.
