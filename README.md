# sherlock-rs

[![CI](https://github.com/ashhal-kaleem/sherlock-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/ashhal-kaleem/sherlock-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/sherlock-osint.svg)](https://crates.io/crates/sherlock-osint)
[![docs.rs](https://docs.rs/sherlock-osint/badge.svg)](https://docs.rs/sherlock-osint)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Rust reimplementation of [Sherlock](https://github.com/sherlock-project/sherlock) —
hunt down social media accounts by username across 481 social networks.
**1.59× faster than the Python original** on the identical site manifest
([benchmark](benchmarks/RESULTS.md)), as one static binary with no Python
environment to set up.

![sherlock-rs demo](assets/demo.gif)

Sherlock is a well-known OSINT tool written in Python. This port keeps its
site manifest format, detection semantics and CLI surface, and rebuilds the
engine in Rust: concurrent probing of hundreds of sites with tokio, the full
upstream flag surface, and txt/csv/xlsx reports.

## Install

```sh
cargo install sherlock-osint   # binary is named sherlock-rs
# or build from source:
cargo build --release
```

## Usage

```sh
./target/release/sherlock-rs USERNAME
./target/release/sherlock-rs --site GitHub --site Reddit USERNAME
./target/release/sherlock-rs -o report.txt USERNAME
./target/release/sherlock-rs -fo ./results --txt --csv alice bob
./target/release/sherlock-rs --print-all --csv --txt USERNAME
./target/release/sherlock-rs --local --timeout 15 USERNAME
./target/release/sherlock-rs --proxy socks5://127.0.0.1:1080 USERNAME
./target/release/sherlock-rs "user{?}name"   # checks user_name, user-name, user.name
```

The flag surface mirrors upstream Sherlock: `--verbose/-v/-d`, `--output/-o`,
`--folderoutput/-fo`, `--csv`, `--xlsx`, `--txt`, `--site`, `--proxy/-p`,
`--dump-response`, `--json/-j` (file, URL, or upstream PR number),
`--timeout`, `--print-all`, `--print-found`, `--no-color`, `--browse/-b`,
`--local/-l`, `--nsfw`, `--ignore-exclusions`. Run with `--help` for details.

By default the live site manifest is fetched from the Sherlock project (with
its false-positive exclusions list), exactly as upstream does; `--local`
forces the embedded copy offline (and skips the update check). If the live
manifest cannot be fetched, the run fails with upstream's error, exactly as
upstream does. `--local` and `--json` cannot be combined.

Output and validation notes:

- `--output/-o` writes a single-username TXT report even without `--txt`, and
  rejects `{?}` patterns that expand to multiple usernames.
- `--folderoutput/-fo` is created only when writing `--txt` or `--csv` files;
  `--xlsx` still writes `<username>.xlsx` in the current directory.
- `--timeout` must be a positive finite number (default `60` seconds).
- `--site` filtering and exclusion overrides are case-insensitive.

## How it works

- **Manifest** (`src/sites.rs`): typed model of upstream `data.json`,
  embedded at build time and pinned to a known upstream commit
  (see [NOTICE.md](NOTICE.md)). Live manifests in the same format parse
  through the same code path.
- **Checker** (`src/checker.rs`): tokio + reqwest, 20 probes in flight
  (upstream's thread-pool cap), results printed and returned in manifest
  order, as upstream reports them. Detection replicates upstream
  semantics, including its quirks: HEAD probes for `status_code` sites,
  GET for `message` sites, redirects not followed for `response_url`
  sites, detection methods applied in message → status_code →
  response_url order, WAF challenge fingerprints, and `regexCheck`
  legality via `fancy-regex` (9 upstream patterns use lookaround, which
  the `regex` crate cannot compile).
- **CLI** (`src/cli.rs`): upstream flags, output format and report files
  (txt/csv/xlsx).

### Parity notes

- The update check runs against this project's own GitHub releases
  (upstream checks the Python project's) using numeric version comparison,
  with upstream's message format. It is skipped under `--local`.
- A malformed `regexCheck` in a custom manifest reports that site as
  Unknown instead of crashing the run.
- Per-site verdicts can still differ from a Python run minutes apart:
  sites rate-limit and bot-block inconsistently (e.g. Reddit, HackerNews,
  pikabu, Snapchat flip verdicts between back-to-back runs of either
  tool). The detection logic itself is upstream's.

## Benchmark

Head-to-head against Python Sherlock 0.16.2 on the same embedded manifest
(`--local` on both sides; the bundled `data.json` files are byte-identical).
See [benchmarks/RESULTS.md](benchmarks/RESULTS.md) for methodology and raw
numbers.

## Roadmap

- [x] **Step 1 — Scaffold + manifest model.** Cargo crate, embedded upstream
  `data.json` (481 sites, pinned), typed manifest parser with schema
  validation, unit + integration tests.
- [x] **Step 2 — Checker engine.** Async probing (tokio + reqwest), all three
  detection types, `regexCheck` legality, WAF/unknown/illegal statuses,
  mock-server tests.
- [x] **Step 3 — CLI parity.** Upstream flags and output, txt/csv reports,
  live manifest fetch, exclusions, NSFW filtering,
  `{?}` username variants, multiple usernames.
- [x] **Step 4 — Proxy & polish.** `--proxy` (incl. SOCKS5/Tor), `--browse`,
  `--dump-response`, `--xlsx`, CI (fmt, clippy, tests, release build).
- [x] **Step 5 — Benchmark.** Timing and result-set comparison against
  Python Sherlock, published in `benchmarks/RESULTS.md`.

## Build

```sh
cargo build --release
cargo test
./target/release/sherlock-rs --version
```

Requires Rust 1.85+.

## Attribution & license

This is an independent reimplementation, not affiliated with the Sherlock
Project. The site manifest (`resources/data.json`) and its schema are taken
from upstream Sherlock, pinned at commit `9b8b14b` (2026-12-18); see
[NOTICE.md](NOTICE.md).

MIT licensed — see [LICENSE](LICENSE). Copyright of the original Sherlock
project and its manifest remains with its authors.
