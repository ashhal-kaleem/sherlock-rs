# sherlock-rs

A Rust reimplementation of [Sherlock](https://github.com/sherlock-project/sherlock) —
hunt down social media accounts by username across 481 social networks.

Sherlock is a well-known OSINT tool written in Python. This port keeps its
site manifest format, detection semantics and CLI surface, and rebuilds the
engine in Rust: one static binary, no Python environment, and concurrent
probing of hundreds of sites with tokio.

> Status: **work in progress.** Step 1 (crate scaffold + site-manifest model)
> is done; the checker engine and CLI are being ported step by step below.
> Do not rely on this binary yet — use upstream Sherlock for real work.

## Roadmap

- [x] **Step 1 — Scaffold + manifest model.** Cargo crate, embedded upstream
  `data.json` (481 sites, pinned — see [NOTICE.md](NOTICE.md)), typed
  manifest parser with schema validation, unit + integration tests.
- [ ] **Step 2 — Checker engine.** Async probing (tokio + reqwest), all three
  detection types (`status_code`, `message`, `response_url`), `regexCheck`
  legality checks (via `fancy-regex`: 9 upstream patterns use lookaround,
  which the `regex` crate cannot compile), WAF/unknown/illegal statuses,
  mock-server tests.
- [ ] **Step 3 — CLI parity.** Upstream flags: `--site`, `--timeout`,
  `--print-all`, `--no-color`, `--output`/`--folderoutput`, `--txt`, `--csv`,
  `--json`, `--local`, `--nsfw`, `--ignore-exclusions`, `{?}` username
  variants, multiple usernames. Live manifest fetch by default, embedded
  copy as offline fallback.
- [ ] **Step 4 — Proxy & polish.** `--proxy` (incl. SOCKS5/Tor), `--browse`,
  `--dump-response`, `--xlsx`, CI (fmt, clippy, tests).
- [ ] **Step 5 — Benchmark.** Head-to-head timing against Python Sherlock on
  the same manifest, results published here.

## Build

```sh
cargo build --release
cargo test
./target/release/sherlock-rs --version
```

Requires Rust 1.74+.

## Attribution & license

This is an independent reimplementation, not affiliated with the Sherlock
Project. The site manifest (`resources/data.json`) and its schema are taken
from upstream Sherlock, pinned at commit `9b8b14b` (2026-12-18); see
[NOTICE.md](NOTICE.md).

MIT licensed — see [LICENSE](LICENSE). Copyright of the original Sherlock
project and its manifest remains with its authors.
