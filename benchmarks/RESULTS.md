# Benchmark: sherlock-rs vs Python Sherlock

Run on 2026-12-19 (17:09 UTC) with [`compare.py`](compare.py), username
`blue`, both tools invoked as `--local --no-color --print-all --csv blue`:

- **Same manifest**: `--local` on both sides; the bundled `data.json` files
  are byte-identical (481 sites, 462 probed after default NSFW removal).
- **Same limits**: concurrency cap 20 and 60s per-request timeout on both
  sides (the upstream defaults).
- **Versions**: sherlock-rs 0.2.0 (release build, 9.3 MB binary) vs
  sherlock-project 0.16.2 from PyPI (Python 3.12).
- **Environment**: Linux VM, 4 vCPUs, both tools reaching the internet
  through the same egress proxy. sherlock-rs ran first, Python second.
  Single run each — treat the timings as indicative, not precise: the
  workload is network-bound and site behaviour (rate limits, WAFs) varies
  minute to minute.

## Results

| | sherlock-rs | Python Sherlock |
|---|---|---|
| Wall time | **88.23s** | 140.47s |
| Sites probed | 462 | 462 |
| Claimed | 235 | 213 |

**Speedup: 1.59×.** Per-site status agreement: **400/462 (86.6%)**;
211 sites were claimed by both.

## Where they disagreed (62 sites)

Most disagreements are one side failing to get an answer at all, not
different detection logic:

| sherlock-rs | Python | Sites |
|---|---|---|
| Claimed | Unknown | 23 |
| Available | Unknown | 21 |
| WAF | Unknown | 6 |
| Unknown | Available | 7 |
| Unknown | WAF | 1 |
| Available | Claimed | 2 |
| Claimed | Available | 1 |
| Available | WAF | 1 |

In 50 of 62 disagreements Python reported Unknown (connection/timeout
errors) where sherlock-rs got a definitive answer; in 8 it was the other
way round. Only 3 sites produced directly contradictory
Claimed-vs-Available verdicts (Snapchat, Twitch, pikabu), which is within
the noise of sites answering differently minutes apart — e.g. HackerNews
rate-limits with HTTP 429 and a "Sorry." body, which its own manifest
entry flags as a known false-negative source.

## Reproduce

```sh
cargo build --release
python3 -m venv /tmp/sherlock-venv && /tmp/sherlock-venv/bin/pip install sherlock-project
python3 benchmarks/compare.py \
    --rust ./target/release/sherlock-rs \
    --python /tmp/sherlock-venv/bin/sherlock \
    --username blue
```
