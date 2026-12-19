#!/usr/bin/env python3
"""Head-to-head benchmark: sherlock-rs vs Python Sherlock.

Runs both tools with --local --print-all --csv for one username, so both
probe exactly the same embedded manifest (the bundled data.json files are
byte-identical) with the same concurrency cap (20) and default timeout.
Reports wall time and per-site status agreement from the CSV reports.

Usage:
    python3 benchmarks/compare.py \
        --rust ./target/release/sherlock-rs \
        --python /path/to/venv/bin/sherlock \
        --username blue
"""

import argparse
import csv
import subprocess
import tempfile
import time
from pathlib import Path


def run_tool(binary: str, username: str) -> tuple[float, dict[str, str]]:
    with tempfile.TemporaryDirectory() as tmp:
        started = time.monotonic()
        proc = subprocess.run(
            [binary, "--local", "--no-color", "--print-all", "--csv", username],
            cwd=tmp,
            capture_output=True,
            text=True,
            timeout=1800,
        )
        elapsed = time.monotonic() - started
        if proc.returncode != 0:
            raise SystemExit(f"{binary} exited {proc.returncode}:\n{proc.stdout}\n{proc.stderr}")
        report = Path(tmp) / f"{username}.csv"
        with report.open(newline="", encoding="utf-8") as handle:
            rows = {row["name"]: row["exists"] for row in csv.DictReader(handle)}
    return elapsed, rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust", required=True)
    parser.add_argument("--python", required=True)
    parser.add_argument("--username", default="blue")
    args = parser.parse_args()

    rust_time, rust = run_tool(str(Path(args.rust).resolve()), args.username)
    print(f"sherlock-rs : {rust_time:.2f}s, {len(rust)} sites")
    python_time, python = run_tool(str(Path(args.python).resolve()), args.username)
    print(f"python      : {python_time:.2f}s, {len(python)} sites")

    sites = sorted(set(rust) | set(python))
    agree = [s for s in sites if rust.get(s) == python.get(s)]
    disagree = [(s, rust.get(s), python.get(s)) for s in sites if rust.get(s) != python.get(s)]

    def claimed(rows: dict[str, str]) -> set[str]:
        return {name for name, status in rows.items() if status == "Claimed"}

    print(f"agreement   : {len(agree)}/{len(sites)} sites ({len(agree) / len(sites):.1%})")
    print(f"claimed     : rust {len(claimed(rust))}, python {len(claimed(python))}, "
          f"both {len(claimed(rust) & claimed(python))}")
    print(f"speedup     : {python_time / rust_time:.2f}x")
    if disagree:
        print("\ndisagreements (site: rust vs python):")
        for site, rust_status, python_status in disagree:
            print(f"  {site}: {rust_status} vs {python_status}")


if __name__ == "__main__":
    main()
