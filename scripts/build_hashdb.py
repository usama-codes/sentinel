"""Build data/hashes.sqlite, the known-bad SHA-256 list (spec §5.1). Hashes only, never malware.

Sources (both optional, use either or both):
  - MalwareBazaar "full data dump (CSV)" or "SHA256 hashes" export from
    https://bazaar.abuse.ch/export/ (needs a free Auth-Key), as .csv, .txt or .zip
  - the EMBER2024 zips in data/ember: every row labelled malicious carries its SHA-256

    python scripts/build_hashdb.py                                      # EICAR only
    python scripts/build_hashdb.py data/bazaar/full.csv.zip --ember data/ember

The EMBER2024 rows are the test set the ML model is evaluated on. The hash layer will "catch"
all of them by construction, so never report a detection rate on that set with the hash layer on.

The EICAR test file's hash is always inserted so the hash layer can be demoed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import multiprocessing as mp
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.config import load_config  # noqa: E402
from engine.eicar import eicar_bytes  # noqa: E402
from engine.hashing import HashDB  # noqa: E402

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def read_lines(path: Path):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            name = z.namelist()[0]
            with z.open(name) as f:
                yield from io.TextIOWrapper(f, encoding="utf-8", errors="replace")
    else:
        with open(path, encoding="utf-8", errors="replace") as f:
            yield from f


def parse_export(path: Path):
    # Comments (#) include MalwareBazaar's CSV header row, so the sha256 column is found by shape.
    lines = (l for l in read_lines(path) if l.strip() and not l.startswith("#"))
    for row in csv.reader(lines, skipinitialspace=True):
        if len(row) == 1 and HEX64.match(row[0].strip()):  # plain hash list
            yield row[0].strip().lower(), "MalwareBazaar"
        else:
            yield from _csv_row(row)


def _csv_row(row):
    sha = next((c.strip().strip('"').lower() for c in row if HEX64.match(c.strip().strip('"'))), None)
    if not sha:
        return
    # full.csv columns: first_seen, sha256, md5, sha1, reporter, file_name, file_type, mime, signature, ...
    sig = row[8].strip().strip('"') if len(row) > 8 else ""
    yield sha, (sig if sig and sig.lower() != "n/a" else "MalwareBazaar")


def ember_hashes(zip_path: Path) -> list[tuple[str, str, str]]:
    """(sha256, source, signature) for every malicious row of one EMBER2024 feature zip."""
    rows = []
    with zipfile.ZipFile(zip_path) as z:
        for name in z.namelist():
            if not name.endswith(".jsonl"):
                continue
            with z.open(name) as f:
                for line in io.BufferedReader(f, buffer_size=1 << 20):
                    if not line.strip():
                        continue
                    d = json.loads(line)
                    sha = str(d.get("sha256", "")).lower()
                    if d.get("label") == 1 and HEX64.match(sha):
                        rows.append((sha, "EMBER2024", d.get("family") or "Known malware hash"))
    return rows


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Build the known-bad hash database")
    ap.add_argument("exports", nargs="*", type=Path, help="MalwareBazaar export files")
    ap.add_argument("--ember", type=Path, help="folder holding the EMBER2024 zips")
    args = ap.parse_args(argv)

    cfg = load_config()
    db = HashDB(cfg.hash_db)
    db.add_many([(hashlib.sha256(eicar_bytes()).hexdigest(), "EICAR", "EICAR-Test-File")])

    # MalwareBazaar goes first: the first source to add a hash names it.
    for path in args.exports:
        batch = []
        for sha, sig in parse_export(path):
            batch.append((sha, "MalwareBazaar", sig))
            if len(batch) >= 50_000:
                db.add_many(batch)
                batch.clear()
        db.add_many(batch)
        print(f"{path.name}: done, {db.count():,} hashes so far", flush=True)

    if args.ember:
        zips = sorted(args.ember.glob("*.zip"))
        if not zips:
            sys.exit(f"no zips in {args.ember}")
        with mp.Pool(min(len(zips), mp.cpu_count())) as pool:
            for rows in pool.imap_unordered(ember_hashes, zips):
                db.add_many(rows)
                print(f"EMBER2024: +{len(rows):,} malicious rows, {db.count():,} hashes so far", flush=True)

    print(f"{cfg.hash_db}: {db.count():,} known-bad hashes")


if __name__ == "__main__":
    main()
