"""Build data/hashes.sqlite from a MalwareBazaar SHA-256 export (spec §5.1).

Download one of these from https://bazaar.abuse.ch/export/ yourself first
(the exports are hash lists, not malware):
  - "SHA256 hashes (recent)"  -> a .txt with one hash per line (comments start with #)
  - "full data dump (CSV)"    -> full.csv (zipped) with sha256_hash and signature columns

    python scripts/build_hashdb.py                         # EICAR only (demo)
    python scripts/build_hashdb.py path/to/export.txt|csv  # + MalwareBazaar

The EICAR test file's hash is always inserted so the hash layer can be demoed.
"""
from __future__ import annotations

import csv
import hashlib
import io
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


def main() -> None:
    cfg = load_config()
    db = HashDB(cfg.hash_db)
    db.add_many([(hashlib.sha256(eicar_bytes()).hexdigest(), "EICAR", "EICAR-Test-File")])

    for arg in sys.argv[1:]:
        batch = []
        for sha, sig in parse_export(Path(arg)):
            batch.append((sha, "MalwareBazaar", sig))
            if len(batch) >= 50_000:
                db.add_many(batch)
                batch.clear()
        db.add_many(batch)
    print(f"{cfg.hash_db}: {db.count():,} known-bad hashes")


if __name__ == "__main__":
    main()
