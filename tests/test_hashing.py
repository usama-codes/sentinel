import hashlib

from engine.eicar import eicar_bytes
from engine.hashing import HashDB, sha256_file

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_sha256_matches_hashlib(tmp_path):
    p = tmp_path / "f.bin"
    data = b"sentinel" * 300_000  # > 1 MB, exercises chunking
    p.write_bytes(data)
    assert sha256_file(p) == hashlib.sha256(data).hexdigest()


def test_eicar_hash_is_the_published_one():
    assert hashlib.sha256(eicar_bytes()).hexdigest() == EICAR_SHA256


def test_eicar_found_in_db(tmp_path):
    db = HashDB(tmp_path / "h.sqlite")
    db.add_many([(EICAR_SHA256, "EICAR", "EICAR-Test-File")])
    r = db.check(EICAR_SHA256)
    assert r.hit and r.detail == "EICAR-Test-File"
    assert not db.check("0" * 64).hit


def test_built_db_contains_eicar(cfg):
    if not cfg.hash_db.exists():
        import pytest
        pytest.skip("run scripts/build_hashdb.py first")
    assert HashDB(cfg.hash_db).check(EICAR_SHA256).hit


def test_bazaar_csv_export_names_the_signature(tmp_path):
    from scripts.build_hashdb import parse_export
    cols = ["2024-01-01", "a" * 64, "m" * 32, "s" * 40, "r", "x.exe", "exe", "application/x-dosexec", "AgentTesla"]
    p = tmp_path / "full.csv"
    p.write_text('# "first_seen_utc","sha256_hash"\n' + ", ".join(f'"{c}"' for c in cols) + "\n")
    assert list(parse_export(p)) == [("a" * 64, "AgentTesla")]


def test_ember_import_keeps_only_malicious_rows(tmp_path):
    import json
    import zipfile
    from scripts.build_hashdb import ember_hashes
    rows = [{"sha256": "a" * 64, "label": 1, "family": "bedep"}, {"sha256": "b" * 64, "label": 0},
            {"sha256": "c" * 64, "label": 1, "family": ""}]
    p = tmp_path / "x.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("w.jsonl", "\n".join(json.dumps(r) for r in rows))
    assert ember_hashes(p) == [("a" * 64, "EMBER2024", "bedep"), ("c" * 64, "EMBER2024", "Known malware hash")]
