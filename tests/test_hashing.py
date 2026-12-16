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
