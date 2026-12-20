import threading

from engine.config import load_config
from engine.hashing import HashDB
from engine.models import Verdict
from engine.scanner import Engine, scan_paths


def make_engine(tmp_path):
    cfg = load_config()
    cfg.raw["paths"]["hash_db"] = str(tmp_path / "h.sqlite")
    return Engine(cfg)


def test_folder_scan_finds_eicar(tmp_path, eicar_file):
    (tmp_path / "note.txt").write_text("hello")
    engine = make_engine(tmp_path)
    results, progress = [], []
    counts = scan_paths(engine, [tmp_path], on_result=lambda r, v: results.append(r),
                        on_progress=progress.append)
    by_name = {r.path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]: r for r in results}
    assert by_name["eicar.com"].verdict == Verdict.MALICIOUS
    assert by_name["eicar.com"].layer("ml").detail == "Not a PE file"
    assert by_name["note.txt"].verdict == Verdict.CLEAN
    assert counts["found"] == 1 and progress[-1]["scanned"] == counts["scanned"]


def test_allowlist_overrides_ml_and_yara_but_not_hash(tmp_path, eicar_file):
    engine = make_engine(tmp_path)
    engine.is_allowed = lambda sha: True
    # EICAR matches YARA (high) but not the (empty) hash DB here -> allowlisted to clean
    assert engine.scan_file(eicar_file)[0].verdict == Verdict.CLEAN
    import hashlib
    HashDB(engine.cfg.hash_db).add_many([(hashlib.sha256(eicar_file.read_bytes()).hexdigest(), "t", "EICAR")])
    assert engine.scan_file(eicar_file)[0].verdict == Verdict.MALICIOUS


def test_cancel(tmp_path):
    for i in range(20):
        (tmp_path / f"{i}.txt").write_text(str(i))
    cancel = threading.Event()
    cancel.set()
    counts = scan_paths(make_engine(tmp_path), [tmp_path], cancel=cancel)
    assert counts["cancelled"] and counts["scanned"] == 0


def test_oversized_program_is_skipped_not_clean(tmp_path):
    engine = make_engine(tmp_path)
    engine.max_bytes = engine.ml.max_bytes = 100
    (tmp_path / "big.exe").write_bytes(b"MZ" + bytes(200))
    (tmp_path / "big.txt").write_bytes(bytes(200))
    assert engine.scan_file(tmp_path / "big.exe")[0].verdict == Verdict.SKIPPED
    assert engine.scan_file(tmp_path / "big.txt")[0].verdict == Verdict.CLEAN
