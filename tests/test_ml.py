import pytest

from conftest import benign_pe
from engine.ml_layer import MLLayer


@pytest.fixture(scope="module")
def ml():
    from engine.config import load_config
    cfg = load_config()
    m = cfg.section("ml")
    layer = MLLayer(cfg.models_dir, m["detector_model"], None, None, m["max_file_mb"])
    return layer


def test_non_pe_is_skipped(ml, tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("hello")
    r, vec = ml.scan(p)
    assert r.skipped and r.detail == "Not a PE file" and vec is None


def test_fake_mz_is_skipped(ml, tmp_path):
    p = tmp_path / "fake.exe"
    p.write_bytes(b"MZ" + b"\0" * 200)
    r, _ = ml.scan(p)
    assert r.skipped and r.detail == "Not a PE file"


def test_vector_length_matches_model(ml):
    if not ml.ready:
        pytest.skip(ml.status)
    assert ml.extractor.dim == ml.booster.num_feature()


def test_benign_pe_scores_low(ml, cfg):
    pe = benign_pe()
    if pe is None or not ml.ready:
        pytest.skip("needs a benign PE (Windows notepad.exe or SENTINEL_TEST_PE) and the model")
    r, vec = ml.scan(pe)
    assert not r.skipped
    assert len(vec) == ml.booster.num_feature()
    assert r.score < cfg.t_low
