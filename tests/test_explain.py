import numpy as np
import pytest

from conftest import benign_pe
from engine.explain import explain, group_contributions, label_for


def test_labels_prefer_readable_facts():
    signals = [{"key": "import:WriteProcessMemory", "label": "Writes into other processes", "group": "imports"},
               {"key": "signed", "label": "Has an Authenticode signature", "group": "authenticode"}]
    assert label_for("imports", True, signals, set()) == "Writes into other processes"
    assert label_for("authenticode", False, signals, set()) == "Has an Authenticode signature"
    assert label_for("authenticode", True, signals, set()) == "Digital signature"
    assert label_for("histogram", False, [], set()) == "Ordinary byte distribution"


def test_group_sum_reproduces_score(cfg):
    from engine.ml_layer import MLLayer
    m = cfg.section("ml")
    ml = MLLayer(cfg.models_dir, m["detector_model"])
    pe = benign_pe()
    if not ml.ready or pe is None:
        pytest.skip("needs the model and a PE")
    res, vec = ml.scan(pe)
    g = group_contributions(ml.booster, vec, ml.feature_groups())
    assert abs(g["score"] - res.score) < 1e-6
    assert abs(sum(x["contribution"] for x in g["groups"]) - (g["score"] - g["base"])) < 1e-6
    rows = explain(ml.booster, vec, ml.feature_groups(), {"signals": []})
    assert 0 < len(rows) <= 5
