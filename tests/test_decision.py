import pytest

from engine.decision import decide
from engine.models import LayerResult, Verdict

T_HIGH, T_LOW = 0.85, 0.5


def H(hit=False):
    return LayerResult(layer="hash", hit=hit, detail="X" if hit else "No match, new file")


def Y(sev=None):
    if sev is None:
        return LayerResult(layer="yara")
    return LayerResult(layer="yara", hit=True, detail="R", meta={"max_severity": sev, "rules": []})


def M(score=None):
    if score is None:
        return LayerResult(layer="ml", skipped=True, detail="Not a PE file")
    return LayerResult(layer="ml", score=score)


@pytest.mark.parametrize("h,y,m,verdict,caught", [
    (H(True), Y(), M(0.1), Verdict.MALICIOUS, ["Hash"]),                 # hash wins even with low ML
    (H(True), Y("high"), M(None), Verdict.MALICIOUS, ["YARA", "Hash"]),  # EICAR case
    (H(), Y("high"), M(None), Verdict.MALICIOUS, ["YARA"]),              # non-PE via YARA only
    (H(), Y(), M(0.9), Verdict.MALICIOUS, ["ML"]),
    (H(), Y("medium"), M(0.9), Verdict.MALICIOUS, ["ML", "YARA"]),
    (H(), Y(), M(0.85), Verdict.MALICIOUS, ["ML"]),                      # boundary: >= T_HIGH
    (H(), Y(), M(0.6), Verdict.SUSPICIOUS, ["ML"]),
    (H(), Y(), M(0.5), Verdict.SUSPICIOUS, ["ML"]),                      # boundary: >= T_LOW
    (H(), Y("medium"), M(0.1), Verdict.SUSPICIOUS, ["YARA"]),
    (H(), Y("low"), M(None), Verdict.SUSPICIOUS, ["YARA"]),
    (H(), Y(), M(0.49), Verdict.CLEAN, []),
    (H(), Y(), M(None), Verdict.CLEAN, []),                              # non-PE, nothing matched
])
def test_decision_table(h, y, m, verdict, caught):
    v, caught_by, reason = decide(h, y, m, T_HIGH, T_LOW)
    assert v == verdict
    assert caught_by == caught
    assert reason
