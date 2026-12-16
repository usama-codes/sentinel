"""Step 2 (spec §5.5, §7): pick the decision thresholds from test-set scores.

    T_HIGH = score threshold with a 1% false-positive rate  -> MALICIOUS above it
    T_LOW  = score threshold with a 5% false-positive rate  -> SUSPICIOUS above it

Thresholds are chosen on a stratified random half of the EMBER2024 PE test set (the
*calibration* half). The other half (the *held-out* half) is kept for evaluate.py, so the
reported detection rate is not measured on the same rows the threshold was tuned on.
The split is saved so evaluate.py uses the same rows.

    python scripts/calibrate.py            # writes thresholds into config.toml
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_curve
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
EVAL = ROOT / "data" / "eval"
SEED = 7


def threshold_at_fpr(y: np.ndarray, s: np.ndarray, target: float) -> float:
    """Lowest threshold whose FPR is still <= target (so the most malware is caught)."""
    fpr, tpr, thr = roc_curve(y, s)
    ok = np.where(fpr <= target)[0]
    return float(thr[ok[-1]])


def rates(y: np.ndarray, s: np.ndarray, t: float) -> tuple[float, float]:
    pred = s >= t
    tpr = float(pred[y == 1].mean())
    fpr = float(pred[y == 0].mean())
    return tpr, fpr


def update_config(values: dict) -> None:
    """Rewrite the [thresholds] keys in place, keeping every comment and other section."""
    path = ROOT / "config.toml"
    text = path.read_text(encoding="utf-8")
    for key, val in values.items():
        lit = ("true" if val else "false") if isinstance(val, bool) else (f"{val:.6f}" if isinstance(val, float) else str(val))
        pattern = re.compile(rf"^(\s*{key}\s*=\s*)([^#\n]*?)(\s*(#.*)?)$", re.M)
        text, n = pattern.subn(lambda m: f"{m.group(1)}{lit}{m.group(3)}", text, count=1)
        if n == 0:
            sys.exit(f"config.toml has no '{key}' key in [thresholds]")
    path.write_text(text, encoding="utf-8")


def main() -> None:
    d = np.load(EVAL / "scores_test.npz")
    y, s = d["label"].astype(int), d["score"]
    idx = np.arange(len(y))
    cal, held = train_test_split(idx, test_size=0.5, stratify=y, random_state=SEED)
    np.savez(EVAL / "split.npz", calibration=cal, heldout=held)

    t_high = threshold_at_fpr(y[cal], s[cal], 0.01)
    t_low = threshold_at_fpr(y[cal], s[cal], 0.05)
    tpr_h, fpr_h = rates(y[held], s[held], t_high)
    tpr_l, fpr_l = rates(y[held], s[held], t_low)

    summary = {
        "rows": int(len(y)), "calibration_rows": int(len(cal)), "heldout_rows": int(len(held)),
        "malicious_share": float(y.mean()),
        "t_high": t_high, "t_low": t_low,
        "heldout": {"tpr_at_t_high": tpr_h, "fpr_at_t_high": fpr_h, "tpr_at_t_low": tpr_l, "fpr_at_t_low": fpr_l},
    }
    (EVAL / "calibration.json").write_text(json.dumps(summary, indent=2))
    update_config({"calibrated": True, "t_high": t_high, "t_low": t_low,
                   "detection_tpr_at_1fpr": tpr_h, "false_alarm_rate": fpr_h})
    print(json.dumps(summary, indent=2))
    print("config.toml [thresholds] updated")


if __name__ == "__main__":
    main()
