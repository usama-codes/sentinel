"""Recover class names for EMBER2024's pretrained family classifier.

The published model ships without its class -> family list. thrember builds that list from
family counts gathered with multiprocessing `imap_unordered`, so the order can't be rebuilt
reliably even from the training data. We recover it empirically instead:

  1. Run the family model on labelled malicious test vectors (from score_testset.py).
  2. For each predicted class index, take the most common true family among its samples.
  3. Measure how well that works: build the map on one half of the sample, score top-1
     accuracy of "predicted name == true family" on the other half.

Indexes never predicted on the sample stay unnamed ("" -> shown as "Unknown family").

    python scripts/map_families.py   # writes data/models/family_labels.json
"""
from __future__ import annotations

import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def build_map(pred: np.ndarray, names: list[str], n_classes: int) -> list[str]:
    votes: dict[int, Counter] = defaultdict(Counter)
    for p, n in zip(pred, names):
        votes[int(p)][n] += 1
    return [votes[i].most_common(1)[0][0] if i in votes else "" for i in range(n_classes)]


def main() -> None:
    import lightgbm as lgb
    from engine.config import load_config
    cfg = load_config()
    eval_dir = ROOT / "data" / "eval"
    X = np.load(eval_dir / "family_X.npy")
    y = json.loads((eval_dir / "family_y.json").read_text())
    model_path = cfg.models_dir / cfg.section("ml")["family_model"]
    if not model_path.exists():
        sys.exit("family model missing: python scripts/setup_models.py --family")

    t0 = time.time()
    booster = lgb.Booster(model_file=str(model_path))
    n_classes = booster.num_model_per_iteration()
    print(f"loaded family model: {n_classes} classes in {time.time() - t0:.0f}s; predicting {len(X):,} rows ...")
    t0 = time.time()
    probs = booster.predict(X)
    pred = probs.argmax(axis=1)
    print(f"predicted in {time.time() - t0:.0f}s")

    rng = np.random.default_rng(0)
    order = rng.permutation(len(y))
    a, b = order[: len(y) // 2], order[len(y) // 2:]
    half_map = build_map(pred[a], [y[i] for i in a], n_classes)
    hits = sum(half_map[pred[i]] == y[i] for i in b)
    acc = hits / len(b)
    # baseline: always guess the most common family
    base = Counter(y[i] for i in a).most_common(1)[0][0]
    base_acc = sum(y[i] == base for i in b) / len(b)

    labels = build_map(pred, y, n_classes)
    out = cfg.models_dir / cfg.section("ml")["family_labels"]
    out.write_text(json.dumps(labels))
    summary = {"classes": n_classes, "named": sum(1 for l in labels if l), "sample": len(y),
               "families_in_sample": len(set(y)), "heldout_top1_accuracy": acc,
               "majority_baseline_accuracy": base_acc}
    (eval_dir / "family_map.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
