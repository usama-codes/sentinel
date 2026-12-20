"""Replay real EMBER2024 malware records through Sentinel's layers, without any malware file.

Each record holds a real sample's SHA-256, label, family and extracted features, so the hash
lookup, ML score, family guess and SHAP explanation all run on real malware data. YARA and the
AI analyst need the file's bytes, so they are skipped.

    python scripts/replay_demo.py                                 # 5 ordinary Win32 samples
    python scripts/replay_demo.py --zip data/ember/challenge.zip  # evasive samples

If the database was built with --ember, the hash hit is guaranteed for these records. So each
sample also shows the verdict ML would reach alone, as it would for an unseen file.
"""
from __future__ import annotations

import argparse
import io
import json
import random
import sys
import zipfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.decision import decide  # noqa: E402
from engine.explain import explain  # noqa: E402
from engine.models import LayerResult  # noqa: E402
from engine.scanner import Engine  # noqa: E402


def pick(zip_path: Path, count: int, seed: int) -> list[dict]:
    """Random malicious records, one per family, chosen without looking at their scores."""
    rng = random.Random(seed)
    chosen, families = [], set()
    with zipfile.ZipFile(zip_path) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".jsonl"))
        rng.shuffle(names)
        for name in names:
            with z.open(name) as f:
                for line in io.BufferedReader(f, buffer_size=1 << 20):
                    if rng.random() > 0.01:
                        continue
                    d = json.loads(line)
                    fam = d.get("family") or ""
                    if d.get("label") != 1 or fam in families:
                        continue
                    chosen.append(d)
                    families.add(fam)
                    break  # at most one per weekly file
            if len(chosen) == count:
                break
    return chosen


def replay(engine: Engine, record: dict) -> dict:
    vec = np.asarray(engine.ml.extractor.process_raw_features(record), dtype=np.float32)
    score = float(engine.ml.booster.predict(vec.reshape(1, -1))[0])
    hash_r = engine.hashdb.check(record["sha256"])
    yara_r = LayerResult(layer="yara", skipped=True, detail="No file bytes")
    ml_r = LayerResult(layer="ml", score=score)
    verdict, caught_by, reason = decide(hash_r, yara_r, ml_r, engine.cfg.t_high, engine.cfg.t_low)
    ml_only, _, _ = decide(LayerResult(layer="hash"), yara_r, ml_r, engine.cfg.t_high, engine.cfg.t_low)
    return {"hash": hash_r, "score": score, "verdict": verdict.value, "caught_by": caught_by, "reason": reason,
            "ml_only": ml_only.value, "guess": engine.ml.family(vec),
            "signals": explain(engine.ml.booster, vec, engine.ml.feature_groups(), {})}


def main() -> None:
    ap = argparse.ArgumentParser(description="Replay real malware records through Sentinel")
    ap.add_argument("--zip", type=Path, default=ROOT / "data" / "ember" / "Win32_test.zip")
    ap.add_argument("--count", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    if not args.zip.is_file():
        sys.exit(f"missing {args.zip}")

    engine = Engine()
    if not engine.ml.ready:
        sys.exit(engine.ml.status)
    records = pick(args.zip, args.count, args.seed)
    print(f"{len(records)} malicious records from {args.zip.name}; "
          f"hash database holds {engine.hashdb.count():,} entries\n")
    for i, rec in enumerate(records, 1):
        r = replay(engine, rec)
        hit = f"HIT ({r['hash'].meta.get('source')}: {r['hash'].detail})" if r["hash"].hit else "no match"
        print(f"{i}. {rec['sha256']}")
        print(f"   True family : {rec.get('family') or 'not labelled'}")
        print(f"   Hash lookup : {hit}")
        print(f"   ML score    : {r['score']:.3f}  (ML alone: {r['ml_only']})")
        if r["guess"]:
            print(f"   Family guess: {r['guess'][0]} ({r['guess'][1]:.0%})")
        print(f"   Verdict     : {r['verdict'].upper()} - {r['reason']}")
        for s in r["signals"][:3]:
            print(f"     {s['contribution']:+.2f}  {s['label']}")
        print()


if __name__ == "__main__":
    main()
