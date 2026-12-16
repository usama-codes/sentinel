"""Step 1 of the evaluation (spec §7): score the EMBER2024 PE test set with the pretrained detector.

No training happens anywhere. The zips hold *raw features* (JSON), not executables, so no
malware ever touches disk. We stream every JSONL line out of each zip without extracting
(about 4 GB zipped), vectorize it with thrember's extractor, score it, and keep only:

    data/eval/scores.npz   label, score, file type, week, family (malicious only)
    data/eval/family_X.npy a capped random sample of malicious vectors that carry a family
                           label, for recovering the family model's class names

    python scripts/score_testset.py                 # all PE test zips in data/ember
    python scripts/score_testset.py --limit 20000   # quick run on the first N lines per zip

Download the zips first (Win32_test.zip, Win64_test.zip, Dot_Net_test.zip and optionally
challenge.zip) from https://huggingface.co/datasets/joyce8/EMBER2024 into data/ember/.
"""
from __future__ import annotations

import argparse
import io
import json
import multiprocessing as mp
import sys
import threading
import time
import zipfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

FILE_TYPES = ["Win32", "Win64", "Dot_Net"]
_extractor = None
_booster = None


def _init(model_path: str) -> None:
    global _extractor, _booster
    import lightgbm as lgb
    import thrember
    _extractor = thrember.PEFeatureExtractor()
    _booster = lgb.Booster(model_file=model_path)


def _work(lines: list[bytes]):
    """Vectorize + score a chunk. Returns per-row metadata, scores and vectors."""
    meta, vecs = [], []
    for line in lines:
        d = json.loads(line)
        label = d.get("label")
        if label not in (0, 1):  # unlabeled rows aren't usable for evaluation
            continue
        vecs.append(_extractor.process_raw_features(d))
        meta.append((label, d.get("file_type") or "", d.get("week_id", -1), d.get("family") or ""))
    if not vecs:
        return [], np.zeros(0, np.float32), {}
    X = np.asarray(vecs, dtype=np.float32)
    # only labelled malicious rows are ever kept (family sample), so only those vectors travel back
    keep = {i: X[i] for i, m in enumerate(meta) if m[0] == 1 and m[3]}
    return meta, _booster.predict(X).astype(np.float32), keep


def bounded(it, sem):
    """Pool.imap drains its input eagerly; this makes the reader wait until results are consumed,
    so at most `sem`'s worth of raw JSON chunks are in memory at once."""
    for item in it:
        sem.acquire()
        yield item


def iter_chunks(zip_path: Path, limit: int | None, chunk: int = 256):
    with zipfile.ZipFile(zip_path) as z:
        n = 0
        buf: list[bytes] = []
        for name in sorted(z.namelist()):
            if not name.endswith(".jsonl"):
                continue
            with z.open(name) as f:
                for line in io.BufferedReader(f, buffer_size=1 << 20):
                    if not line.strip():
                        continue
                    buf.append(line)
                    n += 1
                    if len(buf) >= chunk:
                        yield buf
                        buf = []
                    if limit and n >= limit:
                        if buf:
                            yield buf
                        return
        if buf:
            yield buf


def main() -> None:
    from engine.config import load_config
    ap = argparse.ArgumentParser()
    ap.add_argument("--ember-dir", default=str(ROOT / "data" / "ember"))
    ap.add_argument("--out", default=str(ROOT / "data" / "eval"))
    ap.add_argument("--limit", type=int, default=None, help="max lines per zip (quick runs)")
    ap.add_argument("--family-sample", type=int, default=30000)
    ap.add_argument("--workers", type=int, default=max(1, mp.cpu_count() - 1))
    args = ap.parse_args()

    cfg = load_config()
    model = str(cfg.models_dir / cfg.section("ml")["detector_model"])
    ember, out = Path(args.ember_dir), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(2024)

    for split, names in (("test", [f"{t}_test.zip" for t in FILE_TYPES]), ("challenge", ["challenge.zip"])):
        zips = [ember / n for n in names if (ember / n).exists()]
        if not zips:
            print(f"[{split}] no zips found in {ember}, skipping")
            continue
        labels, scores, ftypes, weeks, families = [], [], [], [], []
        fam_X, fam_names, fam_seen = [], [], 0
        t0 = time.time()
        with mp.Pool(args.workers, initializer=_init, initargs=(model,)) as pool:
            for zp in zips:
                print(f"[{split}] scoring {zp.name} ...", flush=True)
                sem = threading.BoundedSemaphore(args.workers * 4)
                for meta, sc, X in pool.imap(_work, bounded(iter_chunks(zp, args.limit), sem), chunksize=1):
                    sem.release()
                    for i, (lab, ft, wk, fam) in enumerate(meta):
                        labels.append(lab); ftypes.append(ft); weeks.append(wk); families.append(fam)
                        if split == "test" and lab == 1 and fam:
                            # reservoir sample of labelled malicious vectors for the family mapping
                            fam_seen += 1
                            if len(fam_X) < args.family_sample:
                                fam_X.append(X[i]); fam_names.append(fam)
                            else:
                                j = rng.integers(0, fam_seen)
                                if j < args.family_sample:
                                    fam_X[j] = X[i]; fam_names[j] = fam
                    scores.extend(sc.tolist())
                    if len(labels) and len(labels) % 20480 < 256:
                        rate = len(labels) / (time.time() - t0)
                        print(f"  {len(labels):,} rows, {rate:,.0f}/s", flush=True)
        np.savez_compressed(out / f"scores_{split}.npz", label=np.array(labels, np.int8),
                            score=np.array(scores, np.float32), file_type=np.array(ftypes),
                            week=np.array(weeks, np.int32), family=np.array(families))
        print(f"[{split}] {len(labels):,} rows in {time.time() - t0:,.0f}s -> {out / f'scores_{split}.npz'}")
        if fam_X:
            np.save(out / "family_X.npy", np.asarray(fam_X, np.float32))
            (out / "family_y.json").write_text(json.dumps(fam_names))
            print(f"[{split}] family sample: {len(fam_X):,} vectors")


if __name__ == "__main__":
    main()
