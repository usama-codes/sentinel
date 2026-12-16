"""Download the pretrained EMBER2024 LightGBM models into data/models.

thrember.download_models() pulls all 14 models (the family model alone is ~460 MB),
so by default we fetch only what Sentinel uses:

    python scripts/setup_models.py            # PE detector (~4 MB)
    python scripts/setup_models.py --family   # + family classifier (~460 MB)
    python scripts/setup_models.py --all      # everything, via thrember.download_models

Source: https://huggingface.co/joyce8/EMBER2024-benchmark-models
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.config import load_config  # noqa: E402

REPO_ID = "joyce8/EMBER2024-benchmark-models"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", action="store_true", help="also download the family classifier (~460 MB)")
    ap.add_argument("--all", action="store_true", help="download all 14 models")
    args = ap.parse_args()

    cfg = load_config()
    out = cfg.models_dir
    out.mkdir(parents=True, exist_ok=True)

    if args.all:
        import thrember
        thrember.download_models(str(out))
        return

    from huggingface_hub import hf_hub_download

    wanted = [cfg.section("ml")["detector_model"]]
    if args.family:
        wanted.append(cfg.section("ml")["family_model"])
    for name in wanted:
        print(f"downloading {name} ...")
        hf_hub_download(repo_id=REPO_ID, filename=name, local_dir=str(out))

    # sanity check: feature vector length must match the model
    import lightgbm as lgb
    import thrember
    dim = thrember.PEFeatureExtractor().dim
    for name in wanted:
        n = lgb.Booster(model_file=str(out / name)).num_feature()
        status = "OK" if n == dim else "MISMATCH"
        print(f"{name}: num_feature={n}, extractor dim={dim} -> {status}")


if __name__ == "__main__":
    main()
