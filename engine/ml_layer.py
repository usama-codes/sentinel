"""Layer 3: pretrained EMBER2024 LightGBM detector + family classifier (spec §5.3).

Features MUST come from thrember's own PEFeatureExtractor (same commit the models were
built with). At load time we check extractor.dim == booster.num_feature() and refuse to
run ML if they disagree (spec §14).
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

import numpy as np

from .models import LayerResult
from .pe_facts import is_pe

log = logging.getLogger(__name__)


class MLLayer:
    def __init__(self, models_dir: str | Path, detector_model: str, family_model: str | None = None,
                 family_labels: str | None = None, max_file_mb: int = 100):
        self.models_dir = Path(models_dir)
        self.detector_path = self.models_dir / detector_model
        self.family_path = self.models_dir / family_model if family_model else None
        self.family_labels_path = self.models_dir / family_labels if family_labels else None
        self.max_bytes = max_file_mb * 1024 * 1024
        self.booster = None
        self.family_booster = None
        self.family_labels: list[str] | None = None
        self.extractor = None
        self.status = "not loaded"
        self._lock = threading.Lock()
        self._load()

    # ---- loading -------------------------------------------------------------------
    def _load(self) -> None:
        try:
            import lightgbm as lgb
            import thrember
        except ImportError as e:
            self.status = f"ML unavailable: {e.name} not installed"
            log.warning(self.status)
            return
        if not self.detector_path.exists():
            self.status = f"Model not found: {self.detector_path.name} (run scripts/setup_models.py)"
            log.warning(self.status)
            return
        self.extractor = thrember.PEFeatureExtractor()
        booster = lgb.Booster(model_file=str(self.detector_path))
        if booster.num_feature() != self.extractor.dim:
            self.status = (f"Feature mismatch: extractor dim {self.extractor.dim} != "
                           f"model {booster.num_feature()}; ML disabled")
            log.error(self.status)
            return
        self.booster = booster
        self.status = "ready"

        if self.family_path and self.family_path.exists():
            fam = lgb.Booster(model_file=str(self.family_path))
            if fam.num_feature() == self.extractor.dim:
                self.family_booster = fam
                if self.family_labels_path and self.family_labels_path.exists():
                    self.family_labels = json.loads(self.family_labels_path.read_text(encoding="utf-8"))
            else:
                log.warning("family model feature count mismatch; family guess disabled")

    @property
    def ready(self) -> bool:
        return self.booster is not None

    @property
    def model_name(self) -> str:
        return self.detector_path.stem if self.ready else "unavailable"

    def feature_groups(self) -> list[tuple[str, int, int]]:
        """[(group_name, start, end)] over the feature vector, from the extractor's name/dim."""
        groups, start = [], 0
        for fe in self.extractor.features:
            groups.append((fe.name, start, start + fe.dim))
            start += fe.dim
        return groups

    # ---- inference -------------------------------------------------------------------
    def vectorize(self, bytez: bytes) -> np.ndarray:
        return np.asarray(self.extractor.feature_vector(bytez), dtype=np.float32)

    def scan(self, path: str | Path, bytez: bytes | None = None) -> tuple[LayerResult, np.ndarray | None]:
        """Returns the layer result and the feature vector (kept for SHAP / family)."""
        path = Path(path)
        size = path.stat().st_size if bytez is None else len(bytez)
        if size > self.max_bytes:
            return LayerResult(layer="ml", skipped=True,
                               detail=f"Larger than {self.max_bytes // (1024 * 1024)} MB"), None
        if bytez is None:
            bytez = path.read_bytes()
        if not is_pe(bytez):
            return LayerResult(layer="ml", skipped=True, detail="Not a PE file"), None
        if not self.ready:
            return LayerResult(layer="ml", skipped=True, detail=self.status), None
        try:
            vec = self.vectorize(bytez)
            score = float(self.booster.predict(vec.reshape(1, -1))[0])
        except Exception as e:  # feature extraction can choke on malformed PEs
            log.warning("ml failed on %s: %s", path, e)
            return LayerResult(layer="ml", skipped=True, detail=f"Feature extraction failed: {e}"), None
        return LayerResult(layer="ml", score=score, detail=f"Score {score:.2f}"), vec

    def family(self, vec: np.ndarray) -> tuple[str, float] | None:
        """Best-guess family label and its probability. Only call on flagged files."""
        if self.family_booster is None or vec is None:
            return None
        probs = np.asarray(self.family_booster.predict(vec.reshape(1, -1)))[0]
        probs = np.atleast_1d(probs)
        idx = int(np.argmax(probs))
        label = self.family_labels[idx] if self.family_labels and idx < len(self.family_labels) else ""
        return (label or "Unknown family"), float(probs[idx])
