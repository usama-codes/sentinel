"""Layer 2: YARA rules, compiled once at startup (spec §5.2)."""
from __future__ import annotations

import logging
import mmap
from pathlib import Path

import yara

from .models import LayerResult

log = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


class YaraLayer:
    def __init__(self, rules_dir: str | Path):
        rules_dir = Path(rules_dir)
        files = sorted(rules_dir.rglob("*.yar")) + sorted(rules_dir.rglob("*.yara"))
        # namespace = relative path, so two files may define rules with the same name
        filepaths = {str(p.relative_to(rules_dir)): str(p) for p in files}
        self.rules = yara.compile(filepaths=filepaths) if filepaths else None
        self.rule_count = sum(1 for _ in self.rules) if self.rules else 0
        self.file_count = len(filepaths)

    def scan(self, path: str | Path, bytez: bytes | None = None, timeout: int = 10) -> LayerResult:
        if self.rules is None:
            return LayerResult(layer="yara", skipped=True, detail="No rules loaded")
        try:
            # Python opens the file, not libyara: libyara can't open non-ASCII paths on Windows.
            if bytez is not None:
                matches = self.rules.match(data=bytez, timeout=timeout)
            elif Path(path).stat().st_size:
                with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as view:
                    matches = self.rules.match(data=view, timeout=timeout)
            else:
                matches = []
        except (yara.Error, OSError, ValueError) as e:  # unreadable, locked, timeout
            log.warning("yara failed on %s: %s", path, e)
            return LayerResult(layer="yara", skipped=True, detail=f"Could not scan: {e}")
        if not matches:
            return LayerResult(layer="yara", detail="No rule matched")

        rules = []
        max_sev = "low"
        for m in matches:
            sev = str(m.meta.get("severity", "medium")).lower()
            if sev not in SEVERITY_RANK:
                sev = "medium"
            if SEVERITY_RANK[sev] > SEVERITY_RANK[max_sev]:
                max_sev = sev
            rules.append({"rule": m.rule, "severity": sev,
                          "description": m.meta.get("description", ""),
                          "family": m.meta.get("family")})
        return LayerResult(
            layer="yara", hit=True,
            detail=", ".join(r["rule"] for r in rules),
            meta={"rules": rules, "max_severity": max_sev},
        )
