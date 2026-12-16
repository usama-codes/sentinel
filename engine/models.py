"""Core data model shared by the engine, the bridge and the UI (spec §5.10)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum


class Verdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    SKIPPED = "skipped"


@dataclass
class LayerResult:
    layer: str  # "hash" | "yara" | "ml" | "analyst"
    hit: bool = False
    skipped: bool = False
    score: float | None = None
    detail: str = ""  # e.g. rule names, "No match, new file", "Not a PE file"
    meta: dict = field(default_factory=dict)  # layer-specific extras (e.g. yara severity)


@dataclass
class ScanResult:
    path: str
    sha256: str
    size: int
    file_type: str
    signed: bool | None
    verdict: Verdict
    caught_by: list[str]
    layers: list[LayerResult]
    ml_score: float | None = None
    family: str | None = None
    signals: list[dict] = field(default_factory=list)  # [{"label": str, "contribution": float}]
    analyst: dict | None = None  # AnalystReport JSON
    facts: dict = field(default_factory=dict)  # readable PE facts (pe_facts.py)
    reason: str = ""
    error: str | None = None

    def layer(self, name: str) -> LayerResult | None:
        return next((l for l in self.layers if l.layer == name), None)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["verdict"] = self.verdict.value
        return d
