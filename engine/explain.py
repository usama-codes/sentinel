"""Why the ML layer flagged a file (spec §5.4).

EMBER feature vectors are mostly hashed, unnamed numbers, so per-feature SHAP values mean
nothing to a user. We sum SHAP values per *feature group* (byte histogram, imports, sections…)
and label each group with the most relevant readable fact pefile found (pe_facts.py).

SHAP values come from LightGBM's built-in TreeSHAP (`predict(..., pred_contrib=True)`), the
same exact algorithm `shap.TreeExplainer` runs on a LightGBM booster, without the extra
dependency at runtime. They are in log-odds; we rescale them so they add up to
(score − base score) and read as probability points, e.g. "+0.21".
"""
from __future__ import annotations

import math

import numpy as np

GROUP_LABELS = {
    "general": "File size and layout",
    "histogram": "Byte distribution",
    "byteentropy": "Entropy pattern (packed or encrypted data)",
    "strings": "Embedded strings (URLs, paths, registry keys)",
    "header": "PE header fields",
    "section": "Section layout",
    "imports": "Imported Windows APIs",
    "exports": "Exported functions",
    "datadirectories": "Data directories",
    "richheader": "Build toolchain (Rich header)",
    "authenticode": "Digital signature",
    "pefilewarnings": "Malformed PE structure",
}

# Wording for a group that pushed toward safe, where the generic name would read oddly.
SAFE_LABELS = {
    "pefilewarnings": "Well-formed PE structure",
    "byteentropy": "Normal entropy pattern",
    "histogram": "Ordinary byte distribution",
    "authenticode": "Signature data looks normal",
    "richheader": "Common build toolchain",
}

# Signal keys that argue for "safe"; used to label negative contributions.
SAFE_KEYS = {"signed"}


def _sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-x))


def group_contributions(booster, vec: np.ndarray, groups: list[tuple[str, int, int]]) -> dict:
    """Returns {"base": p0, "score": p, "groups": [{"group", "logodds", "contribution"}]}."""
    contrib = np.asarray(booster.predict(vec.reshape(1, -1), pred_contrib=True))[0]
    shap_vals, bias = contrib[:-1], float(contrib[-1])
    raw = float(shap_vals.sum() + bias)
    p, p0 = _sigmoid(raw), _sigmoid(bias)
    total = float(shap_vals.sum())
    scale = (p - p0) / total if abs(total) > 1e-12 else 0.0
    out = []
    for name, start, end in groups:
        lo = float(shap_vals[start:end].sum())
        out.append({"group": name, "logodds": lo, "contribution": lo * scale})
    out.sort(key=lambda g: abs(g["contribution"]), reverse=True)
    return {"base": p0, "score": p, "groups": out}


def label_for(group: str, positive: bool, signals: list[dict], used: set[str]) -> str:
    """Pick the readable fact that best explains a group's push, else a generic name."""
    candidates = [s for s in signals if s.get("group") == group and s["key"] not in used]
    if positive:
        candidates = [s for s in candidates if s["key"] not in SAFE_KEYS]
    else:
        candidates = [s for s in candidates if s["key"] in SAFE_KEYS]
    if candidates:
        used.add(candidates[0]["key"])
        return candidates[0]["label"]
    if positive:
        return GROUP_LABELS.get(group, group)
    return SAFE_LABELS.get(group, f"{GROUP_LABELS.get(group, group)} (points to safe)")


def explain(booster, vec: np.ndarray, groups, facts: dict, top: int = 5) -> list[dict]:
    """Top groups as UI rows: [{"label", "contribution", "group"}], largest |contribution| first."""
    res = group_contributions(booster, vec, groups)
    signals = facts.get("signals", []) if facts else []
    used: set[str] = set()
    rows = []
    for g in res["groups"][:top]:
        if abs(g["contribution"]) < 1e-4:
            continue
        positive = g["contribution"] > 0
        rows.append({"label": label_for(g["group"], positive, signals, used),
                     "contribution": round(g["contribution"], 3), "group": g["group"]})
    return rows
