"""Combine layer results into one verdict (spec §5.5). The LLM never takes part here."""
from __future__ import annotations

from .models import LayerResult, Verdict

LAYER_LABELS = {"hash": "Hash", "yara": "YARA", "ml": "ML"}


def decide(hash_r: LayerResult, yara_r: LayerResult, ml_r: LayerResult,
           t_high: float, t_low: float) -> tuple[Verdict, list[str], str]:
    """Returns (verdict, caught_by, reason)."""
    yara_high = yara_r.hit and yara_r.meta.get("max_severity") == "high"
    score = ml_r.score if not ml_r.skipped else None
    ml_high = score is not None and score >= t_high
    ml_low = score is not None and score >= t_low

    fired = []
    if hash_r.hit:
        fired.append("hash")
    if yara_r.hit:
        fired.append("yara")
    if ml_low:
        fired.append("ml")
    caught_by = [LAYER_LABELS[l] for l in ("ml", "yara", "hash") if l in fired]

    if hash_r.hit:
        return Verdict.MALICIOUS, caught_by, "Known malware hash"
    if yara_high:
        return Verdict.MALICIOUS, caught_by, f"YARA rule matched: {yara_r.detail}"
    if ml_high:
        return Verdict.MALICIOUS, caught_by, f"ML score {score:.2f} is above the 1% false-alarm threshold"
    if ml_low or yara_r.hit:
        why = []
        if ml_low:
            why.append(f"ML score {score:.2f} is in the uncertain range")
        if yara_r.hit:
            why.append(f"YARA rule matched: {yara_r.detail}")
        return Verdict.SUSPICIOUS, caught_by, "; ".join(why)
    return Verdict.CLEAN, [], "No layer flagged this file"
