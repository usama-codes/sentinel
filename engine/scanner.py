"""Scan orchestration (spec §5.8) + CLI.

    python -m engine.scanner <file-or-folder> [...]      # prints JSON results
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Iterable

from .config import Config, load_config
from .analyst import extract_strings
from .decision import decide
from .explain import explain
from .hashing import HashDB, sha256_file
from .ml_layer import MLLayer
from .models import LayerResult, ScanResult, Verdict
from .pe_facts import file_type, pe_facts
from .yara_layer import YaraLayer

log = logging.getLogger(__name__)

# Noise skipped on quick scans; full scans skip only the heaviest system stores.
SCRIPT_EXTS = {".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".bat", ".cmd", ".hta"}
SCRIPT_EXCERPT = 3000  # characters of a flagged script sent to the analyst (as untrusted data)

SKIP_DIRS_QUICK = {"node_modules", ".git", "__pycache__", ".venv", "venv", "WinSxS", "$Recycle.Bin"}
SKIP_DIRS_FULL = {"WinSxS", "$Recycle.Bin", "System Volume Information"}
# Absolute paths a full scan of "/" must not enter on macOS / Linux: virtual filesystems, swap, mounted
# volumes, and macOS's firmlinked data volume (/System/Volumes/Data mirrors the whole disk a second time).
SKIP_PATHS_FULL = {"/proc", "/sys", "/dev", "/run", "/mnt", "/media", "/Volumes", "/System/Volumes",
                   "/private/var/vm", "/cores"}


class Engine:
    """Loads every layer once; scan_file is thread-safe."""

    def __init__(self, cfg: Config | None = None):
        self.cfg = cfg or load_config()
        ml = self.cfg.section("ml")
        self.hashdb = HashDB(self.cfg.hash_db)
        self.yara = YaraLayer(self.cfg.rules_dir)
        self.ml = MLLayer(self.cfg.models_dir, ml["detector_model"], ml.get("family_model"),
                          ml.get("family_labels"), ml.get("max_file_mb", 100))
        self.max_bytes = self.ml.max_bytes
        self.is_allowed: Callable[[str], bool] = lambda sha: False  # wired to Store by the app

    def status(self) -> dict:
        return {
            "hash_count": self.hashdb.count(),
            "rule_count": self.yara.rule_count,
            "model": self.ml.model_name,
            "ml_status": self.ml.status,
            "family_model": self.ml.family_booster is not None,
            "thresholds": {"t_high": self.cfg.t_high, "t_low": self.cfg.t_low,
                           "calibrated": bool(self.cfg.section("thresholds").get("calibrated"))},
        }

    def scan_file(self, path: str | Path) -> tuple[ScanResult, object]:
        """Returns (result, feature_vector_or_None). The vector is kept for SHAP on demand."""
        path = Path(path)
        size = path.stat().st_size
        bytez = None
        if size <= self.max_bytes:
            bytez = path.read_bytes()
            sha = hashlib.sha256(bytez).hexdigest()
        else:
            sha = sha256_file(path)

        hash_r = self.hashdb.check(sha)
        yara_r = self.yara.scan(path, bytez)
        ml_r, vec = self.ml.scan(path, bytez)
        facts = pe_facts(bytez) if bytez is not None else {"is_pe": None, "file_type": "Large file", "signals": []}

        if self.is_allowed(sha) and not hash_r.hit:
            verdict, caught_by, reason = Verdict.CLEAN, [], "Marked as safe by you"
        else:
            verdict, caught_by, reason = decide(hash_r, yara_r, ml_r, self.cfg.t_high, self.cfg.t_low)
            # A program padded past the ML size limit must not pass as clean: it was never scored.
            if verdict == Verdict.CLEAN and size > self.max_bytes and _starts_like_program(path):
                verdict = Verdict.SKIPPED
                reason = f"Program too large for the ML check ({size // (1024 * 1024)} MB)"

        family = None
        if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            yara_fam = next((r["family"] for r in yara_r.meta.get("rules", []) if r.get("family")), None)
            if hash_r.hit and hash_r.detail not in ("", "MalwareBazaar", "Known malware hash"):
                family, facts["family_source"] = hash_r.detail, "Known hash"
            elif yara_fam:
                family, facts["family_source"] = yara_fam, "YARA rule"
            elif vec is not None:
                guess = self.ml.family(vec)
                if guess and guess[0] != "Unknown family":  # no label file: nothing to name
                    family, facts["family_source"] = guess[0], "Best guess"
                    facts["family_prob"] = round(guess[1], 3)

        signals: list[dict] = []
        if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
            if vec is not None:
                try:
                    signals = explain(self.ml.booster, vec, self.ml.feature_groups(), facts)
                except Exception as e:  # explanations are a nicety; never fail the scan for them
                    log.warning("explain failed on %s: %s", path, e)
            if bytez is not None:
                an = self.cfg.section("analyst")
                facts["strings"] = extract_strings(bytez, an.get("max_strings", 30), an.get("max_string_len", 80))
                if path.suffix.lower() in SCRIPT_EXTS:
                    facts["script_excerpt"] = bytez[:SCRIPT_EXCERPT].decode("utf-8", "replace")

        result = ScanResult(
            path=str(path), sha256=sha, size=size,
            file_type=facts.get("file_type") or (file_type(bytez, None) if bytez else "Unknown"),
            signed=facts.get("signed"), verdict=verdict, caught_by=caught_by,
            layers=[hash_r, yara_r, ml_r], ml_score=ml_r.score, family=family,
            signals=signals, facts=facts, reason=reason,
        )
        return result, vec

    def safe_scan_file(self, path: str | Path) -> tuple[ScanResult, object]:
        """Never raises: locked / unreadable files come back as SKIPPED."""
        try:
            return self.scan_file(path)
        except Exception as e:  # one unreadable or malformed file must never abort the whole scan
            log.info("skipped %s: %s", path, e)
            return ScanResult(path=str(path), sha256="", size=0, file_type="Unknown", signed=None,
                              verdict=Verdict.SKIPPED, caught_by=[],
                              layers=[LayerResult(layer="hash", skipped=True, detail=str(e))],
                              reason="Could not read file", error=str(e)), None


def _starts_like_program(path: Path) -> bool:
    with open(path, "rb") as f:
        return f.read(2) == b"MZ"


# ---- file enumeration --------------------------------------------------------------------

def quick_scan_roots() -> list[Path]:
    home = Path.home()
    roots = [home / "Downloads", home / "Desktop", home / "Documents"]
    return [r for r in roots if r.exists()]


def full_scan_roots() -> list[Path]:
    if os.name == "nt":
        import ctypes
        DRIVE_FIXED = 3
        roots = []
        for letter in string.ascii_uppercase:
            root = f"{letter}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) == DRIVE_FIXED:
                roots.append(Path(root))
        return roots
    return [Path("/")]


def iter_files(paths: Iterable[str | Path], skip_dirs: set[str], cancel: threading.Event | None = None,
               skip_paths: set[str] = frozenset()):
    for p in paths:
        p = Path(p)
        if p.is_symlink():
            continue
        if p.is_file():
            yield p
            continue
        for dirpath, dirnames, filenames in os.walk(p, followlinks=False, onerror=lambda e: None):
            if cancel and cancel.is_set():
                return
            dirnames[:] = [d for d in dirnames if d not in skip_dirs
                           and os.path.join(dirpath, d) not in skip_paths
                           and not os.path.islink(os.path.join(dirpath, d))]
            for name in filenames:
                fp = Path(dirpath) / name
                if not fp.is_symlink() and fp.is_file():
                    yield fp


def scan_paths(engine: Engine, paths: Iterable[str | Path], *, kind: str = "custom",
               on_result: Callable[[ScanResult, object], None] | None = None,
               on_progress: Callable[[dict], None] | None = None,
               cancel: threading.Event | None = None, workers: int = 4,
               progress_interval: float = 0.1) -> dict:
    """Scan everything under `paths`. Returns final counts. Cancellable via `cancel`."""
    cancel = cancel or threading.Event()
    skip = SKIP_DIRS_FULL if kind == "full" else SKIP_DIRS_QUICK
    skip_paths = SKIP_PATHS_FULL if kind == "full" and os.name != "nt" else frozenset()
    files = list(iter_files(paths, skip, cancel, skip_paths))
    counts = {"scanned": 0, "total": len(files), "found": 0,
              "malicious": 0, "suspicious": 0, "clean": 0, "skipped": 0, "cancelled": False}
    last_emit = 0.0
    lock = threading.Lock()

    def emit(current: str, force: bool = False):
        nonlocal last_emit
        now = time.monotonic()
        if on_progress and (force or now - last_emit >= progress_interval):
            last_emit = now
            on_progress({"scanned": counts["scanned"], "total": counts["total"],
                         "current": current, "found": counts["found"]})

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {}
        for f in files:
            if cancel.is_set():
                break
            futures[pool.submit(_scan_unless_cancelled, engine, f, cancel)] = f
        for fut in as_completed(futures):
            res = fut.result()
            if res is None:  # cancelled before it started
                continue
            result, vec = res
            with lock:
                counts["scanned"] += 1
                counts[result.verdict.value] += 1
                if result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                    counts["found"] += 1
                if on_result:
                    on_result(result, vec)
                emit(result.path)
    counts["cancelled"] = cancel.is_set()
    emit("", force=True)
    return counts


def _scan_unless_cancelled(engine: Engine, path: Path, cancel: threading.Event):
    if cancel.is_set():
        return None
    return engine.safe_scan_file(path)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    engine = Engine()
    results = []
    counts = scan_paths(engine, argv, on_result=lambda r, v: results.append(r.to_dict()),
                        on_progress=lambda p: print(f"\r{p['scanned']}/{p['total']} scanned, {p['found']} found",
                                                    end="", file=sys.stderr))
    print(file=sys.stderr)
    print(json.dumps({"engine": engine.status(), "counts": counts, "results": results}, indent=2))
    return 1 if counts["malicious"] else 0


if __name__ == "__main__":
    sys.exit(main())
