"""Python <-> UI bridge (spec §6). Every public method returns JSON-serializable data.

pywebview runs js_api calls off the UI thread; long scans still get their own thread and
push progress back with window.evaluate_js().
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

from engine.analyst import Analyst, make_provider
from engine.config import Config, load_config
from engine.models import Verdict
from engine.quarantine import Vault
from engine.scanner import Engine, full_scan_roots, quick_scan_roots, scan_paths
from engine.store import Store

log = logging.getLogger(__name__)


class Api:
    def __init__(self, cfg: Config | None = None):
        self._cfg = cfg or load_config()
        self._store = Store(self._cfg.app_db)
        self._engine = Engine(self._cfg)
        self._engine.is_allowed = self._store.is_allowed
        self._vault = Vault(self._cfg.vault_dir, self._store,
                            self._cfg.section("quarantine").get("auto_delete_days", 30))
        self._vault.purge_expired()
        an = self._cfg.section("analyst")
        self._analyst = Analyst(make_provider(an), {"t_high": self._cfg.t_high, "t_low": self._cfg.t_low},
                                an.get("max_strings", 30), an.get("max_string_len", 80),
                                an.get("send_file_text", False))
        self._analyst_running: set[int] = set()
        self._window = None
        self._scans: dict[int, threading.Event] = {}
        self._maximized = False
        self._watcher = None

    # attribute names starting with _ are not exposed to JS
    def _attach(self, window) -> None:
        self._window = window
        window.events.loaded += self._on_loaded

    def _on_loaded(self) -> None:
        """Whole-window drag-and-drop. Full paths are only exposed to a Python-side DOM handler."""
        from webview.dom import DOMEventHandler

        def on_drop(e):
            files = e.get("dataTransfer", {}).get("files", [])
            paths = [f.get("pywebviewFullPath") for f in files if f.get("pywebviewFullPath")]
            if paths:
                self._emit("onScanStarted", {"scan_id": self.scan_files(paths)})

        self._window.dom.document.events.drop += DOMEventHandler(on_drop, True, True)

    def _emit(self, fn: str, payload) -> None:
        if self._window is not None:
            self._window.evaluate_js(f"window.{fn} && window.{fn}({json.dumps(payload)})")

    # ---- dashboard ---------------------------------------------------------------------
    def get_dashboard(self) -> dict:
        th = self._cfg.section("thresholds")
        status = self._engine.status()
        last = self._store.last_scan()
        return {
            "protected": status["ml_status"] == "ready" and status["rule_count"] > 0,
            "last_scan": last,
            "week": self._store.scans_per_day(7),
            "verdicts": self._store.verdict_breakdown(30),
            "detection": {"tpr_at_1fpr": th.get("detection_tpr_at_1fpr", 0.0),
                          "false_alarm_rate": th.get("false_alarm_rate", 0.01),
                          "calibrated": bool(th.get("calibrated"))},
            "layers": {"hash_count": status["hash_count"], "rule_count": status["rule_count"],
                       "model": status["model"], "ml_status": status["ml_status"],
                       "ai_connected": self._analyst.available,
                       "ai_provider": self._analyst.provider.name if self._analyst.available else None},
        }

    # ---- scanning ----------------------------------------------------------------------
    def start_scan(self, kind: str, path: str | None = None) -> int:
        if kind == "quick":
            roots = quick_scan_roots()
        elif kind == "full":
            roots = full_scan_roots()
        elif path:
            roots = [Path(path)]
        else:
            raise ValueError("custom scan needs a path")
        return self._run_scan(kind, roots)

    def scan_files(self, paths: list[str]) -> int:
        return self._run_scan("files", [Path(p) for p in paths])

    def cancel_scan(self, scan_id: int) -> bool:
        ev = self._scans.get(scan_id)
        if ev:
            ev.set()
        return bool(ev)

    def _run_scan(self, kind: str, roots: list[Path]) -> int:
        scan_id = self._store.start_scan(kind)
        cancel = threading.Event()
        self._scans[scan_id] = cancel
        sc = self._cfg.section("scan")

        def work():
            try:
                counts = scan_paths(
                    self._engine, roots, kind=kind, cancel=cancel,
                    workers=sc.get("workers", 4),
                    progress_interval=sc.get("progress_interval_ms", 100) / 1000,
                    on_result=lambda r, v: self._store.add_result(scan_id, r),
                    on_progress=lambda p: self._emit("onScanProgress", {"scan_id": scan_id, **p}))
                status = "cancelled" if counts["cancelled"] else "done"
                self._store.finish_scan(scan_id, counts, status)
                self._emit("onScanDone", {"scan_id": scan_id, "status": status, **counts})
            except Exception as e:  # never leave the UI hanging
                log.exception("scan %s failed", scan_id)
                self._store.finish_scan(scan_id, {}, "error")
                self._emit("onScanError", {"scan_id": scan_id, "message": str(e)})
            finally:
                self._scans.pop(scan_id, None)

        threading.Thread(target=work, name=f"scan-{scan_id}", daemon=True).start()
        return scan_id

    def get_scan(self, scan_id: int, filter: str = "needs_action") -> dict:
        scan = self._store.get_scan(scan_id)
        if not scan:
            return {"error": "Scan not found"}
        rows = self._store.get_results(scan_id)
        wanted = {"needs_action": {Verdict.MALICIOUS.value, Verdict.SUSPICIOUS.value},
                  "clean": {Verdict.CLEAN.value}}.get(filter)
        out = []
        for r in rows:
            if wanted is not None and r["verdict"] not in wanted:
                continue
            full = json.loads(r["result_json"])
            ml = next((l for l in full.get("layers", []) if l["layer"] == "ml"), None)
            # a hash match outranks "Mark as safe", same as at scan time
            allowed = ("Hash" not in r["caught_by"] and bool(r["sha256"]) and self._store.is_allowed(r["sha256"]))
            out.append({"id": r["id"], "allowed": allowed, "path": r["path"], "name": Path(r["path"]).name,
                        "ml_note": ml["detail"] if ml and ml.get("skipped") else None,
                        "verdict": r["verdict"], "caught_by": r["caught_by"], "ml_score": r["ml_score"],
                        "family": r["family"], "size": r["size"], "file_type": full.get("file_type"),
                        "quarantined": bool(r["sha256"] and self._store.locked_for(r["path"], r["sha256"]))})
        order = {"malicious": 0, "suspicious": 1, "skipped": 2, "clean": 3}
        out.sort(key=lambda x: order.get(x["verdict"], 9))
        return {"scan": scan, "rows": out}

    # ---- threat detail -----------------------------------------------------------------
    def get_result(self, result_id: int) -> dict:
        row = self._store.get_result(result_id)
        if not row:
            return {"error": "Result not found"}
        r = json.loads(row["result_json"])
        if row["explain_json"]:
            r["signals"] = json.loads(row["explain_json"])
        analyst = json.loads(row["analyst_json"]) if row["analyst_json"] else None
        flagged = r["verdict"] in (Verdict.MALICIOUS.value, Verdict.SUSPICIOUS.value)
        state = "off"
        if self._analyst.available and flagged:
            if analyst is not None:
                state = "error" if "error" in analyst else "ready"
            else:
                state = "loading"
                self._start_analyst(result_id, r)
        q = self._store.locked_for(r["path"], r["sha256"]) if r["sha256"] else None
        return {
            "id": result_id, "scan_id": row["scan_id"], "result": r,
            "analyst": analyst if state in ("ready", "error") else None, "analyst_state": state,
            "thresholds": {"t_high": self._cfg.t_high, "t_low": self._cfg.t_low},
            "quarantined": q["id"] if q else None,
            "exists": Path(r["path"]).exists(),
            "allowed": self._store.is_allowed(r["sha256"]) if r["sha256"] else False,
        }

    def _start_analyst(self, result_id: int, result: dict) -> None:
        if result_id in self._analyst_running:
            return
        self._analyst_running.add(result_id)

        def work():
            try:
                report = self._analyst.analyze(result)
                if report is not None and "error" not in report:  # failures retry on the next visit
                    self._store.update_result_json(result_id, "analyst_json", report)
                self._emit("onAnalystReady", {"result_id": result_id, "analyst": report})
            finally:
                self._analyst_running.discard(result_id)

        threading.Thread(target=work, name=f"analyst-{result_id}", daemon=True).start()

    def mark_safe(self, result_id: int) -> bool:
        row = self._store.get_result(result_id)
        if not row or not row["sha256"]:
            return False
        self._store.allow(row["sha256"], row["path"])
        return True

    # ---- quarantine --------------------------------------------------------------------
    def quarantine(self, result_ids: list[int]) -> dict:
        done, failed = [], []
        for rid in result_ids:
            row = self._store.get_result(int(rid))
            if not row:
                continue
            if self._store.locked_for(row["path"], row["sha256"]):
                done.append(rid)
                continue
            try:
                threat = row["family"] or (row["caught_by"] and f"{row['verdict'].title()} ({row['caught_by']})") \
                    or row["verdict"].title()
                self._vault.quarantine(row["path"], row["sha256"], threat)
                done.append(rid)
            except OSError as e:
                log.warning("quarantine failed for %s: %s", row["path"], e)
                failed.append({"id": rid, "name": Path(row["path"]).name, "error": e.strerror or str(e)})
        return {"done": done, "failed": failed}

    def list_quarantine(self) -> dict:
        items = self._store.list_quarantine("locked")
        for it in items:
            it["name"] = Path(it["original_path"]).name
            it["folder"] = str(Path(it["original_path"]).parent)
        return {"items": items, "total_size": sum(i["size"] or 0 for i in items),
                "auto_delete_days": self._vault.auto_delete_days}

    def restore(self, qid: str) -> dict:
        try:
            return {"path": self._vault.restore(qid)}
        except (OSError, ValueError) as e:
            return {"error": str(e)}

    def delete(self, qid: str) -> bool:
        self._vault.delete(qid)
        return True

    def empty_quarantine(self) -> int:
        return self._vault.empty()

    # ---- history & reports -------------------------------------------------------------
    def get_history(self) -> list[dict]:
        return self._store.list_scans(200)

    def export_report(self, scan_id: int) -> dict:
        import webview
        from engine.report import write_report
        scan = self._store.get_scan(scan_id)
        if not scan:
            return {"error": "Scan not found"}
        res = self._window.create_file_dialog(webview.FileDialog.SAVE, save_filename=f"sentinel-scan-{scan_id}.html",
                                              file_types=("HTML report (*.html)",))
        if not res:
            return {"cancelled": True}
        target = Path(res if isinstance(res, str) else res[0])
        rows = [json.loads(r["result_json"]) for r in self._store.get_results(scan_id)]
        html_path, json_path = write_report(target, scan, rows, self._engine.status())
        return {"html": str(html_path), "json": str(json_path)}

    # ---- settings & watcher ------------------------------------------------------------
    def get_settings(self) -> dict:
        an = self._cfg.section("analyst")
        return {
            "engine": self._engine.status(),
            "analyst": {"provider": an.get("provider"), "model": an.get(f"{an.get('provider')}_model"),
                        "connected": self._analyst.available, "send_file_text": self._analyst.send_file_text},
            "paths": {"data": str(self._cfg.data_dir), "vault": str(self._vault.dir),
                      "rules": str(self._cfg.rules_dir)},
            "quarantine_days": self._vault.auto_delete_days,
            "watcher": self._watcher.status() if self._watcher else {"running": False, "folders": []},
        }

    def set_watcher(self, enabled: bool) -> dict:
        from engine.watcher import FolderWatcher
        if enabled and not (self._watcher and self._watcher.running):
            self._watcher = FolderWatcher([r for r in quick_scan_roots() if r.name in ("Downloads", "Desktop")],
                                         self._on_watched_files)
            self._watcher.start()
        elif not enabled and self._watcher:
            self._watcher.stop()
        return self._watcher.status() if self._watcher else {"running": False, "folders": []}

    def _on_watched_files(self, paths: list[str]) -> None:
        scan_id = self._run_scan("watch", [Path(p) for p in paths])
        self._emit("onWatcherScan", {"scan_id": scan_id, "count": len(paths)})

    # ---- native dialogs ----------------------------------------------------------------
    def pick_files(self) -> list[str]:
        import webview
        res = self._window.create_file_dialog(webview.FileDialog.OPEN, allow_multiple=True)
        return list(res or [])

    def pick_folder(self) -> str | None:
        import webview
        res = self._window.create_file_dialog(webview.FileDialog.FOLDER)
        return res[0] if res else None

    # ---- window chrome -----------------------------------------------------------------
    def win_minimize(self) -> None:
        self._window.minimize()

    def win_toggle_maximize(self) -> bool:
        form = getattr(self._window, "native", None)
        if hasattr(form, "MaximizedBounds"):  # Windows (WinForms)
            return self._toggle_winforms(form)
        if self._maximized:
            self._window.restore()
        else:
            self._window.maximize()
        self._maximized = not self._maximized
        return self._maximized

    @staticmethod
    def _toggle_winforms(form) -> bool:
        """A frameless form maximizes over the taskbar unless bounded to the monitor's work area.
        The state is read from the form, so it stays right after Win+Up or a restore from the taskbar."""
        from System import Boolean, Func
        from System.Drawing import Rectangle
        from System.Windows.Forms import FormWindowState, Screen

        def toggle():
            if form.WindowState == FormWindowState.Maximized:
                form.WindowState = FormWindowState.Normal
                return False
            screen = Screen.FromHandle(form.Handle)
            area, bounds = screen.WorkingArea, screen.Bounds
            form.MaximizedBounds = Rectangle(area.X - bounds.X, area.Y - bounds.Y, area.Width, area.Height)
            form.WindowState = FormWindowState.Maximized
            return True

        return bool(form.Invoke(Func[Boolean](toggle)))

    def win_close(self) -> None:
        for ev in self._scans.values():
            ev.set()
        if self._watcher:
            self._watcher.stop()
        self._window.destroy()
