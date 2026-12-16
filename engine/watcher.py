"""Stretch goal: real-time folder watching with watchdog (spec §1 scope tiers).

This is not kernel-level interception: a file is scanned shortly after it lands, not before
it can run. New and modified files are batched over a short quiet period, because downloads
arrive as many partial writes.
"""
from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

log = logging.getLogger(__name__)

# Browsers' in-progress download names: wait for the final rename instead.
PARTIAL_SUFFIXES = {".crdownload", ".part", ".partial", ".tmp", ".download"}


class _Handler(FileSystemEventHandler):
    def __init__(self, watcher: "FolderWatcher"):
        self.w = watcher

    def on_created(self, event):
        if not event.is_directory:
            self.w.touch(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.w.touch(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.w.touch(event.dest_path)


class FolderWatcher:
    def __init__(self, folders: list[Path], on_files: Callable[[list[str]], None], quiet_seconds: float = 2.0):
        self.folders = [Path(f) for f in folders if Path(f).exists()]
        self.on_files = on_files
        self.quiet = quiet_seconds
        self._pending: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._observer: Observer | None = None
        self._thread: threading.Thread | None = None
        self.files_seen = 0

    @property
    def running(self) -> bool:
        return self._observer is not None and self._observer.is_alive()

    def status(self) -> dict:
        return {"running": self.running, "folders": [str(f) for f in self.folders], "files_seen": self.files_seen}

    def touch(self, path: str) -> None:
        if Path(path).suffix.lower() in PARTIAL_SUFFIXES:
            return
        with self._lock:
            self._pending[path] = time.monotonic()

    def _flush_loop(self) -> None:
        while not self._stop.wait(0.5):
            now = time.monotonic()
            with self._lock:
                ready = [p for p, t in self._pending.items() if now - t >= self.quiet]
                for p in ready:
                    del self._pending[p]
            ready = [p for p in ready if Path(p).is_file()]
            if ready:
                self.files_seen += len(ready)
                try:
                    self.on_files(ready)
                except Exception:
                    log.exception("watcher callback failed")

    def start(self) -> None:
        self._observer = Observer()
        handler = _Handler(self)
        for folder in self.folders:
            self._observer.schedule(handler, str(folder), recursive=False)
        self._observer.start()
        self._stop.clear()
        self._thread = threading.Thread(target=self._flush_loop, name="watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=2)
            self._observer = None
