"""Sentinel desktop entry point: a frameless pywebview window over ui/index.html (spec §10.5)."""
from __future__ import annotations

import logging
import sys

from engine.config import ROOT


def main() -> None:
    if len(sys.argv) > 2 and sys.argv[1] == "--scan":  # headless: Sentinel.exe --scan <file-or-folder> ...
        from engine.scanner import main as cli
        sys.exit(cli(sys.argv[2:]))
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    import webview

    from api.bridge import Api
    api = Api()
    window = webview.create_window(
        "Sentinel",
        url=str(ROOT / "ui" / "index.html"),
        js_api=api,
        width=1280, height=860, min_size=(1100, 720),
        frameless=True, easy_drag=False,
        background_color="#FFFFFF",
    )
    api._attach(window)
    webview.start(debug="--debug" in sys.argv)


if __name__ == "__main__":
    main()
