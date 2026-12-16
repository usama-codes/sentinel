# PyInstaller build for Sentinel (one-folder; spec §4 packaging).
#   pip install pyinstaller && pyinstaller sentinel.spec
# Output: dist/Sentinel/Sentinel.exe. Bundled: ui/, rules/, config.toml (defaults).
# NOT bundled (put next to Sentinel.exe): data/ with models + hash DB (run scripts/setup_models.py and
# scripts/build_hashdb.py from source, then copy data/), and .env with an API key if you want the AI analyst.
from PyInstaller.utils.hooks import collect_all, collect_submodules

datas = [("ui", "ui"), ("rules", "rules"), ("config.toml", ".")]
binaries, hiddenimports = [], []
for pkg in ("thrember", "lightgbm", "yara", "signify", "mscerts", "webview"):
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hiddenimports += h
    except Exception:
        pass
hiddenimports += collect_submodules("engine") + collect_submodules("api")
hiddenimports += ["anthropic", "openai", "google.genai", "watchdog.observers"]

a = Analysis(["app.py"], pathex=["."], binaries=binaries, datas=datas, hiddenimports=hiddenimports,
             excludes=["matplotlib", "pytest", "IPython", "tkinter"], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Sentinel", console=False,
          icon=None, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="Sentinel")
