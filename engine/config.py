"""Config loading: config.toml (no secrets) + .env / environment (API keys)."""
from __future__ import annotations

import os
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

# ROOT holds read-only resources (ui/, rules/, default config.toml). In a PyInstaller build that is the
# unpacked bundle; APP_DIR is then the folder holding Sentinel.exe, where user data lives (data/, .env, and an
# optional config.toml override). From source both are the repo root.
ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else ROOT
READONLY_KEYS = {"rules_dir"}


def _load_dotenv(path: Path) -> None:
    """Minimal .env reader: KEY=VALUE lines; real environment variables win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def default_vault_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "Sentinel"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Sentinel"
    return Path.home() / ".local" / "share" / "Sentinel"


@dataclass
class Config:
    raw: dict
    root: Path
    app_dir: Path | None = None

    def path(self, key: str) -> Path:
        p = Path(self.raw["paths"][key])
        if p.is_absolute():
            return p
        base = self.root if key in READONLY_KEYS or self.app_dir is None else self.app_dir
        return base / p

    @property
    def data_dir(self) -> Path:
        return self.path("data_dir")

    @property
    def models_dir(self) -> Path:
        return self.path("models_dir")

    @property
    def hash_db(self) -> Path:
        return self.path("hash_db")

    @property
    def app_db(self) -> Path:
        return self.path("app_db")

    @property
    def rules_dir(self) -> Path:
        return self.path("rules_dir")

    @property
    def vault_dir(self) -> Path:
        v = self.raw["paths"].get("vault_dir") or ""
        return Path(v) if v else default_vault_dir()

    @property
    def t_high(self) -> float:
        return float(self.raw["thresholds"]["t_high"])

    @property
    def t_low(self) -> float:
        return float(self.raw["thresholds"]["t_low"])

    def section(self, name: str) -> dict:
        return self.raw.get(name, {})


def load_config(path: Path | None = None) -> Config:
    if path is None:
        path = APP_DIR / "config.toml" if (APP_DIR / "config.toml").exists() else ROOT / "config.toml"
    _load_dotenv(APP_DIR / ".env")
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    return Config(raw=raw, root=ROOT, app_dir=APP_DIR)
