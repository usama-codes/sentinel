import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.config import load_config  # noqa: E402
from engine.eicar import eicar_bytes  # noqa: E402


@pytest.fixture
def cfg():
    """Fresh per test: some tests point paths at tmp dirs."""
    return load_config()


@pytest.fixture
def eicar_file(tmp_path):
    p = tmp_path / "eicar.com"
    p.write_bytes(eicar_bytes())
    return p


def benign_pe() -> Path | None:
    """notepad.exe on Windows, or any PE pointed to by SENTINEL_TEST_PE."""
    for c in (os.environ.get("SENTINEL_TEST_PE"), r"C:\Windows\System32\notepad.exe"):
        if c and Path(c).is_file():
            return Path(c)
    return None
