"""Encrypted quarantine vault (spec §5.6).

Encryption here neutralizes the file (it can't run and other scanners won't match it);
it is not about secrecy — the key sits next to the vault.
"""
from __future__ import annotations

import datetime as dt
import os
import uuid
from pathlib import Path

from cryptography.fernet import Fernet

from .store import Store


class Vault:
    def __init__(self, base_dir: str | Path, store: Store, auto_delete_days: int = 30):
        self.base = Path(base_dir)
        self.dir = self.base / "vault"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.store = store
        self.auto_delete_days = auto_delete_days
        key_path = self.base / "vault.key"
        if not key_path.exists():
            key_path.write_bytes(Fernet.generate_key())
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass
        self.fernet = Fernet(key_path.read_bytes())

    def _blob(self, qid: str) -> Path:
        return self.dir / f"{qid}.bin"

    def quarantine(self, path: str | Path, sha256: str, threat: str) -> str:
        path = Path(path)
        data = path.read_bytes()
        qid = uuid.uuid4().hex
        blob = self._blob(qid)
        with open(blob, "wb") as f:
            f.write(self.fernet.encrypt(data))
            f.flush()
            os.fsync(f.fileno())
        os.remove(path)  # only after the encrypted copy is safely on disk
        self.store.add_quarantine(qid, str(path), sha256, len(data), threat)
        return qid

    def restore(self, qid: str) -> str:
        row = self.store.get_quarantine(qid)
        if not row or row["status"] != "locked":
            raise ValueError("Item is not in quarantine")
        target = Path(row["original_path"])
        if target.exists():
            target = target.with_name(f"{target.stem} (restored){target.suffix}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(self.fernet.decrypt(self._blob(qid).read_bytes()))
        self._blob(qid).unlink(missing_ok=True)
        self.store.set_quarantine_status(qid, "restored")
        return str(target)

    def delete(self, qid: str) -> None:
        self._blob(qid).unlink(missing_ok=True)
        self.store.set_quarantine_status(qid, "deleted")

    def empty(self) -> int:
        items = self.store.list_quarantine("locked")
        for item in items:
            self.delete(item["id"])
        return len(items)

    def purge_expired(self) -> int:
        """Auto-delete items older than auto_delete_days. Run at startup."""
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=self.auto_delete_days)
        n = 0
        for item in self.store.list_quarantine("locked"):
            if dt.datetime.fromisoformat(item["locked_at"]) < cutoff:
                self.delete(item["id"])
                n += 1
        return n
