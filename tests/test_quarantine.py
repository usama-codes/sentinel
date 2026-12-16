import datetime as dt

from engine.quarantine import Vault
from engine.store import Store


def make(tmp_path):
    store = Store(tmp_path / "app.sqlite")
    return Vault(tmp_path / "vaultbase", store), store


def test_quarantine_and_restore_roundtrip(tmp_path, eicar_file):
    vault, store = make(tmp_path)
    original = eicar_file.read_bytes()
    qid = vault.quarantine(eicar_file, "abc", "EICAR-Test-File")
    assert not eicar_file.exists()
    blob = (vault.dir / f"{qid}.bin").read_bytes()
    assert blob != original and original not in blob
    assert store.list_quarantine()[0]["id"] == qid

    restored = vault.restore(qid)
    assert restored == str(eicar_file)
    assert eicar_file.read_bytes() == original
    assert store.get_quarantine(qid)["status"] == "restored"


def test_restore_does_not_overwrite(tmp_path, eicar_file):
    vault, _ = make(tmp_path)
    qid = vault.quarantine(eicar_file, "abc", "t")
    eicar_file.write_text("new file at the same path")
    restored = vault.restore(qid)
    assert restored.endswith("eicar (restored).com")
    assert eicar_file.read_text() == "new file at the same path"


def test_delete_and_purge(tmp_path, eicar_file):
    vault, store = make(tmp_path)
    qid = vault.quarantine(eicar_file, "abc", "t")
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=31)).isoformat()
    store.conn.execute("UPDATE quarantine SET locked_at=? WHERE id=?", (old, qid))
    store.conn.commit()
    assert vault.purge_expired() == 1
    assert store.get_quarantine(qid)["status"] == "deleted"
    assert not (vault.dir / f"{qid}.bin").exists()
