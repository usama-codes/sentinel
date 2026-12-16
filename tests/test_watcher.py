import threading

from engine.watcher import FolderWatcher


def test_new_file_is_reported(tmp_path):
    got = []
    done = threading.Event()
    w = FolderWatcher([tmp_path], lambda paths: (got.extend(paths), done.set()), quiet_seconds=0.3)
    w.start()
    try:
        (tmp_path / "setup.part").write_text("partial")  # in-progress download: ignored
        (tmp_path / "setup.exe").write_text("x")
        assert done.wait(10)
    finally:
        w.stop()
    assert [p.rsplit("/", 1)[-1].rsplit("\\", 1)[-1] for p in got] == ["setup.exe"]
