"""TrueDestroy really overwrites the data before deleting."""
import os
import threading

import pytest

from encryptx.core import secure_delete as sd

MARK = b"TOP-SECRET-MARKER-"


@pytest.mark.skipif(not hasattr(os, "pread"), reason="needs os.pread (Linux/macOS)")
@pytest.mark.parametrize("mode,passes", [("destroy", 1), ("destroy3", 3)])
def test_content_is_overwritten_in_place(tmp_path, monkeypatch, mode, passes):
    path = tmp_path / "secret.bin"
    data = MARK * 40000
    path.write_bytes(data)
    snapshots = []
    real_fsync = os.fsync

    def spy(fd):                                  # called after every pass, before the truncate
        snapshots.append(os.pread(fd, len(data), 0))
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy)
    sd.remove(str(path), mode)
    monkeypatch.undo()
    assert not path.exists() and os.listdir(tmp_path) == []
    first = snapshots[0]
    assert len(first) == len(data) and MARK not in first         # same size, content replaced
    assert sum(a == b for a, b in zip(first, data)) < len(data) * 0.01
    if passes == 3:
        assert snapshots[2] == bytes(len(data))                   # the last pass is zeros


def test_folders_read_only_files_and_modes(tmp_path):
    tree = tmp_path / "Proj"
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "x.txt").write_text("x")
    (tree / "a" / "b" / "y.txt").write_text("y")
    ro = tree / "a" / "ro.txt"
    ro.write_text("ro")
    os.chmod(ro, 0o444)
    sd.remove(str(tree), "destroy")
    assert not tree.exists()

    keep = tmp_path / "keep.txt"
    keep.write_text("k")
    assert sd.remove(str(keep), "off") == "" and keep.exists()
    sd.remove(str(keep), "delete")
    assert not keep.exists()


def test_links_are_not_followed(tmp_path):
    if not hasattr(os, "symlink"):
        pytest.skip("no symlinks")
    target = tmp_path / "target.txt"
    target.write_text("must survive")
    link = tmp_path / "link.txt"
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("symlinks not allowed")
    sd.remove(str(link), "destroy")
    assert not link.exists() and target.read_text() == "must survive"


def test_cancel_stops_before_destroying(tmp_path):
    path = tmp_path / "big.bin"
    path.write_bytes(os.urandom(3_000_000))
    stop = threading.Event()
    stop.set()
    with pytest.raises(InterruptedError):
        sd.overwrite_file(str(path), 1, stop)
    assert path.exists()
