import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")          # GUI tests need no screen
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))


import pytest


@pytest.fixture(autouse=True)
def fast_failures(monkeypatch):
    """Refusals normally take >= 3 s (see core/file_operations.FAIL_FLOOR). Not in tests."""
    from encryptx.core import file_operations as ops
    monkeypatch.setattr(ops, "FAIL_FLOOR", 0.0)
