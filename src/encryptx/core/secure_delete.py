"""
core/secure_delete.py - "TrueDestroy": overwrite a file's data BEFORE deleting it.

    remove(path, mode)     mode: "off" | "delete" | "destroy" | "destroy3"

    delete     the normal operating-system delete (data stays on disk until reused)
    destroy    1 pass of random bytes over the whole file, then delete
    destroy3   random, random, zeros

What it does for every file:  overwrite in place -> flush + fsync -> truncate to 0
-> rename to a random name (hides the old name) -> delete. Folders are done from the
inside out and the folders themselves are renamed and removed too.

What it CANNOT do (be honest with the user):
  * SSD / NVMe: wear levelling may keep old copies of the data in other cells.
    Only full-disk encryption + destroying the key, or the drive's Secure Erase, is certain.
  * Copies elsewhere: Shadow Copies / File History / OneDrive / backups / the $MFT of tiny files.
  * Compressed, sparse or EFS files may not be rewritten in place.
"""

import os
import secrets
import stat
from typing import Optional

from ..platform.drive_info import is_ssd

MODES = ("off", "delete", "destroy", "destroy3")
BLOCK = 1 << 20


def _passes(mode: str) -> int:
    return {"destroy": 1, "destroy3": 3}[mode]


def overwrite_file(path: str, passes: int = 1, cancel=None) -> None:
    """Replace the content of the file with random bytes (last pass of 3: zeros)."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)                 # read-only files too
    size = os.path.getsize(path)
    with open(path, "r+b", buffering=0) as f:
        for number in range(passes):
            zeros = passes > 1 and number == passes - 1
            f.seek(0)
            left = size
            while left > 0:
                if cancel is not None and cancel.is_set():
                    raise InterruptedError("Cancelled")
                n = min(BLOCK, left)
                f.write(bytes(n) if zeros else os.urandom(n))
                left -= n
            f.flush()
            os.fsync(f.fileno())
        f.truncate(0)
        os.fsync(f.fileno())


def _random_name(path: str) -> str:
    return os.path.join(os.path.dirname(path), secrets.token_hex(8))


def destroy_file(path: str, passes: int = 1, cancel=None) -> None:
    if os.path.islink(path):                                     # never follow links
        os.unlink(path)
        return
    overwrite_file(path, passes, cancel)
    hidden = _random_name(path)
    os.replace(path, hidden)
    os.remove(hidden)


def destroy_path(path: str, passes: int = 1, cancel=None) -> None:
    if os.path.isdir(path) and not os.path.islink(path):
        for folder, dirs, files in os.walk(path, topdown=False):
            for name in files:
                destroy_file(os.path.join(folder, name), passes, cancel)
            for name in dirs:
                full = os.path.join(folder, name)
                if os.path.islink(full):
                    os.unlink(full)
        # walk() visited the sub-folders first: now remove every (empty) folder
        for folder, _dirs, _files in os.walk(path, topdown=False):
            hidden = _random_name(folder) if folder != path else folder
            if folder != path:
                os.replace(folder, hidden)
            os.rmdir(hidden)
    elif os.path.exists(path) or os.path.islink(path):
        destroy_file(path, passes, cancel)


def remove(path: str, mode: str = "delete", cancel=None) -> str:
    """Remove a file/folder the chosen way. Returns a short note for the user ('' = none)."""
    if mode == "off":
        return ""
    if mode == "delete":
        import shutil
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.lexists(path):
            os.remove(path)
        return ""
    ssd = is_ssd(path)
    destroy_path(path, _passes(mode), cancel)
    return " (SSD: overwriting is not guaranteed)" if ssd else ""
