"""
platform/drive_info.py - is a file on an SSD?  (Windows)

Overwriting a file does not reliably erase it on an SSD (wear levelling keeps old
copies in other cells), so TrueDestroy warns when the drive is an SSD.
"""

import os
from typing import Optional


def is_ssd(path: str) -> Optional[bool]:
    """True = SSD / NVMe, False = spinning disk, None = unknown (not Windows, error)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class StorageQuery(ctypes.Structure):
            _fields_ = [("PropertyId", wintypes.DWORD), ("QueryType", wintypes.DWORD),
                        ("Extra", ctypes.c_ubyte * 1)]

        class SeekPenalty(ctypes.Structure):
            _fields_ = [("Version", wintypes.DWORD), ("Size", wintypes.DWORD),
                        ("IncursSeekPenalty", ctypes.c_ubyte)]

        drive = os.path.splitdrive(os.path.abspath(path))[0]            # "C:"
        if not drive:
            return None
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateFileW.restype = wintypes.HANDLE
        handle = kernel32.CreateFileW(f"\\\\.\\{drive}", 0, 3, None, 3, 0, None)   # query only
        if handle in (None, wintypes.HANDLE(-1).value, -1):
            return None
        try:
            query = StorageQuery(7, 0)               # StorageDeviceSeekPenaltyProperty, standard query
            result = SeekPenalty()
            returned = wintypes.DWORD()
            ok = kernel32.DeviceIoControl(handle, 0x002D1400, ctypes.byref(query),
                                          ctypes.sizeof(query), ctypes.byref(result),
                                          ctypes.sizeof(result), ctypes.byref(returned), None)
            return (not result.IncursSeekPenalty) if ok else None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None
