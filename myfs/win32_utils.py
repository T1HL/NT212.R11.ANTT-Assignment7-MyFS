# -*- coding: utf-8 -*-
"""
myfs/win32_utils.py
-------------------
Tầng giao tiếp trực tiếp với Windows Win32 API qua ctypes:
  - Đọc / Khôi phục 4 thuộc tính Windows (R, H, S, A): GetFileAttributesW / SetFileAttributesW
  - Đọc / Khôi phục 3 mốc thời gian FILETIME 64-bit: GetFileTime / SetFileTime
  - Cấp phát nhanh tệp container MyFS.DRI: SetFilePointerEx + SetEndOfFile
  - Bảo vệ vùng nhớ nhạy cảm trên RAM chống swap ra pagefile: VirtualAlloc + VirtualLock
    và xóa sạch an toàn khi hủy (RtlZeroMemory + VirtualUnlock + VirtualFree)
  - Ghi nguyên tử tệp MyFS.KEY (Atomic Rename) chống hỏng dữ liệu khi mất điện
  - Phát hiện WinFsp Runtime trên máy host Windows
"""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

from .types import MYFS_ATTR_WIN_MASK

IS_WINDOWS = sys.platform == "win32"

# Chênh lệch giữa mốc Windows FILETIME (01/01/1601) và Unix Epoch (01/01/1970) tính theo đơn vị 100ns
_FILETIME_EPOCH_DIFF = 116444736000000000

if IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    # Khai báo kiểu tham số & kết quả cho các hàm Win32 API cần dùng
    _kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
    _kernel32.GetFileAttributesW.restype = wintypes.DWORD

    _kernel32.SetFileAttributesW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    _kernel32.SetFileAttributesW.restype = wintypes.BOOL

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.GetFileTime.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    _kernel32.GetFileTime.restype = wintypes.BOOL

    _kernel32.SetFileTime.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
        ctypes.POINTER(wintypes.FILETIME),
    ]
    _kernel32.SetFileTime.restype = wintypes.BOOL

    _kernel32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(wintypes.FILETIME)]
    _kernel32.GetSystemTimeAsFileTime.restype = None

    _kernel32.SetFilePointerEx.argtypes = [
        wintypes.HANDLE,
        wintypes.LARGE_INTEGER,
        ctypes.POINTER(wintypes.LARGE_INTEGER),
        wintypes.DWORD,
    ]
    _kernel32.SetFilePointerEx.restype = wintypes.BOOL

    _kernel32.SetEndOfFile.argtypes = [wintypes.HANDLE]
    _kernel32.SetEndOfFile.restype = wintypes.BOOL

    _kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _kernel32.FlushFileBuffers.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.VirtualAlloc.argtypes = [
        wintypes.LPVOID,
        ctypes.c_size_t,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _kernel32.VirtualAlloc.restype = wintypes.LPVOID

    _kernel32.VirtualLock.argtypes = [wintypes.LPVOID, ctypes.c_size_t]
    _kernel32.VirtualLock.restype = wintypes.BOOL

    _kernel32.VirtualUnlock.argtypes = [wintypes.LPVOID, ctypes.c_size_t]
    _kernel32.VirtualUnlock.restype = wintypes.BOOL

    _kernel32.VirtualFree.argtypes = [wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD]
    _kernel32.VirtualFree.restype = wintypes.BOOL

    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
    _GENERIC_READ = 0x80000000
    _GENERIC_WRITE = 0x40000000
    _FILE_WRITE_ATTRIBUTES = 0x0100
    _FILE_SHARE_READ = 0x00000001
    _FILE_SHARE_WRITE = 0x00000002
    _OPEN_EXISTING = 3
    _OPEN_ALWAYS = 4
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _FILE_BEGIN = 0
    _MEM_COMMIT = 0x1000
    _MEM_RESERVE = 0x2000
    _MEM_RELEASE = 0x8000
    _PAGE_READWRITE = 0x04


def _ft_to_int(ft: wintypes.FILETIME) -> int:
    return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def _int_to_ft(val: int) -> wintypes.FILETIME:
    return wintypes.FILETIME(val & 0xFFFFFFFF, (val >> 32) & 0xFFFFFFFF)


def current_windows_filetime() -> int:
    """Lấy thời điểm hiện tại dưới dạng Windows FILETIME 64-bit (100-ns ticks từ 1601)."""
    if IS_WINDOWS:
        ft = wintypes.FILETIME()
        _kernel32.GetSystemTimeAsFileTime(ctypes.byref(ft))
        return _ft_to_int(ft)
    now_ns = int(datetime.now(timezone.utc).timestamp() * 10_000_000)
    return now_ns + _FILETIME_EPOCH_DIFF


def filetime_to_str(ft_int: int) -> str:
    """Chuyển Windows FILETIME 64-bit sang chuỗi thời gian cục bộ YYYY-MM-DD HH:MM:SS."""
    if ft_int <= _FILETIME_EPOCH_DIFF:
        return "-"
    unix_ts = (ft_int - _FILETIME_EPOCH_DIFF) / 10_000_000.0
    dt = datetime.fromtimestamp(unix_ts)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def get_windows_attributes(path: str | Path) -> int:
    """
    Đọc 4 thuộc tính Windows (R, H, S, A) bằng GetFileAttributesW theo Mục 4.4 bước 5:
      win_attr = raw_attr & (0x01 | 0x02 | 0x04 | 0x20)
    """
    if not IS_WINDOWS:
        return 0x20  # Mặc định Archive
    raw = _kernel32.GetFileAttributesW(str(path))
    if raw == _INVALID_FILE_ATTRIBUTES:
        return 0x20
    return int(raw) & MYFS_ATTR_WIN_MASK


def set_windows_attributes(path: str | Path, attrs: int) -> bool:
    """
    Khôi phục 4 thuộc tính Windows (R, H, S, A) bằng SetFileAttributesW theo Mục 4.5 bước 5.
    Tự động lọc bỏ bit isCritical (0x80) bằng mặt nạ 0x27.
    """
    if not IS_WINDOWS:
        return True
    win_attr = int(attrs) & MYFS_ATTR_WIN_MASK
    if win_attr == 0:
        win_attr = _FILE_ATTRIBUTE_NORMAL
    return bool(_kernel32.SetFileAttributesW(str(path), win_attr))


def get_windows_file_times(path: str | Path) -> Tuple[int, int, int]:
    """Đọc chính xác 3 mốc Windows FILETIME 64-bit (created, modified, accessed) bằng GetFileTime."""
    if not IS_WINDOWS:
        st = os.stat(path)
        c = int(st.st_ctime * 10_000_000) + _FILETIME_EPOCH_DIFF
        m = int(st.st_mtime * 10_000_000) + _FILETIME_EPOCH_DIFF
        a = int(st.st_atime * 10_000_000) + _FILETIME_EPOCH_DIFF
        return c, m, a

    h = _kernel32.CreateFileW(
        str(path),
        _GENERIC_READ,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if h == _INVALID_HANDLE_VALUE:
        now = current_windows_filetime()
        return now, now, now
    try:
        ct = wintypes.FILETIME()
        at = wintypes.FILETIME()
        mt = wintypes.FILETIME()
        if not _kernel32.GetFileTime(h, ctypes.byref(ct), ctypes.byref(at), ctypes.byref(mt)):
            now = current_windows_filetime()
            return now, now, now
        return _ft_to_int(ct), _ft_to_int(mt), _ft_to_int(at)
    finally:
        _kernel32.CloseHandle(h)


def set_windows_file_times(path: str | Path, created: int, modified: int, accessed: int) -> bool:
    """Khôi phục 3 mốc thời gian (created, modified, accessed) cho tệp vừa Export bằng SetFileTime."""
    if not IS_WINDOWS:
        return True
    # Lưu ý: nếu tệp đang có thuộc tính ReadOnly (0x01), tạm gỡ trước khi SetFileTime
    old_attr = _kernel32.GetFileAttributesW(str(path))
    was_ro = (old_attr != _INVALID_FILE_ATTRIBUTES) and bool(old_attr & 0x01)
    if was_ro:
        _kernel32.SetFileAttributesW(str(path), old_attr & ~0x01)

    h = _kernel32.CreateFileW(
        str(path),
        _FILE_WRITE_ATTRIBUTES,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    ok = False
    if h != _INVALID_HANDLE_VALUE:
        try:
            ct = _int_to_ft(created) if created else None
            at = _int_to_ft(accessed) if accessed else None
            mt = _int_to_ft(modified) if modified else None
            ok = bool(
                _kernel32.SetFileTime(
                    h,
                    ctypes.byref(ct) if ct else None,
                    ctypes.byref(at) if at else None,
                    ctypes.byref(mt) if mt else None,
                )
            )
        finally:
            _kernel32.CloseHandle(h)
    if was_ro:
        _kernel32.SetFileAttributesW(str(path), old_attr)
    return ok


def preallocate_file_win32(path: str | Path, total_bytes: int) -> bool:
    """
    Cấp phát nhanh kích thước tệp MyFS.DRI bằng SetFilePointerEx + SetEndOfFile
    theo đúng yêu cầu Mục 4.1 bước 6 của MyFS.md.
    """
    if not IS_WINDOWS:
        with open(path, "r+b") as f:
            f.seek(total_bytes)
            f.truncate(total_bytes)
            f.flush()
            os.fsync(f.fileno())
        return True

    h = _kernel32.CreateFileW(
        str(path),
        _GENERIC_READ | _GENERIC_WRITE,
        0,
        None,
        _OPEN_ALWAYS,
        _FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if h == _INVALID_HANDLE_VALUE:
        return False
    try:
        li = wintypes.LARGE_INTEGER(total_bytes)
        ok = (
            bool(_kernel32.SetFilePointerEx(h, li, None, _FILE_BEGIN))
            and bool(_kernel32.SetEndOfFile(h))
            and bool(_kernel32.FlushFileBuffers(h))
        )
        return ok
    finally:
        _kernel32.CloseHandle(h)


def atomic_write_file(path: str | Path, data: bytes) -> None:
    """
    Ghi tệp theo cơ chế Atomic Rename (ghi ra tệp tạm + fsync + os.replace)
    nhằm chống hỏng MyFS.KEY khi mất điện đột ngột (Mục 4.4 bước 10).
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(target.name + ".myfs_tmp")
    with open(tmp_path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, target)


def detect_winfsp_installed() -> bool:
    """Kiểm tra xem WinFsp Runtime (winfsp-x64.dll) đã được cài trên máy host hay chưa."""
    if not IS_WINDOWS:
        return False
    default_dll = Path(r"C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll")
    if default_dll.exists():
        return True
    try:
        ctypes.WinDLL("winfsp-x64.dll")
        return True
    except OSError:
        return False


class SecureLockedBuffer:
    """
    Vùng nhớ RAM an toàn cho khóa mật mã và bảng metadata đã giải mã (Mục 4.2 bước 7).
    Sử dụng VirtualAlloc + VirtualLock để khóa trang nhớ trên RAM vật lý (tránh swap ra pagefile),
    và tự động ghi đè byte 0 + VirtualUnlock + VirtualFree khi giải phóng.
    """
    def __init__(self, initial_data: bytes | None = None):
        self._ptr: int | None = None
        self._size: int = 0
        self.locked: bool = False
        self._fallback: bytearray | None = None
        if initial_data is not None:
            self.write(initial_data)

    def write(self, data: bytes) -> None:
        """Cấp phát lại, ghi dữ liệu và khóa vùng nhớ bằng VirtualLock."""
        self.clear()
        size = len(data)
        if size == 0:
            return
        if IS_WINDOWS:
            ptr = _kernel32.VirtualAlloc(None, size, _MEM_COMMIT | _MEM_RESERVE, _PAGE_READWRITE)
            if ptr:
                self._ptr = ptr
                self._size = size
                ctypes.memmove(ptr, data, size)
                self.locked = bool(_kernel32.VirtualLock(ptr, size))
                return
        # Dự phòng nếu không chạy trên Windows
        self._fallback = bytearray(data)
        self._size = size
        self.locked = False

    def read(self) -> bytes:
        """Đọc bản sao dữ liệu từ vùng nhớ đã khóa."""
        if self._ptr is not None and self._size > 0:
            return ctypes.string_at(self._ptr, self._size)
        if self._fallback is not None:
            return bytes(self._fallback)
        return b""

    def clear(self) -> None:
        """Xóa trắng an toàn toàn bộ vùng nhớ khóa, mở khóa RAM và giải phóng."""
        if self._ptr is not None and self._size > 0:
            ctypes.memset(self._ptr, 0, self._size)
            if self.locked:
                _kernel32.VirtualUnlock(self._ptr, self._size)
                self.locked = False
            _kernel32.VirtualFree(self._ptr, 0, _MEM_RELEASE)
            self._ptr = None
            self._size = 0
        if self._fallback is not None:
            arr = (ctypes.c_char * len(self._fallback)).from_buffer(self._fallback)
            ctypes.memset(ctypes.addressof(arr), 0, len(self._fallback))
            self._fallback = None
            self._size = 0

    def __del__(self):
        try:
            self.clear()
        except Exception:
            pass
