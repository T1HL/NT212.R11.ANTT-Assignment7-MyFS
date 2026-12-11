# -*- coding: utf-8 -*-
"""
Gói mã nguồn MyFS - Hệ thống Tập tin Bảo mật (Phiên bản 1.0).

Hiện thực đầy đủ bản thiết kế kiến trúc trong MyFS.md bằng Python 3:
  - Lưu trữ Split Dual-Disk (MyFS.DRI + MyFS.KEY) & Standalone (Embedded KEY)
  - Mật mã hóa phong bì: PBKDF2-HMAC-SHA256 (600,000 vòng) + HKDF-SHA256 + AES-256-CTR + Encrypt-then-MAC
  - Bảng FAT hỗ trợ xóa mềm (Bit 31) và cơ chế thu hồi lười FIFO (Lazy Reclamation)
  - Tích hợp Win32 API (thuộc tính R/H/S/A, 3 mốc FILETIME, VirtualLock, SetEndOfFile)
"""

__version__ = "1.0.0"

from .types import (
    EntryStatus,
    KeyMode,
    MyFSError,
    MyFSStatus,
    VolumeMode,
)
from .volume import MyFSVolume

__all__ = [
    "__version__",
    "EntryStatus",
    "KeyMode",
    "MyFSError",
    "MyFSStatus",
    "MyFSVolume",
    "VolumeMode",
]
