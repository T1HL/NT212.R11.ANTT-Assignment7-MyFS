# -*- coding: utf-8 -*-
r"""
myfs/winfsp_bridge.py
---------------------
Lớp cầu nối ổ đĩa ảo Windows (Virtual Volume Bridge - Mục 5.1 trong MyFS.md).

Ánh xạ các IRP/Callback của Windows Explorer qua WinFsp sang MyFS Core Engine:
  - GetVolumeInfo : Trả về nhãn "MyFS", tổng dung lượng và dung lượng trống (free + soft_deleted)
  - ReadDirectory : Chỉ trả về danh sách tập tin ACTIVE ở gốc M:\ (chặn tạo thư mục con)
  - Create / Write: Chặn quá 127 file hoặc > 1000 MiB; tự gán isCritical nếu <= 100 MiB
  - Read          : Giải mã trực tiếp theo offset (AES-256-CTR); kiểm tra SessionUnlockCache
                    trong RAM đối với tập tin key_mode == CUSTOM_PASSWORD
  - SetBasicInfo  : Cho phép cập nhật R/H/S/A cho file thường; từ chối qua Explorer nếu isCritical
  - Cleanup(Del)  : Gọi SoftDelete mặc định khi nhấn Delete trên Windows Explorer
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .crypto import aes256_ctr_crypt, derive_file_subkeys
from .types import (
    EntryStatus,
    KeyMode,
    MYFS_ATTR_WIN_MASK,
    MyFSError,
    MyFSStatus,
)
from .volume import MyFSVolume
from .win32_utils import detect_winfsp_installed


@dataclass
class VolumeInfoSnapshot:
    """Thông tin ổ đĩa trả về cho callback GetVolumeInfo của WinFsp."""
    volume_label: str
    total_bytes: int
    free_bytes: int
    cluster_size: int
    max_files: int
    active_files: int


class MyFSWinFspBridge:
    """
    Bộ ánh xạ tầng hệ thống tập tin giữa WinFsp và MyFSVolume.
    Quản lý Session Unlock Cache trên RAM cho các tập tin có mật khẩu riêng (key_mode == 2).
    """

    def __init__(self, volume: MyFSVolume) -> None:
        self.volume = volume
        # Session Unlock Cache: ánh xạ file_id -> FEK (32 bytes) chỉ tồn tại trong RAM phiên chạy
        self._session_unlock_cache: Dict[int, bytes] = {}

    @staticmethod
    def is_winfsp_available() -> bool:
        """Kiểm tra WinFsp Runtime đã được cài đặt trên máy Windows hay chưa."""
        return detect_winfsp_installed()

    def unlock_file_for_session(self, identifier: int | str, file_password: str) -> int:
        """Mở khóa tập tin CustomPass vào Session Unlock Cache trong RAM để Explorer đọc được."""
        entry = self.volume._find_entry(identifier, (EntryStatus.ACTIVE,))
        fek = self.volume.verify_file_access(entry, file_password)
        if fek is not None:
            self._session_unlock_cache[entry.file_id] = fek
        return entry.file_id

    def lock_all_session_files(self) -> None:
        """Xóa toàn bộ FEK khỏi Session Unlock Cache."""
        self._session_unlock_cache.clear()

    def get_volume_info(self) -> VolumeInfoSnapshot:
        """Callback GetVolumeInfo: dung lượng trống = (free_clusters + soft_deleted_clusters) * 64 KiB."""
        self.volume._require_mounted()
        assert self.volume.vol_header is not None
        cs = self.volume.vol_header.cluster_size
        total_bytes = self.volume.vol_header.total_clusters * cs
        reclaimable = sum(
            1 for v in self.volume.fat[1:] if v == 0 or (v & 0x80000000) != 0
        )
        active_files = sum(1 for e in self.volume.entries if e.status == EntryStatus.ACTIVE)
        return VolumeInfoSnapshot(
            volume_label="MyFS",
            total_bytes=total_bytes,
            free_bytes=reclaimable * cs,
            cluster_size=cs,
            max_files=self.volume.vol_header.max_files,
            active_files=active_files,
        )

    def read_directory(self) -> List[str]:
        """Callback ReadDirectory: chỉ trả về danh sách tập tin ACTIVE ở thư mục gốc."""
        return [it.filename for it in self.volume.list_files(show_deleted=False)]

    def create_directory(self, _name: str) -> None:
        """Từ chối tạo thư mục con vì MyFS là hệ thống tập tin phẳng (flat namespace)."""
        raise PermissionError("STATUS_ACCESS_DENIED: MyFS không hỗ trợ tạo thư mục con.")

    def read_range(self, filename: str, offset: int, length: int) -> bytes:
        """
        Callback Read: đọc ngẫu nhiên tại bất kỳ offset nào nhờ AES-256-CTR.
        Nếu key_mode == 2 và file chưa được mở khóa trong Session Unlock Cache -> từ chối truy cập.
        """
        entry = self.volume._find_entry(filename, (EntryStatus.ACTIVE,))
        if offset >= entry.file_size or length <= 0:
            return b""
        actual_len = min(length, entry.file_size - offset)

        k_data_enc: Optional[bytes] = None
        if entry.is_critical:
            if entry.key_mode == KeyMode.MASTER_KEY:
                fek = self.volume._unwrap_fek_with_master_cache(entry)
                k_data_enc, _ = derive_file_subkeys(fek, entry.file_id)
            elif entry.key_mode == KeyMode.CUSTOM_PASSWORD:
                fek = self._session_unlock_cache.get(entry.file_id)
                if fek is None:
                    raise PermissionError(
                        f"STATUS_ACCESS_DENIED: Tập tin '{filename}' có mật khẩu riêng, "
                        "cần mở khóa qua MyFS Manager trước khi đọc."
                    )
                k_data_enc, _ = derive_file_subkeys(fek, entry.file_id)

        chain = self.volume._walk_active_chain(entry)
        assert self.volume.vol_header is not None and self.volume.dri_path is not None
        cs = self.volume.vol_header.cluster_size

        out = bytearray()
        pos = offset
        remaining = actual_len
        with open(self.volume.dri_path, "rb") as f_dri:
            while remaining > 0:
                c_pos = pos // cs
                in_cluster_off = pos % cs
                take = min(remaining, cs - in_cluster_off)
                f_dri.seek(self.volume._cluster_offset(chain[c_pos]) + in_cluster_off)
                raw = f_dri.read(take)
                if k_data_enc is not None:
                    raw = aes256_ctr_crypt(k_data_enc, entry.data_iv, raw, byte_offset=pos)
                out.extend(raw)
                pos += take
                remaining -= take
        return bytes(out)

    def set_basic_info(self, filename: str, new_win_attrs: int) -> None:
        """Callback SetBasicInfo: từ chối đổi thuộc tính qua Explorer nếu là file isCritical."""
        entry = self.volume._find_entry(filename, (EntryStatus.ACTIVE,))
        if entry.is_critical:
            raise PermissionError(
                "STATUS_ACCESS_DENIED: Không cho phép đổi thuộc tính file isCritical qua Explorer; "
                "hãy dùng MyFS Manager để xác thực mật khẩu."
            )
        self.volume.set_file_attributes(entry.file_id, new_win_attrs & MYFS_ATTR_WIN_MASK)

    def cleanup_delete(self, filename: str, auth_password: Optional[str] = None) -> None:
        """Callback Cleanup(Delete): mặc định gọi SoftDelete để có thể phục hồi."""
        self.volume.soft_delete(filename, auth_password=auth_password)
