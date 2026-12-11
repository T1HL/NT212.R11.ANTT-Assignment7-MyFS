# -*- coding: utf-8 -*-
"""
myfs/volume.py
--------------
Lõi xử lý trung tâm MyFS Core Engine — Hiện thực đầy đủ toàn bộ 7 nhóm chức năng
trong Mục 4 và Ma trận bảo mật Mục 3.2 của bản thiết kế MyFS.md:

  4.1. create_volume        : Tạo Volume mới (Dual-Disk hoặc Standalone nhúng KEY)
  4.2. mount_volume         : Xác thực & Mở Volume (CRC32, UUID, PBKDF2, Global HMAC, VirtualLock)
  4.3. list_files           : Liệt kê tập tin (chế độ thường & --show-deleted quét Bit 31 FAT)
  4.4. import_file          : Nhập tập tin (trần 1000 MiB, tự động isCritical <= 100 MiB,
                              đọc R/H/S/A + 3 FILETIME, Lazy Reclamation, AES-CTR + HMAC)
  4.5. export_file          : Xuất tập tin (RESTORE_ORIGINAL / CUSTOM_DIR, kiểm tra HMAC trước
                              khi xuất, khôi phục 3 FILETIME và 4 thuộc tính R/H/S/A)
  4.6. manage_file_security : VerifyFileAccess, đổi mật khẩu file O(1), đổi Master Password O(1),
                              bật/tắt isCritical tại chỗ, sửa 4 thuộc tính Windows
  4.7. delete / recover / wipe : Xóa mềm (Bit 31 FAT), Thu hồi lười FIFO (Lazy Reclamation),
                                 Phục hồi tập tin (kiểm tra FAT + HMAC), Xóa vĩnh viễn
                                 (ghi đè Random + 0x00 + Cryptographic Erasure)
"""

from __future__ import annotations

import math
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .crypto import (
    FileDataHmacBuilder,
    aes256_ctr_crypt,
    constant_time_equal,
    derive_file_subkeys,
    derive_master_subkeys,
    generate_uuid_v4_bytes,
    hkdf_sha256,
    hmac_sha256,
    pbkdf2_hmac_sha256,
    random_bytes,
    unwrap_key_etm,
    wrap_key_etm,
)
from .types import (
    EntryStatus,
    FAT_CLUSTER_ACTIVE_EOF,
    FAT_CLUSTER_DELETED_EOF,
    FAT_CLUSTER_FREE,
    FAT_CLUSTER_INDEX_MASK,
    FAT_MEDIA_DESCRIPTOR,
    FAT_SOFT_DELETED_FLAG,
    KeyMode,
    MYFS_ATTR_CRITICAL,
    MYFS_ATTR_WIN_MASK,
    MYFS_CRITICAL_THRESHOLD,
    MYFS_DEFAULT_CLUSTER_SIZE,
    MYFS_DEFAULT_KDF_ITERATIONS,
    MYFS_DRI_MAGIC,
    MYFS_EMBEDDED_KEY_OFFSET,
    MYFS_EMBEDDED_KEY_REGION,
    MYFS_ENTRY_TABLE_SIZE,
    MYFS_FILE_ENTRY_SIZE,
    MYFS_GLOBAL_HMAC_SIZE,
    MYFS_KEY_FILE_TOTAL_SIZE,
    MYFS_KEY_HEADER_SIZE,
    MYFS_KEY_MAGIC,
    MYFS_MAX_FILES,
    MYFS_MAX_FILE_SIZE,
    MYFS_VERSION_1_0,
    MYFS_VOLUME_HEADER_SIZE,
    MyFSError,
    MyFSFileEntry,
    MyFSKeyHeader,
    MyFSStatus,
    MyFSVolumeHeader,
    VolumeMode,
    format_attributes,
    format_protection,
    format_size,
    format_uuid,
)
from .win32_utils import (
    SecureLockedBuffer,
    atomic_write_file,
    current_windows_filetime,
    detect_winfsp_installed,
    filetime_to_str,
    get_windows_attributes,
    get_windows_file_times,
    preallocate_file_win32,
    set_windows_attributes,
    set_windows_file_times,
)


def _align_up(value: int, alignment: int) -> int:
    """Căn lề giá trị lên bội số gần nhất của alignment (lũy thừa của 2)."""
    return (value + alignment - 1) & ~(alignment - 1)


def _derive_default_wrap_pair(k_default_wrap: bytes) -> Tuple[bytes, bytes]:
    """Tách cặp khóa (Enc, Mac) từ K_Default_Wrap để bọc FEK theo chuẩn Encrypt-then-MAC."""
    enc = hkdf_sha256(k_default_wrap, b"", b"DEFAULT_FEK_ENC", 32)
    mac = hkdf_sha256(k_default_wrap, b"", b"DEFAULT_FEK_MAC", 32)
    return enc, mac


@dataclass
class FileListItem:
    """Thông tin một dòng tập tin trả về bởi chức năng ListFiles (Mục 4.3)."""
    file_id: int
    status: EntryStatus
    filename: str
    file_size: int
    size_human: str
    attributes: int
    attributes_str: str
    key_mode: KeyMode
    protection_str: str
    original_path: str
    modified_time: int
    modified_str: str
    deleted_time: int
    deleted_str: str
    first_cluster: int
    expected_clusters: int
    recoverable: bool
    recovery_note: str


class MyFSVolume:
    """
    Lớp quản lý vòng đời và mọi thao tác trên một Volume MyFS.
    Khi Volume đang ở trạng thái Mount, toàn bộ khóa (Master Key, các khóa con HKDF),
    bảng 127 File Entries đã giải mã và bảng FAT được lưu trong vùng nhớ RAM khóa
    (SecureLockedBuffer -> VirtualLock) và tự động xóa trắng khi Unmount.
    """

    def __init__(self) -> None:
        self.mounted: bool = False
        self.dri_path: Optional[Path] = None
        self.key_path: Optional[Path] = None
        self.vol_header: Optional[MyFSVolumeHeader] = None
        self.key_header: Optional[MyFSKeyHeader] = None

        # Bộ đệm RAM khóa bằng Win32 VirtualLock
        self._master_key_buf = SecureLockedBuffer()
        self._k_meta_enc_buf = SecureLockedBuffer()
        self._k_meta_mac_buf = SecureLockedBuffer()
        self._k_default_wrap_buf = SecureLockedBuffer()
        self._entries_ram_buf = SecureLockedBuffer()
        self._fat_ram_buf = SecureLockedBuffer()

        # Bản thể đang thao tác trên bộ nhớ (được đồng bộ với SecureLockedBuffer)
        self.entries: List[MyFSFileEntry] = []
        self.fat: List[int] = []

    def __enter__(self) -> "MyFSVolume":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.unmount()

    def _require_mounted(self) -> None:
        if not self.mounted or self.vol_header is None or self.key_header is None or self.dri_path is None:
            raise MyFSError(MyFSStatus.ERR_NOT_MOUNTED, "Volume chưa được xác thực và mở (MountVolume).")

    def unmount(self) -> None:
        """Đóng Volume và xóa sạch toàn bộ khóa + bảng metadata khỏi RAM."""
        self._master_key_buf.clear()
        self._k_meta_enc_buf.clear()
        self._k_meta_mac_buf.clear()
        self._k_default_wrap_buf.clear()
        self._entries_ram_buf.clear()
        self._fat_ram_buf.clear()
        self.entries = []
        self.fat = []
        self.vol_header = None
        self.key_header = None
        self.dri_path = None
        self.key_path = None
        self.mounted = False

    # ==========================================================================
    # CHỨC NĂNG 1: TẠO VOLUME (CreateVolume - Mục 4.1)
    # ==========================================================================

    @classmethod
    def create_volume(
        cls,
        dri_path: str | Path,
        master_password: str,
        volume_size_mb: int = 16,
        mode: VolumeMode = VolumeMode.DUAL_DISK,
        key_path: str | Path | None = None,
        kdf_iterations: int = MYFS_DEFAULT_KDF_ITERATIONS,
    ) -> Dict[str, object]:
        """
        Khởi tạo mới một Volume MyFS ở chế độ DUAL_DISK hoặc STANDALONE_EMBEDDED.
        Trả về từ điển thống kê hình học & tham số bảo mật sau khi tạo thành công.
        """
        t0 = time.perf_counter()

        if not dri_path or not master_password or volume_size_mb < 1:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_ARGS,
                "Thiếu đường dẫn MyFS.DRI, Master Password hoặc dung lượng < 1 MiB.",
            )
        if mode == VolumeMode.DUAL_DISK and not key_path:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_ARGS,
                "Chế độ DUAL_DISK bắt buộc chỉ định đường dẫn tệp MyFS.KEY (--key).",
            )
        if kdf_iterations < 1000:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_ARGS,
                "Số vòng PBKDF2-HMAC-SHA256 tối thiểu 1,000 (chuẩn thiết kế 600,000).",
            )

        dri_file = Path(dri_path)
        key_file = Path(key_path) if key_path else None
        dri_file.parent.mkdir(parents=True, exist_ok=True)
        if key_file:
            key_file.parent.mkdir(parents=True, exist_ok=True)

        # Bước 1: Tính tổng số cluster dữ liệu: total_clusters = (size_mb * 1024 * 1024) / 65536
        cluster_size = MYFS_DEFAULT_CLUSTER_SIZE
        total_clusters = (volume_size_mb * 1024 * 1024) // cluster_size
        if total_clusters < 1 or total_clusters > 0x0FFFFFF6:
            raise MyFSError(MyFSStatus.ERR_INVALID_ARGS, "Dung lượng Volume vượt giới hạn bảng FAT.")

        # Bước 2: Sinh ngẫu nhiên các khóa và tham số bằng CSPRNG (Windows BCryptGenRandom)
        volume_uuid = generate_uuid_v4_bytes()
        master_salt = random_bytes(32)
        master_key = random_bytes(32)
        master_wrap_iv = random_bytes(16)
        table_iv = random_bytes(16)

        # Bước 3: Dẫn xuất KEK_Master (512-bit) từ Master Password qua PBKDF2-HMAC-SHA256
        kek_master = pbkdf2_hmac_sha256(master_password, master_salt, kdf_iterations, dklen=64)
        kek_enc, kek_mac = kek_master[:32], kek_master[32:]
        wrapped_master_key, master_key_hmac = wrap_key_etm(kek_enc, kek_mac, master_wrap_iv, master_key)

        # Dẫn xuất 3 khóa con phân cấp bằng HKDF-SHA256
        k_meta_enc, k_meta_mac, _ = derive_master_subkeys(master_key, volume_uuid)

        # Bước 4: Khởi tạo bảng 127 MyFSFileEntry rỗng, mã hóa bằng K_Meta_Enc & tính Global HMAC
        empty_entries = [MyFSFileEntry(file_id=i, status=EntryStatus.EMPTY) for i in range(MYFS_MAX_FILES)]
        plain_table = b"".join(e.pack() for e in empty_entries)
        encrypted_table = aes256_ctr_crypt(k_meta_enc, table_iv, plain_table, byte_offset=0)

        key_header = MyFSKeyHeader(
            magic=MYFS_KEY_MAGIC,
            version=MYFS_VERSION_1_0,
            flags=0,
            kdf_iterations=kdf_iterations,
            volume_uuid=volume_uuid,
            master_salt=master_salt,
            master_wrap_iv=master_wrap_iv,
            wrapped_master_key=wrapped_master_key,
            master_key_hmac=master_key_hmac,
            table_iv=table_iv,
        )
        key_header_bytes = key_header.pack()
        global_hmac = hmac_sha256(k_meta_mac, key_header_bytes, encrypted_table)
        key_blob = key_header_bytes + encrypted_table + global_hmac
        assert len(key_blob) == MYFS_KEY_FILE_TOTAL_SIZE

        # Bước 5: Ghi tệp MyFS.KEY bằng Atomic Rename nếu ở chế độ DUAL_DISK
        if mode == VolumeMode.DUAL_DISK and key_file is not None:
            atomic_write_file(key_file, key_blob)

        # Bước 6: Tạo tệp MyFS.DRI (Volume Header + Embedded KEY nếu Standalone + FAT + Data Region)
        if mode == VolumeMode.STANDALONE_EMBEDDED:
            key_embedded_offset = MYFS_EMBEDDED_KEY_OFFSET
            key_embedded_size = MYFS_KEY_FILE_TOTAL_SIZE
            fat_offset = MYFS_VOLUME_HEADER_SIZE + MYFS_EMBEDDED_KEY_REGION
        else:
            key_embedded_offset = 0
            key_embedded_size = 0
            fat_offset = MYFS_VOLUME_HEADER_SIZE

        # Bảng FAT có (total_clusters + 1) phần tử: FAT[0] = 0x0FFFFFF8, FAT[1..N] = 0x00000000
        fat_size_bytes = (total_clusters + 1) * 4
        data_offset = _align_up(fat_offset + fat_size_bytes, cluster_size)
        dri_total_bytes = data_offset + total_clusters * cluster_size

        vol_header = MyFSVolumeHeader(
            magic=MYFS_DRI_MAGIC,
            version=MYFS_VERSION_1_0,
            volume_mode=int(mode),
            cluster_size=cluster_size,
            volume_uuid=volume_uuid,
            total_clusters=total_clusters,
            fat_offset=fat_offset,
            fat_size_bytes=fat_size_bytes,
            data_offset=data_offset,
            key_embedded_offset=key_embedded_offset,
            key_embedded_size=key_embedded_size,
            max_files=MYFS_MAX_FILES,
            max_file_size=MYFS_MAX_FILE_SIZE,
            critical_threshold=MYFS_CRITICAL_THRESHOLD,
        )
        vol_header_bytes = vol_header.pack(update_crc=True)

        fat_values = [FAT_CLUSTER_FREE] * (total_clusters + 1)
        fat_values[0] = FAT_MEDIA_DESCRIPTOR
        fat_bytes = struct.pack(f"<{len(fat_values)}I", *fat_values)

        with open(dri_file, "wb") as f:
            f.write(vol_header_bytes)
            if mode == VolumeMode.STANDALONE_EMBEDDED:
                f.seek(key_embedded_offset)
                f.write(key_blob)
            f.seek(fat_offset)
            f.write(fat_bytes)
            f.flush()
            os.fsync(f.fileno())

        # Cấp phát nhanh toàn bộ dung lượng Data Region qua Win32 SetFilePointerEx + SetEndOfFile
        if not preallocate_file_win32(dri_file, dri_total_bytes):
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Không thể cấp phát dung lượng tệp MyFS.DRI.")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "volume_uuid": format_uuid(volume_uuid),
            "mode": mode,
            "dri_path": str(dri_file),
            "key_path": str(key_file) if key_file else None,
            "cluster_size": cluster_size,
            "total_clusters": total_clusters,
            "fat_offset": fat_offset,
            "fat_size_bytes": fat_size_bytes,
            "data_offset": data_offset,
            "dri_total_bytes": dri_total_bytes,
            "key_total_bytes": MYFS_KEY_FILE_TOTAL_SIZE,
            "header_crc32": vol_header.header_crc32,
            "kdf_iterations": kdf_iterations,
            "elapsed_ms": elapsed_ms,
        }

    # ==========================================================================
    # CHỨC NĂNG 2: XÁC THỰC & MỞ VOLUME (MountVolume - Mục 4.2) & INSPECT
    # ==========================================================================

    @classmethod
    def inspect_volume(
        cls,
        dri_path: str | Path,
        key_path: str | Path | None = None,
    ) -> Dict[str, object]:
        """Đọc nhanh Volume Header & Key Header không cần mật khẩu để kiểm tra cấu trúc và CRC32."""
        dri_file = Path(dri_path)
        if not dri_file.is_file():
            raise MyFSError(MyFSStatus.ERR_MISSING_DISK, f"Không tìm thấy tệp MyFS.DRI: {dri_file}")

        with open(dri_file, "rb") as f:
            raw_hdr = f.read(MYFS_VOLUME_HEADER_SIZE)
        vh = MyFSVolumeHeader.unpack(raw_hdr)
        if vh.magic != MYFS_DRI_MAGIC:
            raise MyFSError(MyFSStatus.ERR_INVALID_MAGIC, "Chữ ký Magic MyFS.DRI không khớp MYFSDRI1.")

        computed_crc = vh.compute_crc32()
        crc_valid = computed_crc == vh.header_crc32

        kh: Optional[MyFSKeyHeader] = None
        if vh.volume_mode == VolumeMode.STANDALONE_EMBEDDED and vh.key_embedded_offset > 0:
            with open(dri_file, "rb") as f:
                f.seek(vh.key_embedded_offset)
                raw_kh = f.read(MYFS_KEY_HEADER_SIZE)
            if len(raw_kh) == MYFS_KEY_HEADER_SIZE:
                kh = MyFSKeyHeader.unpack(raw_kh)
        elif key_path and Path(key_path).is_file():
            with open(key_path, "rb") as f:
                raw_kh = f.read(MYFS_KEY_HEADER_SIZE)
            if len(raw_kh) == MYFS_KEY_HEADER_SIZE:
                kh = MyFSKeyHeader.unpack(raw_kh)

        return {
            "vol_header": vh,
            "crc_valid": crc_valid,
            "computed_crc": computed_crc,
            "dri_file_size": dri_file.stat().st_size,
            "key_header": kh,
            "uuid_match": (
                constant_time_equal(vh.volume_uuid, kh.volume_uuid) if kh is not None else None
            ),
        }

    def mount_volume(
        self,
        dri_path: str | Path,
        master_password: str,
        key_path: str | Path | None = None,
        drive_letter: str | None = None,
    ) -> Dict[str, object]:
        """
        Thực hiện trọn vẹn 8 bước xác thực & nạp Volume vào RAM khóa theo Mục 4.2 của MyFS.md.
        """
        t0 = time.perf_counter()
        self.unmount()

        dri_file = Path(dri_path)
        key_file = Path(key_path) if key_path else None

        # Bước 1: Mở MyFS.DRI, kiểm tra Magic "MYFSDRI1" và Header CRC32
        if not dri_file.is_file():
            raise MyFSError(MyFSStatus.ERR_MISSING_DISK, f"Không tìm thấy tệp container MyFS.DRI: {dri_file}")

        with open(dri_file, "rb") as f:
            raw_vol_hdr = f.read(MYFS_VOLUME_HEADER_SIZE)
        if len(raw_vol_hdr) != MYFS_VOLUME_HEADER_SIZE:
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Tệp MyFS.DRI quá ngắn (không đủ 512 bytes Header).")

        vh = MyFSVolumeHeader.unpack(raw_vol_hdr)
        if vh.magic != MYFS_DRI_MAGIC:
            raise MyFSError(MyFSStatus.ERR_INVALID_MAGIC, "Chữ ký Magic của MyFS.DRI không hợp lệ (kỳ vọng MYFSDRI1).")
        if vh.compute_crc32() != vh.header_crc32:
            raise MyFSError(
                MyFSStatus.ERR_HEADER_CRC_MISMATCH,
                "Lỗi CRC32 trên 96 byte đầu của Volume Header (tệp MyFS.DRI bị hỏng hoặc sửa đổi).",
            )

        # Bước 2: Đọc khối 130,336 bytes của MyFS.KEY tùy theo volume_mode
        if vh.volume_mode == VolumeMode.DUAL_DISK:
            if key_file is None or not key_file.is_file():
                raise MyFSError(
                    MyFSStatus.ERR_MISSING_DISK,
                    "Chế độ DUAL_DISK yêu cầu tệp MyFS.KEY trên Removable Disk nhưng không tìm thấy.",
                )
            key_blob = key_file.read_bytes()
            if len(key_blob) != MYFS_KEY_FILE_TOTAL_SIZE:
                raise MyFSError(
                    MyFSStatus.ERR_METADATA_TAMPERED,
                    f"Tệp MyFS.KEY sai kích thước chuẩn ({len(key_blob)} != {MYFS_KEY_FILE_TOTAL_SIZE} bytes).",
                )
        elif vh.volume_mode == VolumeMode.STANDALONE_EMBEDDED:
            if vh.key_embedded_offset == 0 or vh.key_embedded_size != MYFS_KEY_FILE_TOTAL_SIZE:
                raise MyFSError(MyFSStatus.ERR_METADATA_TAMPERED, "Vùng Embedded KEY trong MyFS.DRI không hợp lệ.")
            with open(dri_file, "rb") as f:
                f.seek(vh.key_embedded_offset)
                key_blob = f.read(MYFS_KEY_FILE_TOTAL_SIZE)
            if len(key_blob) != MYFS_KEY_FILE_TOTAL_SIZE:
                raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Không thể đọc đủ vùng Embedded KEY.")
        else:
            raise MyFSError(MyFSStatus.ERR_INVALID_MAGIC, f"Giá trị volume_mode không hợp lệ: {vh.volume_mode}")

        key_hdr_bytes = key_blob[:MYFS_KEY_HEADER_SIZE]
        encrypted_table = key_blob[MYFS_KEY_HEADER_SIZE : MYFS_KEY_HEADER_SIZE + MYFS_ENTRY_TABLE_SIZE]
        stored_global_hmac = key_blob[MYFS_KEY_HEADER_SIZE + MYFS_ENTRY_TABLE_SIZE :]

        kh = MyFSKeyHeader.unpack(key_hdr_bytes)
        if kh.magic != MYFS_KEY_MAGIC:
            raise MyFSError(MyFSStatus.ERR_INVALID_MAGIC, "Chữ ký Magic của MyFS.KEY không hợp lệ (kỳ vọng MYFSKEY1).")

        # Bước 3: Kiểm tra khớp volume_uuid giữa MyFS.DRI và MyFS.KEY
        if not constant_time_equal(vh.volume_uuid, kh.volume_uuid):
            raise MyFSError(
                MyFSStatus.ERR_VOLUME_MISMATCH,
                f"UUID của MyFS.DRI ({format_uuid(vh.volume_uuid)}) không khớp với "
                f"MyFS.KEY ({format_uuid(kh.volume_uuid)}).",
            )

        # Bước 4: Dẫn xuất KEK_Master từ Master Password & kiểm tra master_key_hmac
        kek_master = pbkdf2_hmac_sha256(master_password, kh.master_salt, kh.kdf_iterations, dklen=64)
        kek_enc, kek_mac = kek_master[:32], kek_master[32:]
        master_key = unwrap_key_etm(kek_enc, kek_mac, kh.master_wrap_iv, kh.wrapped_master_key, kh.master_key_hmac)
        if master_key is None:
            raise MyFSError(
                MyFSStatus.ERR_WRONG_MASTER_PASSWORD,
                "Sai Master Password (xác thực master_key_hmac thất bại).",
            )

        # Bước 5: Dẫn xuất K_Meta_Enc, K_Meta_Mac, K_Default_Wrap từ Master_Key
        k_meta_enc, k_meta_mac, k_default_wrap = derive_master_subkeys(master_key, vh.volume_uuid)

        # Bước 6: Kiểm tra Global HMAC-SHA256 bảo vệ toàn bộ MyFS.KEY (256B Header || 130,048B Table)
        computed_global_hmac = hmac_sha256(k_meta_mac, key_hdr_bytes, encrypted_table)
        if not constant_time_equal(computed_global_hmac, stored_global_hmac):
            raise MyFSError(
                MyFSStatus.ERR_METADATA_TAMPERED,
                "CẢNH BÁO AN TOÀN: Global HMAC-SHA256 của MyFS.KEY không khớp! "
                "Metadata đã bị sửa đổi trái phép -> Từ chối Mount.",
            )

        # Bước 7: Giải mã bảng 127 Entries & đọc bảng FAT vào RAM được khóa bằng VirtualLock
        plain_table = aes256_ctr_crypt(k_meta_enc, kh.table_iv, encrypted_table, byte_offset=0)
        with open(dri_file, "rb") as f:
            f.seek(vh.fat_offset)
            fat_bytes = f.read(vh.fat_size_bytes)
        if len(fat_bytes) != vh.fat_size_bytes:
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Không thể đọc đủ bảng FAT từ MyFS.DRI.")

        fat_count = vh.fat_size_bytes // 4
        fat_list = list(struct.unpack(f"<{fat_count}I", fat_bytes))
        if not fat_list or fat_list[0] != FAT_MEDIA_DESCRIPTOR:
            raise MyFSError(MyFSStatus.ERR_METADATA_TAMPERED, "FAT[0] Media Descriptor không khớp 0x0FFFFFF8.")

        # Lưu trữ khóa và bảng giải mã vào các vùng nhớ RAM khóa (VirtualLock)
        self._master_key_buf.write(master_key)
        self._k_meta_enc_buf.write(k_meta_enc)
        self._k_meta_mac_buf.write(k_meta_mac)
        self._k_default_wrap_buf.write(k_default_wrap)
        self._entries_ram_buf.write(plain_table)
        self._fat_ram_buf.write(fat_bytes)

        self.entries = [
            MyFSFileEntry.unpack(plain_table[i * MYFS_FILE_ENTRY_SIZE : (i + 1) * MYFS_FILE_ENTRY_SIZE])
            for i in range(MYFS_MAX_FILES)
        ]
        self.fat = fat_list
        self.vol_header = vh
        self.key_header = kh
        self.dri_path = dri_file
        self.key_path = key_file
        self.mounted = True

        # Thống kê số lượng tập tin & cluster
        active_cnt = sum(1 for e in self.entries if e.status == EntryStatus.ACTIVE)
        del_cnt = sum(1 for e in self.entries if e.status == EntryStatus.SOFT_DELETED)
        free_c = sum(1 for v in self.fat[1:] if v == FAT_CLUSTER_FREE)
        del_c = sum(1 for v in self.fat[1:] if (v & FAT_SOFT_DELETED_FLAG) != 0)
        used_c = (len(self.fat) - 1) - free_c - del_c

        # Bước 8: Ghi nhận trạng thái cầu nối ổ đĩa ảo WinFsp (Mục 5.1)
        winfsp_ok = detect_winfsp_installed()
        if not drive_letter:
            winfsp_note = "Chế độ Core CLI Session (không gắn ký tự ổ đĩa ảo)."
        elif winfsp_ok:
            winfsp_note = f"WinFsp Runtime sẵn sàng ánh xạ ổ đĩa ảo {drive_letter} qua myfs.winfsp_bridge."
        else:
            winfsp_note = (
                f"WinFsp chưa cài trên máy host; Volume đã xác thực và mở ở chế độ Core Engine "
                f"(bỏ qua gắn ổ đĩa {drive_letter})."
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "volume_uuid": format_uuid(vh.volume_uuid),
            "mode": VolumeMode(vh.volume_mode),
            "cluster_size": vh.cluster_size,
            "total_clusters": vh.total_clusters,
            "kdf_iterations": kh.kdf_iterations,
            "header_crc_valid": True,
            "uuid_matched": True,
            "master_password_valid": True,
            "global_hmac_valid": True,
            "ram_locked_entries": self._entries_ram_buf.locked,
            "ram_locked_fat": self._fat_ram_buf.locked,
            "active_files": active_cnt,
            "soft_deleted_files": del_cnt,
            "free_clusters": free_c,
            "used_clusters": used_c,
            "soft_deleted_clusters": del_c,
            "winfsp_installed": winfsp_ok,
            "winfsp_note": winfsp_note,
            "elapsed_ms": elapsed_ms,
        }

    def save_metadata(self) -> None:
        """
        Đồng bộ bảng FAT xuống MyFS.DRI, sinh table_iv mới, mã hóa lại bảng 127 Entries,
        tính lại Global HMAC-SHA256 và ghi ra MyFS.KEY bằng Atomic Rename (Mục 4.4 bước 10).
        """
        self._require_mounted()
        assert self.vol_header is not None and self.key_header is not None and self.dri_path is not None

        k_meta_enc = self._k_meta_enc_buf.read()
        k_meta_mac = self._k_meta_mac_buf.read()

        # Sinh table_iv mới mỗi lần ghi lại để tuyệt đối không tái sử dụng nonce AES-256-CTR
        self.key_header.table_iv = random_bytes(16)
        plain_table = b"".join(e.pack() for e in self.entries)
        encrypted_table = aes256_ctr_crypt(k_meta_enc, self.key_header.table_iv, plain_table, byte_offset=0)
        key_hdr_bytes = self.key_header.pack()
        global_hmac = hmac_sha256(k_meta_mac, key_hdr_bytes, encrypted_table)
        key_blob = key_hdr_bytes + encrypted_table + global_hmac

        fat_bytes = struct.pack(f"<{len(self.fat)}I", *self.fat)

        # Cập nhật lại bản sao trong RAM khóa
        self._entries_ram_buf.write(plain_table)
        self._fat_ram_buf.write(fat_bytes)

        # 1. Flush bảng FAT (và Embedded KEY nếu Standalone) xuống MyFS.DRI
        with open(self.dri_path, "r+b") as f:
            f.seek(self.vol_header.fat_offset)
            f.write(fat_bytes)
            if self.vol_header.volume_mode == VolumeMode.STANDALONE_EMBEDDED:
                f.seek(self.vol_header.key_embedded_offset)
                f.write(key_blob)
            f.flush()
            os.fsync(f.fileno())

        # 2. Nếu Dual-Disk: ghi MyFS.KEY bằng cơ chế Atomic Rename
        if self.vol_header.volume_mode == VolumeMode.DUAL_DISK:
            if self.key_path is None:
                raise MyFSError(MyFSStatus.ERR_MISSING_DISK, "Không xác định đường dẫn MyFS.KEY.")
            atomic_write_file(self.key_path, key_blob)

    # ==========================================================================
    # HÀM HỖ TRỢ DUYỆT CHUỖI FAT & CƠ CHẾ THU HỒI LƯỜI (LAZY RECLAMATION - 4.7B)
    # ==========================================================================

    def _cluster_offset(self, cluster_idx: int) -> int:
        """Tính vị trí byte của Cluster thứ cluster_idx (đánh số từ 1) trong MyFS.DRI."""
        assert self.vol_header is not None
        return self.vol_header.data_offset + (cluster_idx - 1) * self.vol_header.cluster_size

    def _walk_active_chain(self, entry: MyFSFileEntry) -> List[int]:
        """Duyệt chuỗi cluster của tập tin đang ACTIVE."""
        assert self.vol_header is not None
        if entry.file_size == 0 or entry.first_cluster == 0:
            return []
        chain: List[int] = []
        visited = set()
        curr = entry.first_cluster
        max_c = self.vol_header.total_clusters
        while True:
            if curr < 1 or curr > max_c or curr in visited:
                raise MyFSError(MyFSStatus.ERR_DATA_CORRUPTED, "Chuỗi FAT của tập tin ACTIVE bị lỗi/vòng lặp.")
            visited.add(curr)
            chain.append(curr)
            val = self.fat[curr]
            if val == FAT_CLUSTER_ACTIVE_EOF:
                break
            if (val & FAT_SOFT_DELETED_FLAG) != 0 or val == FAT_CLUSTER_FREE:
                raise MyFSError(MyFSStatus.ERR_DATA_CORRUPTED, f"Cluster #{curr} trong chuỗi FAT bị hỏng.")
            curr = val
        return chain

    def check_soft_deleted_recoverable(self, entry: MyFSFileEntry) -> Tuple[bool, str, List[int]]:
        """
        Quét chuỗi cluster bắt đầu từ entry.first_cluster theo Mục 4.3 & 4.7C:
        Kiểm tra mọi cluster đều còn bật Bit 31 (0x80000000), kết thúc ở 0x8FFFFFFF
        và tổng số cluster khớp với ceil(file_size / cluster_size).
        """
        self._require_mounted()
        assert self.vol_header is not None
        if entry.status != EntryStatus.SOFT_DELETED:
            return False, "NOT_SOFT_DELETED", []

        expected = 0 if entry.file_size == 0 else math.ceil(entry.file_size / self.vol_header.cluster_size)
        if expected == 0:
            ok = entry.first_cluster == 0
            return ok, ("RECOVERABLE (0-byte file)" if ok else "UNRECOVERABLE (invalid cluster)"), []

        max_c = self.vol_header.total_clusters
        curr = entry.first_cluster
        if curr < 1 or curr > max_c:
            return False, "UNRECOVERABLE (first_cluster out of range)", []

        chain: List[int] = []
        visited = set()
        while True:
            if curr < 1 or curr > max_c or curr in visited:
                return False, "UNRECOVERABLE (FAT chain loop/corrupted)", []
            visited.add(curr)
            val = self.fat[curr]
            if (val & FAT_SOFT_DELETED_FLAG) == 0:
                return False, f"UNRECOVERABLE (Cluster #{curr} reclaimed/lost Bit 31)", []
            chain.append(curr)
            if val == FAT_CLUSTER_DELETED_EOF:
                break
            nxt = val & FAT_CLUSTER_INDEX_MASK
            if nxt < 1 or nxt > max_c or len(chain) > expected:
                return False, "UNRECOVERABLE (FAT chain broken)", []
            curr = nxt

        if len(chain) != expected:
            return False, f"UNRECOVERABLE ({len(chain)}/{expected} clusters matched)", []
        return True, f"RECOVERABLE ({len(chain)}/{expected} clusters intact)", chain

    def allocate_clusters(self, needed: int) -> Tuple[List[int], List[str]]:
        """
        Thuật toán cấp phát cluster kèm Thu hồi lười FIFO (Lazy Reclamation - Mục 4.7B):
          - Lượt 1: Ưu tiên tuyệt đối các cluster có giá trị 0x00000000 (CLUSTER_FREE).
          - Lượt 2: Nếu thiếu, sắp xếp các tập tin SOFT_DELETED theo deleted_time tăng dần (FIFO),
                    giải phóng toàn bộ chuỗi cluster của file cũ nhất về FREE và đặt Entry -> EMPTY
                    cho đến khi đủ needed cluster (nếu vẫn thiếu -> ERR_DISK_FULL).
        Trả về: (danh sách chỉ số cluster cấp phát, danh sách tên file đã bị thu hồi FIFO).
        """
        self._require_mounted()
        if needed <= 0:
            return [], []

        reclaimed_files: List[str] = []

        # Lượt 1: Thu thập các cluster đang hoàn toàn trống
        free_list = [c for c in range(1, len(self.fat)) if self.fat[c] == FAT_CLUSTER_FREE]

        # Lượt 2: Thu hồi lười các file SOFT_DELETED cũ nhất (FIFO) khi hết vùng trống
        if len(free_list) < needed:
            soft_deleted = [e for e in self.entries if e.status == EntryStatus.SOFT_DELETED]
            soft_deleted.sort(key=lambda e: (e.deleted_time, e.file_id))

            for victim in soft_deleted:
                if len(free_list) >= needed:
                    break
                # Duyệt và giải phóng các cluster còn mang cờ xóa mềm của victim
                curr = victim.first_cluster
                visited = set()
                while 1 <= curr < len(self.fat) and curr not in visited:
                    visited.add(curr)
                    val = self.fat[curr]
                    if (val & FAT_SOFT_DELETED_FLAG) == 0:
                        break
                    self.fat[curr] = FAT_CLUSTER_FREE
                    free_list.append(curr)
                    if val == FAT_CLUSTER_DELETED_EOF:
                        break
                    curr = val & FAT_CLUSTER_INDEX_MASK

                reclaimed_files.append(victim.filename)
                victim.wipe_all()

        if len(free_list) < needed:
            raise MyFSError(
                MyFSStatus.ERR_DISK_FULL,
                f"Không đủ dung lượng trống (cần {needed} clusters, khả dụng {len(free_list)} clusters).",
            )

        allocated = free_list[:needed]
        # Liên kết sẵn chuỗi FAT cho các cluster vừa cấp phát
        for idx, c in enumerate(allocated):
            if idx + 1 < len(allocated):
                self.fat[c] = allocated[idx + 1]
            else:
                self.fat[c] = FAT_CLUSTER_ACTIVE_EOF
        return allocated, reclaimed_files

    def _find_entry(
        self,
        identifier: int | str,
        allowed_statuses: Tuple[EntryStatus, ...] = (EntryStatus.ACTIVE,),
    ) -> MyFSFileEntry:
        """Tìm Entry theo file_id (số nguyên hoặc chuỗi số) hoặc theo filename."""
        self._require_mounted()
        # Ưu tiên tìm theo file_id nếu identifier là số nguyên hoặc chuỗi toàn chữ số
        if isinstance(identifier, int) or (isinstance(identifier, str) and identifier.isdigit()):
            fid = int(identifier)
            if 0 <= fid < MYFS_MAX_FILES and self.entries[fid].status in allowed_statuses:
                return self.entries[fid]
        # Tìm theo tên tập tin (không phân biệt hoa thường theo thói quen Windows)
        name_lower = str(identifier).lower()
        for e in self.entries:
            if e.status in allowed_statuses and e.filename.lower() == name_lower:
                return e
        raise MyFSError(MyFSStatus.ERR_FILE_NOT_FOUND, f"Không tìm thấy tập tin phù hợp: {identifier}")

    # ==========================================================================
    # CHỨC NĂNG 3: LIỆT KÊ TẬP TIN (ListFiles - Mục 4.3)
    # ==========================================================================

    def list_files(self, show_deleted: bool = False) -> List[FileListItem]:
        """
        Duyệt mảng 127 Entry trong RAM:
          - Chế độ thường: chỉ hiển thị tập tin status == ACTIVE.
          - Chế độ --show-deleted: hiển thị thêm SOFT_DELETED kèm kiểm tra phục hồi FAT Bit 31.
        """
        self._require_mounted()
        assert self.vol_header is not None

        items: List[FileListItem] = []
        for e in self.entries:
            if e.status == EntryStatus.EMPTY:
                continue
            if e.status == EntryStatus.SOFT_DELETED and not show_deleted:
                continue

            expected_c = 0 if e.file_size == 0 else math.ceil(e.file_size / self.vol_header.cluster_size)
            if e.status == EntryStatus.SOFT_DELETED:
                rec_ok, rec_note, _ = self.check_soft_deleted_recoverable(e)
            else:
                rec_ok, rec_note = True, "ACTIVE"

            items.append(
                FileListItem(
                    file_id=e.file_id,
                    status=EntryStatus(e.status),
                    filename=e.filename,
                    file_size=e.file_size,
                    size_human=format_size(e.file_size),
                    attributes=e.attributes,
                    attributes_str=format_attributes(e.attributes),
                    key_mode=KeyMode(e.key_mode),
                    protection_str=format_protection(e.key_mode),
                    original_path=e.original_path,
                    modified_time=e.modified_time,
                    modified_str=filetime_to_str(e.modified_time),
                    deleted_time=e.deleted_time,
                    deleted_str=filetime_to_str(e.deleted_time) if e.deleted_time else "-",
                    first_cluster=e.first_cluster,
                    expected_clusters=expected_c,
                    recoverable=rec_ok,
                    recovery_note=rec_note,
                )
            )
        return items

    # ==========================================================================
    # CHỨC NĂNG 4: IMPORT TẬP TIN (ImportFile - Mục 4.4)
    # ==========================================================================

    def import_file(
        self,
        host_filepath: str | Path,
        custom_password: Optional[str] = None,
        force_critical: bool = False,
        target_filename: Optional[str] = None,
        allow_reuse_deleted_slot: bool = True,
    ) -> Dict[str, object]:
        """
        Nhập tập tin từ hệ thống Windows vào MyFS theo đúng 10 bước trong Mục 4.4:
          1. Kiểm tra tồn tại & giới hạn cứng 1000 MiB (ERR_FILE_EXCEEDS_1000MB).
          2. Tìm slot EMPTY trong 127 entries (hoặc tái sử dụng SOFT_DELETED cũ nhất; hết -> ERR_VOLUME_FULL_127).
          3. Kiểm tra trùng tên với các file ACTIVE.
          4. Đọc 4 thuộc tính Windows (R,H,S,A) + 3 mốc FILETIME + tách filename & original_path.
          5. Phân loại bảo mật: <= 100 MiB hoặc có custom_password/force_critical -> isCritical=1; ngược lại ClearText.
          6. Cấp phát cluster bằng Lazy Reclamation.
          7. Đọc từng chunk 64 KB -> mã hóa AES-256-CTR + cập nhật HMAC-SHA256 -> ghi vào MyFS.DRI.
          8. Lưu data_hmac, đồng bộ FAT và ghi nguyên tử MyFS.KEY.
        """
        self._require_mounted()
        assert self.vol_header is not None and self.key_header is not None and self.dri_path is not None

        src = Path(host_filepath).resolve()
        if not src.is_file():
            raise MyFSError(MyFSStatus.ERR_FILE_NOT_FOUND, f"Không tìm thấy tệp nguồn trên Windows: {src}")

        file_size = src.stat().st_size
        # Bước 2: KIỂM TRA GIỚI HẠN CỨNG 1000 MiB
        if file_size > self.vol_header.max_file_size:
            raise MyFSError(
                MyFSStatus.ERR_FILE_EXCEEDS_1000MB,
                f"Tập tin '{src.name}' có kích thước {format_size(file_size)} vượt giới hạn cứng 1000 MiB.",
            )

        filename = target_filename or src.name
        original_path = str(src.parent)

        # Bước 4: Kiểm tra trùng tên trong các tập tin đang ACTIVE
        for e in self.entries:
            if e.status == EntryStatus.ACTIVE and e.filename.lower() == filename.lower():
                raise MyFSError(
                    MyFSStatus.ERR_DUPLICATE_FILENAME,
                    f"Tập tin '{filename}' đã tồn tại trong Volume (ID={e.file_id}).",
                )

        # Bước 3: Tìm slot EMPTY trong 127 entries (hoặc SOFT_DELETED cũ nhất nếu cho phép)
        slot: Optional[MyFSFileEntry] = next((e for e in self.entries if e.status == EntryStatus.EMPTY), None)
        if slot is None and allow_reuse_deleted_slot:
            soft_list = [e for e in self.entries if e.status == EntryStatus.SOFT_DELETED]
            if soft_list:
                soft_list.sort(key=lambda e: (e.deleted_time, e.file_id))
                slot = soft_list[0]
                # Giải phóng chuỗi FAT xóa mềm cũ của slot bị tái sử dụng
                curr = slot.first_cluster
                visited = set()
                while 1 <= curr < len(self.fat) and curr not in visited:
                    visited.add(curr)
                    val = self.fat[curr]
                    if (val & FAT_SOFT_DELETED_FLAG) == 0:
                        break
                    self.fat[curr] = FAT_CLUSTER_FREE
                    if val == FAT_CLUSTER_DELETED_EOF:
                        break
                    curr = val & FAT_CLUSTER_INDEX_MASK
                slot.wipe_all()
        if slot is None:
            raise MyFSError(
                MyFSStatus.ERR_VOLUME_FULL_127,
                "Volume đã đầy toàn bộ 127 tập tin ACTIVE (giới hạn tối đa 127 file).",
            )

        # Bước 5: Đọc thuộc tính Windows (R, H, S, A) & 3 mốc thời gian FILETIME
        win_attr = get_windows_attributes(src)
        created_ft, modified_ft, accessed_ft = get_windows_file_times(src)

        # Bước 6: Phân loại bảo mật
        is_critical = (
            file_size <= self.vol_header.critical_threshold
            or custom_password is not None
            or force_critical
        )

        file_salt = b"\x00" * 16
        wrap_iv = b"\x00" * 16
        wrapped_fek = b"\x00" * 32
        wrap_hmac = b"\x00" * 32
        data_iv = b"\x00" * 16
        data_hmac = b"\x00" * 32
        k_data_enc = b""
        k_data_mac = b""

        if is_critical:
            win_attr |= MYFS_ATTR_CRITICAL
            fek = random_bytes(32)
            data_iv = random_bytes(16)
            wrap_iv = random_bytes(16)
            k_data_enc, k_data_mac = derive_file_subkeys(fek, slot.file_id)

            if custom_password is not None:
                key_mode = KeyMode.CUSTOM_PASSWORD
                file_salt = random_bytes(16)
                fkek = pbkdf2_hmac_sha256(custom_password, file_salt, self.key_header.kdf_iterations, dklen=64)
                wrapped_fek, wrap_hmac = wrap_key_etm(fkek[:32], fkek[32:], wrap_iv, fek)
            else:
                key_mode = KeyMode.MASTER_KEY
                def_enc, def_mac = _derive_default_wrap_pair(self._k_default_wrap_buf.read())
                wrapped_fek, wrap_hmac = wrap_key_etm(def_enc, def_mac, wrap_iv, fek)
        else:
            key_mode = KeyMode.CLEARTEXT

        # Bước 7: Cấp phát clusters bằng Lazy Reclamation
        cluster_size = self.vol_header.cluster_size
        needed_clusters = 0 if file_size == 0 else math.ceil(file_size / cluster_size)
        allocated, reclaimed_files = self.allocate_clusters(needed_clusters)

        # Bước 8: Đọc từng chunk 64 KB, mã hóa AES-256-CTR + tính HMAC-SHA256 & ghi xuống MyFS.DRI
        hmac_builder = FileDataHmacBuilder(k_data_mac, slot.file_id, file_size, data_iv) if is_critical else None
        bytes_written = 0
        with open(src, "rb") as f_in, open(self.dri_path, "r+b") as f_dri:
            for c_idx in allocated:
                chunk = f_in.read(cluster_size)
                if is_critical:
                    out_chunk = aes256_ctr_crypt(k_data_enc, data_iv, chunk, byte_offset=bytes_written)
                    assert hmac_builder is not None
                    hmac_builder.update(out_chunk)
                else:
                    out_chunk = chunk
                # Đệm 0x00 cho phần dư cuối cluster trên đĩa (không đưa padding vào HMAC hay file_size)
                padded_cluster = out_chunk.ljust(cluster_size, b"\x00")
                f_dri.seek(self._cluster_offset(c_idx))
                f_dri.write(padded_cluster)
                bytes_written += len(chunk)
            f_dri.flush()
            os.fsync(f_dri.fileno())

        # Bước 9: Kết thúc HMAC & ghi nhận Entry ACTIVE
        if is_critical and hmac_builder is not None:
            data_hmac = hmac_builder.digest()

        slot.status = EntryStatus.ACTIVE
        slot.attributes = win_attr
        slot.key_mode = key_mode
        slot.first_cluster = allocated[0] if allocated else 0
        slot.file_size = file_size
        slot.created_time = created_ft
        slot.modified_time = modified_ft
        slot.accessed_time = accessed_ft
        slot.deleted_time = 0
        slot.file_salt = file_salt
        slot.wrap_iv = wrap_iv
        slot.wrapped_fek = wrapped_fek
        slot.wrap_hmac = wrap_hmac
        slot.data_iv = data_iv
        slot.data_hmac = data_hmac
        slot.filename = filename
        slot.original_path = original_path

        # Bước 10: Đồng bộ bảng FAT ra MyFS.DRI & ghi nguyên tử MyFS.KEY
        self.save_metadata()

        return {
            "file_id": slot.file_id,
            "filename": filename,
            "original_path": original_path,
            "file_size": file_size,
            "attributes": format_attributes(win_attr),
            "protection": format_protection(key_mode),
            "is_critical": is_critical,
            "clusters_allocated": len(allocated),
            "reclaimed_files": reclaimed_files,
        }

    # ==========================================================================
    # HÀM GÁC CỔNG XÁC THỰC TRUY CẬP TẬP TIN QUAN TRỌNG (VerifyFileAccess - 4.6)
    # ==========================================================================

    def _unwrap_fek_with_master_cache(self, entry: MyFSFileEntry) -> bytes:
        """Giải bọc FEK của file key_mode == MASTER_KEY bằng K_Default_Wrap đang có trong RAM."""
        def_enc, def_mac = _derive_default_wrap_pair(self._k_default_wrap_buf.read())
        fek = unwrap_key_etm(def_enc, def_mac, entry.wrap_iv, entry.wrapped_fek, entry.wrap_hmac)
        if fek is None:
            raise MyFSError(MyFSStatus.ERR_CRYPTO_ERROR, "Không thể giải bọc FEK bằng K_Default_Wrap.")
        return fek

    def _unwrap_fek_with_custom_password(self, entry: MyFSFileEntry, file_password: Optional[str]) -> bytes:
        """Kiểm chứng mật khẩu riêng qua PBKDF2 + wrap_hmac và giải bọc FEK (key_mode == 2)."""
        assert self.key_header is not None
        if not file_password:
            raise MyFSError(
                MyFSStatus.ERR_WRONG_FILE_PASSWORD,
                f"Tập tin '{entry.filename}' được bảo vệ bằng mật khẩu riêng (CustomPass); cần cung cấp --file-password.",
            )
        fkek = pbkdf2_hmac_sha256(file_password, entry.file_salt, self.key_header.kdf_iterations, dklen=64)
        fek = unwrap_key_etm(fkek[:32], fkek[32:], entry.wrap_iv, entry.wrapped_fek, entry.wrap_hmac)
        if fek is None:
            raise MyFSError(
                MyFSStatus.ERR_WRONG_FILE_PASSWORD,
                f"Sai mật khẩu tập tin cho '{entry.filename}' (xác thực wrap_hmac thất bại).",
            )
        return fek

    def verify_file_access(self, entry: MyFSFileEntry, auth_password: Optional[str]) -> Optional[bytes]:
        """
        Hàm gác cổng VerifyFileAccess theo Mục 4.6:
          - Nếu key_mode == CLEARTEXT: trả về None (cho phép vì Volume đã mở).
          - Nếu key_mode == MASTER_KEY: BẮT BUỘC nhập lại đúng Master Password & kiểm chứng master_key_hmac.
          - Nếu key_mode == CUSTOM_PASSWORD: kiểm chứng auth_password qua PBKDF2 + wrap_hmac.
        Trả về FEK (32 bytes) nếu xác thực thành công.
        """
        self._require_mounted()
        assert self.key_header is not None

        if not entry.is_critical or entry.key_mode == KeyMode.CLEARTEXT:
            return None

        if entry.key_mode == KeyMode.MASTER_KEY:
            if not auth_password:
                raise MyFSError(
                    MyFSStatus.ERR_WRONG_MASTER_PASSWORD,
                    f"Thao tác trên tập tin isCritical '{entry.filename}' (MasterKey) yêu cầu xác nhận lại Master Password.",
                )
            kek = pbkdf2_hmac_sha256(
                auth_password,
                self.key_header.master_salt,
                self.key_header.kdf_iterations,
                dklen=64,
            )
            mk = unwrap_key_etm(
                kek[:32],
                kek[32:],
                self.key_header.master_wrap_iv,
                self.key_header.wrapped_master_key,
                self.key_header.master_key_hmac,
            )
            if mk is None:
                raise MyFSError(
                    MyFSStatus.ERR_WRONG_MASTER_PASSWORD,
                    "Xác thực lại Master Password thất bại (master_key_hmac không khớp).",
                )
            return self._unwrap_fek_with_master_cache(entry)

        if entry.key_mode == KeyMode.CUSTOM_PASSWORD:
            return self._unwrap_fek_with_custom_password(entry, auth_password)

        raise MyFSError(MyFSStatus.ERR_INVALID_STATE, f"key_mode không hợp lệ: {entry.key_mode}")

    def _verify_file_data_hmac(self, entry: MyFSFileEntry, fek: bytes, chain: List[int]) -> None:
        """Đọc toàn bộ ciphertext theo chuỗi FAT và đối chiếu HMAC-SHA256 với entry.data_hmac."""
        assert self.vol_header is not None and self.dri_path is not None
        _, k_data_mac = derive_file_subkeys(fek, entry.file_id)
        hmac_builder = FileDataHmacBuilder(k_data_mac, entry.file_id, entry.file_size, entry.data_iv)
        cluster_size = self.vol_header.cluster_size
        remaining = entry.file_size

        with open(self.dri_path, "rb") as f_dri:
            for c_idx in chain:
                take = min(remaining, cluster_size)
                f_dri.seek(self._cluster_offset(c_idx))
                cipher_chunk = f_dri.read(take)
                hmac_builder.update(cipher_chunk)
                remaining -= take

        if not constant_time_equal(hmac_builder.digest(), entry.data_hmac):
            raise MyFSError(
                MyFSStatus.ERR_DATA_CORRUPTED,
                f"CẢNH BÁO TOÀN VẸN: Nội dung tập tin '{entry.filename}' bị hỏng hoặc bị giả mạo "
                f"(data_hmac không khớp) -> Dừng thao tác!",
            )

    # ==========================================================================
    # CHỨC NĂNG 5: EXPORT TẬP TIN (ExportFile - Mục 4.5)
    # ==========================================================================

    def export_file(
        self,
        identifier: int | str,
        restore_original: bool = False,
        custom_dir: str | Path | None = None,
        file_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Xuất tập tin ACTIVE ra hệ thống Windows theo Mục 4.5:
          - Kiểm tra mật khẩu file (nếu key_mode == 2).
          - Kiểm tra toàn vẹn HMAC-SHA256 TRƯỚC khi tạo tệp đích (ERR_DATA_CORRUPTED).
          - Hỗ trợ 2 đích xuất: RESTORE_ORIGINAL (tự tạo thư mục cha nếu thiếu) hoặc CUSTOM_DIR.
          - Giải mã luồng AES-256-CTR, cắt đúng file_size byte.
          - Khôi phục 3 mốc FILETIME (SetFileTime) và 4 thuộc tính R/H/S/A (SetFileAttributesW).
        """
        self._require_mounted()
        assert self.vol_header is not None and self.dri_path is not None

        if not restore_original and not custom_dir:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_ARGS,
                "Cần chọn chế độ --restore-original hoặc chỉ định thư mục đích --out-dir.",
            )

        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        chain = self._walk_active_chain(entry)

        k_data_enc = b""
        if entry.is_critical:
            if entry.key_mode == KeyMode.MASTER_KEY:
                fek = self._unwrap_fek_with_master_cache(entry)
            elif entry.key_mode == KeyMode.CUSTOM_PASSWORD:
                fek = self._unwrap_fek_with_custom_password(entry, file_password)
            else:
                raise MyFSError(MyFSStatus.ERR_INVALID_STATE, "Trạng thái khóa không nhất quán.")
            # Kiểm tra toàn vẹn Encrypt-then-MAC TRƯỚC khi xuất dữ liệu ra đĩa host
            self._verify_file_data_hmac(entry, fek, chain)
            k_data_enc, _ = derive_file_subkeys(fek, entry.file_id)

        # Bước 3: Xác định đường dẫn đích và tạo thư mục cha nếu cần
        dest_dir = Path(entry.original_path) if restore_original else Path(custom_dir)  # type: ignore[arg-type]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = dest_dir / entry.filename

        # Nếu tệp đích cũ tồn tại và đang ReadOnly, tạm gỡ ReadOnly để ghi đè
        if dest_file.exists():
            set_windows_attributes(dest_file, 0x20)

        # Bước 4: Đọc từng cluster, giải mã (nếu isCritical) và cắt đúng file_size byte
        cluster_size = self.vol_header.cluster_size
        remaining = entry.file_size
        offset = 0
        with open(self.dri_path, "rb") as f_dri, open(dest_file, "wb") as f_out:
            for c_idx in chain:
                take = min(remaining, cluster_size)
                f_dri.seek(self._cluster_offset(c_idx))
                raw_chunk = f_dri.read(take)
                if entry.is_critical:
                    plain_chunk = aes256_ctr_crypt(k_data_enc, entry.data_iv, raw_chunk, byte_offset=offset)
                else:
                    plain_chunk = raw_chunk
                f_out.write(plain_chunk)
                offset += take
                remaining -= take
            f_out.flush()
            os.fsync(f_out.fileno())

        # Bước 5: Phục hồi 3 mốc FILETIME và 4 thuộc tính Windows R/H/S/A (loại bỏ bit isCritical 0x80)
        set_windows_file_times(dest_file, entry.created_time, entry.modified_time, entry.accessed_time)
        set_windows_attributes(dest_file, entry.attributes & MYFS_ATTR_WIN_MASK)

        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "output_path": str(dest_file),
            "file_size": entry.file_size,
            "hmac_verified": entry.is_critical,
            "restored_attributes": format_attributes(entry.attributes & MYFS_ATTR_WIN_MASK),
        }

    # ==========================================================================
    # CHỨC NĂNG 6: QUẢN LÝ MẬT KHẨU, isCritical & THUỘC TÍNH (Mục 3.2 & 4.6)
    # ==========================================================================

    def change_file_password(
        self,
        identifier: int | str,
        auth_password: str,
        new_password: str,
    ) -> Dict[str, object]:
        """
        Đổi mật khẩu (hoặc chuyển từ MasterKey -> CustomPass) tức thì O(1) mà KHÔNG cần
        mã hóa lại dữ liệu trong MyFS.DRI (nhờ Envelope Encryption - Mục 3.2 & 4.6).
        """
        self._require_mounted()
        assert self.key_header is not None
        if not new_password:
            raise MyFSError(MyFSStatus.ERR_INVALID_ARGS, "Mật khẩu mới không được để trống.")

        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        if not entry.is_critical or entry.key_mode == KeyMode.CLEARTEXT:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_STATE,
                f"Tập tin '{entry.filename}' đang ở chế độ ClearText; hãy bật isCritical trước.",
            )

        old_mode = KeyMode(entry.key_mode)
        fek = self.verify_file_access(entry, auth_password)
        assert fek is not None

        # Sinh file_salt và wrap_iv mới, bọc lại FEK cũ bằng mật khẩu mới
        entry.file_salt = random_bytes(16)
        entry.wrap_iv = random_bytes(16)
        fkek = pbkdf2_hmac_sha256(new_password, entry.file_salt, self.key_header.kdf_iterations, dklen=64)
        entry.wrapped_fek, entry.wrap_hmac = wrap_key_etm(fkek[:32], fkek[32:], entry.wrap_iv, fek)
        entry.key_mode = KeyMode.CUSTOM_PASSWORD

        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "old_protection": format_protection(old_mode),
            "new_protection": format_protection(entry.key_mode),
            "reencrypted_data": False,
        }

    def enable_critical(
        self,
        identifier: int | str,
        custom_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Bật thuộc tính isCritical cho tập tin đang ở chế độ ClearText (Mục 3.2 & 4.6):
        Sinh FEK mới, mã hóa tại chỗ (in-place AES-256-CTR) từng cluster 64 KB trong MyFS.DRI,
        tính data_hmac và bọc FEK bằng K_Default_Wrap hoặc custom_password.
        """
        self._require_mounted()
        assert self.vol_header is not None and self.key_header is not None and self.dri_path is not None

        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        if entry.is_critical or entry.key_mode != KeyMode.CLEARTEXT:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_STATE,
                f"Tập tin '{entry.filename}' đã ở trạng thái isCritical.",
            )

        chain = self._walk_active_chain(entry)
        fek = random_bytes(32)
        data_iv = random_bytes(16)
        wrap_iv = random_bytes(16)
        k_data_enc, k_data_mac = derive_file_subkeys(fek, entry.file_id)

        # Mã hóa tại chỗ từng cluster trong MyFS.DRI
        hmac_builder = FileDataHmacBuilder(k_data_mac, entry.file_id, entry.file_size, data_iv)
        cluster_size = self.vol_header.cluster_size
        remaining = entry.file_size
        offset = 0

        with open(self.dri_path, "r+b") as f_dri:
            for c_idx in chain:
                take = min(remaining, cluster_size)
                pos = self._cluster_offset(c_idx)
                f_dri.seek(pos)
                plain_chunk = f_dri.read(take)
                cipher_chunk = aes256_ctr_crypt(k_data_enc, data_iv, plain_chunk, byte_offset=offset)
                hmac_builder.update(cipher_chunk)
                f_dri.seek(pos)
                f_dri.write(cipher_chunk.ljust(cluster_size, b"\x00"))
                offset += take
                remaining -= take
            f_dri.flush()
            os.fsync(f_dri.fileno())

        if custom_password:
            entry.key_mode = KeyMode.CUSTOM_PASSWORD
            entry.file_salt = random_bytes(16)
            fkek = pbkdf2_hmac_sha256(custom_password, entry.file_salt, self.key_header.kdf_iterations, dklen=64)
            entry.wrapped_fek, entry.wrap_hmac = wrap_key_etm(fkek[:32], fkek[32:], wrap_iv, fek)
        else:
            entry.key_mode = KeyMode.MASTER_KEY
            entry.file_salt = b"\x00" * 16
            def_enc, def_mac = _derive_default_wrap_pair(self._k_default_wrap_buf.read())
            entry.wrapped_fek, entry.wrap_hmac = wrap_key_etm(def_enc, def_mac, wrap_iv, fek)

        entry.wrap_iv = wrap_iv
        entry.data_iv = data_iv
        entry.data_hmac = hmac_builder.digest()
        entry.attributes |= MYFS_ATTR_CRITICAL

        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "attributes": format_attributes(entry.attributes),
            "protection": format_protection(entry.key_mode),
        }

    def disable_critical(
        self,
        identifier: int | str,
        auth_password: str,
    ) -> Dict[str, object]:
        """
        Tắt isCritical (về ClearText) theo Mục 3.2 & 4.6:
        Bắt buộc qua VerifyFileAccess -> kiểm tra data_hmac toàn vẹn -> giải mã tại chỗ
        từng cluster về ClearText -> xóa trắng toàn bộ trường khóa/HMAC -> lưu MyFS.KEY.
        """
        self._require_mounted()
        assert self.vol_header is not None and self.dri_path is not None

        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        if not entry.is_critical or entry.key_mode == KeyMode.CLEARTEXT:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_STATE,
                f"Tập tin '{entry.filename}' vốn đang là ClearText.",
            )

        fek = self.verify_file_access(entry, auth_password)
        assert fek is not None
        chain = self._walk_active_chain(entry)
        self._verify_file_data_hmac(entry, fek, chain)

        k_data_enc, _ = derive_file_subkeys(fek, entry.file_id)
        cluster_size = self.vol_header.cluster_size
        remaining = entry.file_size
        offset = 0

        with open(self.dri_path, "r+b") as f_dri:
            for c_idx in chain:
                take = min(remaining, cluster_size)
                pos = self._cluster_offset(c_idx)
                f_dri.seek(pos)
                cipher_chunk = f_dri.read(take)
                plain_chunk = aes256_ctr_crypt(k_data_enc, entry.data_iv, cipher_chunk, byte_offset=offset)
                f_dri.seek(pos)
                f_dri.write(plain_chunk.ljust(cluster_size, b"\x00"))
                offset += take
                remaining -= take
            f_dri.flush()
            os.fsync(f_dri.fileno())

        entry.clear_crypto_fields()
        entry.key_mode = KeyMode.CLEARTEXT
        entry.attributes &= ~MYFS_ATTR_CRITICAL
        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "attributes": format_attributes(entry.attributes),
            "protection": format_protection(entry.key_mode),
        }

    def set_file_attributes(
        self,
        identifier: int | str,
        win_attrs: int,
        auth_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Sửa 4 thuộc tính Windows (R, H, S, A) theo Mục 3.2:
        Nếu tập tin đang có isCritical == 1, BẮT BUỘC xác thực qua VerifyFileAccess trước!
        """
        self._require_mounted()
        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        if entry.is_critical:
            self.verify_file_access(entry, auth_password)

        old_str = format_attributes(entry.attributes)
        critical_bit = entry.attributes & MYFS_ATTR_CRITICAL
        entry.attributes = (win_attrs & MYFS_ATTR_WIN_MASK) | critical_bit
        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "old_attributes": old_str,
            "new_attributes": format_attributes(entry.attributes),
        }

    def change_master_password(self, old_master_password: str, new_master_password: str) -> Dict[str, object]:
        """
        Đổi Master Password của Volume tức thì O(1) nhờ Envelope Encryption (Mục 3.1):
        Chỉ bọc lại Master_Key 32-byte bằng KEK_Master mới mà không mã hóa lại dữ liệu hay bảng entry.
        """
        self._require_mounted()
        assert self.key_header is not None
        if not new_master_password:
            raise MyFSError(MyFSStatus.ERR_INVALID_ARGS, "Master Password mới không được để trống.")

        old_kek = pbkdf2_hmac_sha256(
            old_master_password,
            self.key_header.master_salt,
            self.key_header.kdf_iterations,
            dklen=64,
        )
        verified_mk = unwrap_key_etm(
            old_kek[:32],
            old_kek[32:],
            self.key_header.master_wrap_iv,
            self.key_header.wrapped_master_key,
            self.key_header.master_key_hmac,
        )
        if verified_mk is None:
            raise MyFSError(
                MyFSStatus.ERR_WRONG_MASTER_PASSWORD,
                "Master Password cũ không đúng (master_key_hmac không khớp).",
            )

        new_salt = random_bytes(32)
        new_iv = random_bytes(16)
        new_kek = pbkdf2_hmac_sha256(new_master_password, new_salt, self.key_header.kdf_iterations, dklen=64)
        new_wrapped_mk, new_mk_hmac = wrap_key_etm(new_kek[:32], new_kek[32:], new_iv, verified_mk)

        self.key_header.master_salt = new_salt
        self.key_header.master_wrap_iv = new_iv
        self.key_header.wrapped_master_key = new_wrapped_mk
        self.key_header.master_key_hmac = new_mk_hmac

        self.save_metadata()
        return {
            "volume_uuid": format_uuid(self.key_header.volume_uuid),
            "kdf_iterations": self.key_header.kdf_iterations,
            "reencrypted_data": False,
        }

    # ==========================================================================
    # CHỨC NĂNG 7: XÓA MỀM, PHỤC HỒI & XÓA VĨNH VIỄN (Mục 4.7)
    # ==========================================================================

    def soft_delete(
        self,
        identifier: int | str,
        auth_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Xóa mềm có thể phục hồi (Mục 4.7A):
          - Nếu isCritical == 1: yêu cầu VerifyFileAccess.
          - Đặt status = SOFT_DELETED, ghi deleted_time.
          - Bật Bit 31 (0x80000000) trên toàn bộ chuỗi FAT của file. KHÔNG đụng dữ liệu .DRI.
        """
        self._require_mounted()
        entry = self._find_entry(identifier, (EntryStatus.ACTIVE,))
        if entry.is_critical:
            self.verify_file_access(entry, auth_password)

        chain = self._walk_active_chain(entry)
        for c_idx in chain:
            self.fat[c_idx] |= FAT_SOFT_DELETED_FLAG

        entry.status = EntryStatus.SOFT_DELETED
        entry.deleted_time = current_windows_filetime()
        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "filename": entry.filename,
            "soft_deleted_clusters": len(chain),
            "deleted_time": filetime_to_str(entry.deleted_time),
        }

    def recover_file(
        self,
        identifier: int | str,
        auth_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Phục hồi tập tin đã xóa mềm (Mục 4.7C):
          1. Tìm Entry SOFT_DELETED.
          2. Quét chuỗi FAT kiểm tra mọi cluster đều giữ Bit 31 & khớp số cluster kỳ vọng.
          3. Nếu isCritical == 1: chạy kiểm tra toàn vẹn HMAC-SHA256 trên chuỗi dữ liệu.
          4. Xóa Bit 31 trên toàn bộ chuỗi FAT, đặt status = ACTIVE (tự đổi tên nếu trùng).
        """
        self._require_mounted()
        entry = self._find_entry(identifier, (EntryStatus.SOFT_DELETED,))
        ok, reason, chain = self.check_soft_deleted_recoverable(entry)
        if not ok:
            raise MyFSError(
                MyFSStatus.ERR_NOT_RECOVERABLE,
                f"Không thể phục hồi '{entry.filename}': {reason}",
            )

        # Kiểm tra toàn vẹn HMAC-SHA256 nếu là tập tin quan trọng
        if entry.is_critical:
            if entry.key_mode == KeyMode.MASTER_KEY:
                fek = self._unwrap_fek_with_master_cache(entry)
            else:
                fek = self._unwrap_fek_with_custom_password(entry, auth_password)
            self._verify_file_data_hmac(entry, fek, chain)

        # Xóa Bit 31 trên toàn bộ chuỗi FAT để khôi phục thành chuỗi ACTIVE
        for c_idx in chain:
            self.fat[c_idx] &= FAT_CLUSTER_INDEX_MASK

        # Tự động đổi tên nếu trùng tên với một tập tin đang ACTIVE
        active_names = {e.filename.lower() for e in self.entries if e.status == EntryStatus.ACTIVE}
        original_name = entry.filename
        renamed = False
        if entry.filename.lower() in active_names:
            p = Path(entry.filename)
            idx = 1
            while True:
                candidate = f"{p.stem}_recovered_{idx}{p.suffix}"
                if candidate.lower() not in active_names:
                    entry.filename = candidate
                    renamed = True
                    break
                idx += 1

        entry.status = EntryStatus.ACTIVE
        entry.deleted_time = 0
        self.save_metadata()
        return {
            "file_id": entry.file_id,
            "original_filename": original_name,
            "recovered_filename": entry.filename,
            "renamed": renamed,
            "clusters_restored": len(chain),
            "hmac_verified": entry.is_critical,
        }

    def permanent_delete(
        self,
        identifier: int | str,
        auth_password: Optional[str] = None,
    ) -> Dict[str, object]:
        """
        Xóa vĩnh viễn không thể phục hồi (Mục 4.7D):
          1. Nếu isCritical == 1: bắt buộc VerifyFileAccess.
          2. Duyệt từng cluster: ghi đè toàn bộ 64 KB bằng dữ liệu ngẫu nhiên (CSPRNG),
             sau đó ghi đè tiếp 1 lượt toàn byte 0x00 và gọi fsync().
          3. Gán FAT[c] = 0x00000000.
          4. Xóa trắng toàn bộ 1024 bytes Entry (Cryptographic Erasure hủy wrapped_fek).
          5. Lưu FAT và mã hóa ghi lại MyFS.KEY.
        """
        self._require_mounted()
        assert self.vol_header is not None and self.dri_path is not None

        entry = self._find_entry(identifier, (EntryStatus.ACTIVE, EntryStatus.SOFT_DELETED))
        if entry.is_critical:
            self.verify_file_access(entry, auth_password)

        # Thu thập chuỗi cluster (hỗ trợ wipe cả file ACTIVE lẫn file đang SOFT_DELETED)
        chain: List[int] = []
        if entry.status == EntryStatus.ACTIVE:
            chain = self._walk_active_chain(entry)
        else:
            curr = entry.first_cluster
            visited = set()
            while 1 <= curr < len(self.fat) and curr not in visited:
                visited.add(curr)
                val = self.fat[curr]
                if (val & FAT_SOFT_DELETED_FLAG) == 0:
                    break
                chain.append(curr)
                if val == FAT_CLUSTER_DELETED_EOF:
                    break
                curr = val & FAT_CLUSTER_INDEX_MASK

        cluster_size = self.vol_header.cluster_size
        zero_block = b"\x00" * cluster_size

        # Ghi đè 2 lượt (Pass 1: Random CSPRNG, Pass 2: 0x00) + fsync() xuống đĩa vật lý
        with open(self.dri_path, "r+b") as f_dri:
            for c_idx in chain:
                pos = self._cluster_offset(c_idx)
                f_dri.seek(pos)
                f_dri.write(random_bytes(cluster_size))
                f_dri.flush()
                os.fsync(f_dri.fileno())

                f_dri.seek(pos)
                f_dri.write(zero_block)
                f_dri.flush()
                os.fsync(f_dri.fileno())
                self.fat[c_idx] = FAT_CLUSTER_FREE

        wiped_name = entry.filename
        wiped_id = entry.file_id
        # Xóa trắng 1024 bytes của Entry (Cryptographic Erasure)
        entry.wipe_all()
        self.save_metadata()
        return {
            "file_id": wiped_id,
            "filename": wiped_name,
            "clusters_wiped": len(chain),
            "passes": "2-Pass (CSPRNG Random + 0x00 + Cryptographic Erasure)",
        }
