# -*- coding: utf-8 -*-
"""
myfs/types.py
-------------
Định nghĩa toàn bộ hằng số, cấu trúc nhị phân on-disk (Little-Endian, đóng gói chặt 1-byte),
giá trị bảng FAT hỗ trợ Soft-Delete (Bit 31), bitmask thuộc tính Windows + isCritical
và bảng mã lỗi chuẩn của hệ thống tập tin MyFS v1.0 (theo Mục 2 & Mục 4 của MyFS.md).
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from enum import IntEnum


# ==============================================================================
# 1. HẰNG SỐ HÌNH HỌC & GIỚI HẠN HỆ THỐNG (Mục 2.1 & 2.3)
# ==============================================================================

MYFS_DRI_MAGIC: bytes = b"MYFSDRI1"
MYFS_KEY_MAGIC: bytes = b"MYFSKEY1"
MYFS_VERSION_1_0: int = 0x0100

MYFS_DEFAULT_CLUSTER_SIZE: int = 65536           # 64 KiB / Cluster
MYFS_MAX_FILES: int = 127                        # Tối đa 127 tập tin / Volume
MYFS_MAX_FILE_SIZE: int = 1_048_576_000          # Giới hạn cứng 1000 MiB (1,048,576,000 bytes)
MYFS_CRITICAL_THRESHOLD: int = 104_857_600       # Ngưỡng tự động isCritical = 100 MiB (104,857,600 bytes)

MYFS_VOLUME_HEADER_SIZE: int = 512               # Đúng 512 Bytes
MYFS_EMBEDDED_KEY_OFFSET: int = 512              # 0x0200 (chế độ Standalone)
MYFS_EMBEDDED_KEY_REGION: int = 131_072          # Căn lề vùng Embedded KEY 128 KiB

MYFS_KEY_HEADER_SIZE: int = 256                  # Đúng 256 Bytes
MYFS_FILE_ENTRY_SIZE: int = 1024                 # Đúng 1024 Bytes / Entry
MYFS_ENTRY_TABLE_SIZE: int = MYFS_MAX_FILES * MYFS_FILE_ENTRY_SIZE  # 130,048 Bytes
MYFS_GLOBAL_HMAC_SIZE: int = 32                  # Đúng 32 Bytes (HMAC-SHA256)
MYFS_KEY_FILE_TOTAL_SIZE: int = (
    MYFS_KEY_HEADER_SIZE + MYFS_ENTRY_TABLE_SIZE + MYFS_GLOBAL_HMAC_SIZE
)  # Chính xác 130,336 Bytes

MYFS_DEFAULT_KDF_ITERATIONS: int = 600_000       # PBKDF2-HMAC-SHA256 mặc định 600,000 vòng


# ==============================================================================
# 2. CÁC GIÁ TRỊ BẢNG FAT HỖ TRỢ XÓA MỀM (Soft-Delete FAT - Mục 2.2)
# ==============================================================================

FAT_CLUSTER_FREE: int = 0x00000000               # Cluster trống hoàn toàn
FAT_MEDIA_DESCRIPTOR: int = 0x0FFFFFF8           # Giá trị dự phòng đặt tại FAT[0]
FAT_CLUSTER_ACTIVE_EOF: int = 0x0FFFFFFF         # Cluster cuối của tập tin ACTIVE
FAT_SOFT_DELETED_FLAG: int = 0x80000000          # Bit 31 đánh dấu xóa mềm (giữ liên kết cluster)
FAT_CLUSTER_DELETED_EOF: int = 0x8FFFFFFF        # Cluster cuối của tập tin SOFT_DELETED
FAT_CLUSTER_INDEX_MASK: int = 0x7FFFFFFF         # Mặt nạ tách chỉ số cluster kế tiếp


# ==============================================================================
# 3. ENUM CHẾ ĐỘ VOLUME, TRẠNG THÁI ENTRY, CHẾ ĐỘ KHÓA & BITMASK THUỘC TÍNH
# ==============================================================================

class VolumeMode(IntEnum):
    """Chế độ hoạt động lưu trữ của Volume MyFS."""
    DUAL_DISK = 0             # Tách 2 đĩa: MyFS.DRI (Cloud) + MyFS.KEY (Removable USB)
    STANDALONE_EMBEDDED = 1   # Giản lược: nhúng MyFS.KEY ngay trong MyFS.DRI tại offset 512


class EntryStatus(IntEnum):
    """Trạng thái của một ô (slot) trong bảng 127 tập tin."""
    EMPTY = 0                 # Ô trống
    ACTIVE = 1                # Tập tin đang hoạt động
    SOFT_DELETED = 2          # Tập tin đã xóa mềm (có thể phục hồi nếu chuỗi FAT Bit 31 nguyên vẹn)


class KeyMode(IntEnum):
    """Chế độ bảo vệ mật mã của từng tập tin."""
    CLEARTEXT = 0             # Không mã hóa (isCritical = 0)
    MASTER_KEY = 1            # Mã hóa bằng FEK bọc bởi K_Default_Wrap (từ Master Key)
    CUSTOM_PASSWORD = 2       # Mã hóa bằng FEK bọc bởi mật khẩu riêng của tập tin


# Bitmask 4 thuộc tính Windows (tương thích GetFileAttributesW) + bit isCritical nội bộ
MYFS_ATTR_READONLY: int = 0x01   # Bit 0 (R): FILE_ATTRIBUTE_READONLY
MYFS_ATTR_HIDDEN: int = 0x02     # Bit 1 (H): FILE_ATTRIBUTE_HIDDEN
MYFS_ATTR_SYSTEM: int = 0x04     # Bit 2 (S): FILE_ATTRIBUTE_SYSTEM
MYFS_ATTR_ARCHIVE: int = 0x20    # Bit 5 (A): FILE_ATTRIBUTE_ARCHIVE
MYFS_ATTR_CRITICAL: int = 0x80   # Bit 7 (C): Thuộc tính nội bộ isCritical của MyFS
MYFS_ATTR_WIN_MASK: int = 0x27   # Mặt nạ lọc 4 bit Windows hợp lệ (R | H | S | A)


# ==============================================================================
# 4. MÃ LỖI CHUẨN & NGOẠI LỆ HỆ THỐNG (Mục 4 trong MyFS.md)
# ==============================================================================

class MyFSStatus(IntEnum):
    """Bảng mã lỗi chuẩn được quy định xuyên suốt bản thiết kế MyFS.md."""
    OK = 0
    ERR_INVALID_ARGS = 1
    ERR_IO_ERROR = 2
    ERR_CRYPTO_ERROR = 3
    ERR_INVALID_MAGIC = 4
    ERR_HEADER_CRC_MISMATCH = 5
    ERR_MISSING_DISK = 6              # Thiếu MyFS.DRI hoặc MyFS.KEY ở chế độ Dual-Disk
    ERR_VOLUME_MISMATCH = 7           # volume_uuid giữa MyFS.DRI và MyFS.KEY không khớp
    ERR_WRONG_MASTER_PASSWORD = 8     # Sai Master Password (master_key_hmac không khớp)
    ERR_METADATA_TAMPERED = 9         # Global HMAC-SHA256 của MyFS.KEY không khớp
    ERR_NOT_MOUNTED = 10              # Volume chưa được mở/xác thực
    ERR_FILE_EXCEEDS_1000MB = 11      # Tập tin vượt giới hạn cứng 1000 MiB
    ERR_VOLUME_FULL_127 = 12          # Đã dùng hết cả 127 slot tập tin ACTIVE
    ERR_DISK_FULL = 13                # Hết cluster trống kể cả sau Lazy Reclamation
    ERR_DUPLICATE_FILENAME = 14       # Trùng tên tập tin đang ACTIVE
    ERR_FILE_NOT_FOUND = 15           # Không tìm thấy tập tin theo ID hoặc tên
    ERR_WRONG_FILE_PASSWORD = 16      # Sai mật khẩu riêng của tập tin (wrap_hmac không khớp)
    ERR_DATA_CORRUPTED = 17           # Sai lệch data_hmac (Encrypt-then-MAC) -> dữ liệu bị sửa/hỏng
    ERR_NOT_RECOVERABLE = 18          # Tập tin xóa mềm đã mất chuỗi FAT Bit 31 hoặc hỏng HMAC
    ERR_INVALID_STATE = 19            # Chuyển đổi trạng thái isCritical / mật khẩu không hợp lệ


class MyFSError(Exception):
    """Ngoại lệ mang mã lỗi MyFSStatus và thông điệp chi tiết tiếng Việt."""
    def __init__(self, status: MyFSStatus, message: str):
        self.status = status
        self.message = message
        super().__init__(f"[{status.name}] {message}")


# ==============================================================================
# 5. ĐỊNH DẠNG ĐÓNG GÓI NHỊ PHÂN STRUCT (Little-Endian, pack(1))
# ==============================================================================

# MyFSVolumeHeader (512 Bytes):
#   magic(8s), version(H), volume_mode(H), cluster_size(I), volume_uuid(16s),
#   total_clusters(Q), fat_offset(Q), fat_size_bytes(Q), data_offset(Q),
#   key_embedded_offset(Q), key_embedded_size(I), max_files(I),
#   max_file_size(Q), critical_threshold(Q), header_crc32(I), reserved(412s)
VOLUME_HEADER_FMT = "<8sHHI16sQQQQQIIQQI412s"
VOLUME_HEADER_CRC_OFFSET = 96

# MyFSKeyHeader (256 Bytes):
#   magic(8s), version(H), flags(H), kdf_iterations(I), volume_uuid(16s),
#   master_salt(32s), master_wrap_iv(16s), wrapped_master_key(32s),
#   master_key_hmac(32s), table_iv(16s), reserved(96s)
KEY_HEADER_FMT = "<8sHHI16s32s16s32s32s16s96s"

# MyFSFileEntry (1024 Bytes):
#   [48B quản lý]: file_id(B), status(B), attributes(B), key_mode(B),
#                  first_cluster(I), file_size(Q), created_time(Q),
#                  modified_time(Q), accessed_time(Q), deleted_time(Q)
#   [144B mật mã]: file_salt(16s), wrap_iv(16s), wrapped_fek(32s),
#                  wrap_hmac(32s), data_iv(16s), data_hmac(32s)
#   [768B danh tính]: filename(256s), original_path(512s)
#   [64B dự phòng]: reserved(64s)
FILE_ENTRY_FMT = "<BBBBIQQQQQ16s16s32s32s16s32s256s512s64s"

# Xác minh kích thước nhị phân tuyệt đối ngay khi import mô-đun
assert struct.calcsize(VOLUME_HEADER_FMT) == MYFS_VOLUME_HEADER_SIZE == 512
assert struct.calcsize("<8sHHI16sQQQQQIIQQ") == VOLUME_HEADER_CRC_OFFSET == 96
assert struct.calcsize(KEY_HEADER_FMT) == MYFS_KEY_HEADER_SIZE == 256
assert struct.calcsize(FILE_ENTRY_FMT) == MYFS_FILE_ENTRY_SIZE == 1024
assert MYFS_KEY_FILE_TOTAL_SIZE == 130_336


def _pack_cstr(text: str, max_bytes: int) -> bytes:
    """Chuyển chuỗi UTF-8 sang mảng byte cố định, đảm bảo kết thúc bằng null (\\x00)."""
    raw = text.encode("utf-8")[: max_bytes - 1]
    return raw.ljust(max_bytes, b"\x00")


def _unpack_cstr(raw: bytes) -> str:
    """Đọc chuỗi UTF-8 null-terminated từ mảng byte kích thước cố định."""
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


@dataclass
class MyFSVolumeHeader:
    """Cấu trúc Volume Header (đúng 512 Bytes) nằm ở offset 0x0000 của MyFS.DRI."""
    magic: bytes = MYFS_DRI_MAGIC
    version: int = MYFS_VERSION_1_0
    volume_mode: int = VolumeMode.DUAL_DISK
    cluster_size: int = MYFS_DEFAULT_CLUSTER_SIZE
    volume_uuid: bytes = b"\x00" * 16
    total_clusters: int = 0
    fat_offset: int = 0
    fat_size_bytes: int = 0
    data_offset: int = 0
    key_embedded_offset: int = 0
    key_embedded_size: int = 0
    max_files: int = MYFS_MAX_FILES
    max_file_size: int = MYFS_MAX_FILE_SIZE
    critical_threshold: int = MYFS_CRITICAL_THRESHOLD
    header_crc32: int = 0
    reserved: bytes = field(default_factory=lambda: b"\x00" * 412)

    def compute_crc32(self) -> int:
        """Tính CRC32 (IEEE 802.3) trên đúng 96 byte đầu của Volume Header."""
        prefix96 = struct.pack(
            "<8sHHI16sQQQQQIIQQ",
            self.magic,
            self.version,
            int(self.volume_mode),
            self.cluster_size,
            self.volume_uuid,
            self.total_clusters,
            self.fat_offset,
            self.fat_size_bytes,
            self.data_offset,
            self.key_embedded_offset,
            self.key_embedded_size,
            self.max_files,
            self.max_file_size,
            self.critical_threshold,
        )
        return zlib.crc32(prefix96) & 0xFFFFFFFF

    def pack(self, update_crc: bool = True) -> bytes:
        """Đóng gói Volume Header thành đúng 512 bytes (Little-Endian)."""
        if update_crc:
            self.header_crc32 = self.compute_crc32()
        return struct.pack(
            VOLUME_HEADER_FMT,
            self.magic,
            self.version,
            int(self.volume_mode),
            self.cluster_size,
            self.volume_uuid,
            self.total_clusters,
            self.fat_offset,
            self.fat_size_bytes,
            self.data_offset,
            self.key_embedded_offset,
            self.key_embedded_size,
            self.max_files,
            self.max_file_size,
            self.critical_threshold,
            self.header_crc32,
            self.reserved[:412].ljust(412, b"\x00"),
        )

    @classmethod
    def unpack(cls, data: bytes) -> "MyFSVolumeHeader":
        """Giải mã 512 bytes nhị phân thành đối tượng MyFSVolumeHeader."""
        if len(data) != MYFS_VOLUME_HEADER_SIZE:
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Volume Header không đủ 512 bytes.")
        fields = struct.unpack(VOLUME_HEADER_FMT, data)
        return cls(*fields)


@dataclass
class MyFSKeyHeader:
    """Cấu trúc Key Header (đúng 256 Bytes) ở đầu tệp MyFS.KEY."""
    magic: bytes = MYFS_KEY_MAGIC
    version: int = MYFS_VERSION_1_0
    flags: int = 0
    kdf_iterations: int = MYFS_DEFAULT_KDF_ITERATIONS
    volume_uuid: bytes = b"\x00" * 16
    master_salt: bytes = b"\x00" * 32
    master_wrap_iv: bytes = b"\x00" * 16
    wrapped_master_key: bytes = b"\x00" * 32
    master_key_hmac: bytes = b"\x00" * 32
    table_iv: bytes = b"\x00" * 16
    reserved: bytes = field(default_factory=lambda: b"\x00" * 96)

    def pack(self) -> bytes:
        """Đóng gói Key Header thành đúng 256 bytes."""
        return struct.pack(
            KEY_HEADER_FMT,
            self.magic,
            self.version,
            self.flags,
            self.kdf_iterations,
            self.volume_uuid,
            self.master_salt,
            self.master_wrap_iv,
            self.wrapped_master_key,
            self.master_key_hmac,
            self.table_iv,
            self.reserved[:96].ljust(96, b"\x00"),
        )

    @classmethod
    def unpack(cls, data: bytes) -> "MyFSKeyHeader":
        """Giải mã 256 bytes nhị phân thành đối tượng MyFSKeyHeader."""
        if len(data) != MYFS_KEY_HEADER_SIZE:
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "Key Header không đủ 256 bytes.")
        fields = struct.unpack(KEY_HEADER_FMT, data)
        return cls(*fields)


@dataclass
class MyFSFileEntry:
    """Cấu trúc phần tử quản lý tập tin (đúng 1024 Bytes) trong Encrypted File Entry Table."""
    file_id: int = 0
    status: int = EntryStatus.EMPTY
    attributes: int = 0
    key_mode: int = KeyMode.CLEARTEXT
    first_cluster: int = 0
    file_size: int = 0
    created_time: int = 0
    modified_time: int = 0
    accessed_time: int = 0
    deleted_time: int = 0

    file_salt: bytes = b"\x00" * 16
    wrap_iv: bytes = b"\x00" * 16
    wrapped_fek: bytes = b"\x00" * 32
    wrap_hmac: bytes = b"\x00" * 32
    data_iv: bytes = b"\x00" * 16
    data_hmac: bytes = b"\x00" * 32

    filename: str = ""
    original_path: str = ""
    reserved: bytes = field(default_factory=lambda: b"\x00" * 64)

    @property
    def is_critical(self) -> bool:
        """Kiểm tra cờ isCritical (Bit 7 = 0x80)."""
        return bool(self.attributes & MYFS_ATTR_CRITICAL)

    def clear_crypto_fields(self) -> None:
        """Xóa trắng toàn bộ các trường khóa và HMAC (dùng khi tắt isCritical hoặc wipe)."""
        self.file_salt = b"\x00" * 16
        self.wrap_iv = b"\x00" * 16
        self.wrapped_fek = b"\x00" * 32
        self.wrap_hmac = b"\x00" * 32
        self.data_iv = b"\x00" * 16
        self.data_hmac = b"\x00" * 32

    def wipe_all(self) -> None:
        """Xóa trắng toàn bộ 1024 bytes của Entry (Cryptographic Erasure, giữ nguyên file_id)."""
        fid = self.file_id
        self.status = EntryStatus.EMPTY
        self.attributes = 0
        self.key_mode = KeyMode.CLEARTEXT
        self.first_cluster = 0
        self.file_size = 0
        self.created_time = 0
        self.modified_time = 0
        self.accessed_time = 0
        self.deleted_time = 0
        self.clear_crypto_fields()
        self.filename = ""
        self.original_path = ""
        self.reserved = b"\x00" * 64
        self.file_id = fid

    def pack(self) -> bytes:
        """Đóng gói MyFSFileEntry thành đúng 1024 bytes."""
        return struct.pack(
            FILE_ENTRY_FMT,
            self.file_id,
            int(self.status),
            self.attributes,
            int(self.key_mode),
            self.first_cluster,
            self.file_size,
            self.created_time,
            self.modified_time,
            self.accessed_time,
            self.deleted_time,
            self.file_salt,
            self.wrap_iv,
            self.wrapped_fek,
            self.wrap_hmac,
            self.data_iv,
            self.data_hmac,
            _pack_cstr(self.filename, 256),
            _pack_cstr(self.original_path, 512),
            self.reserved[:64].ljust(64, b"\x00"),
        )

    @classmethod
    def unpack(cls, data: bytes) -> "MyFSFileEntry":
        """Giải mã 1024 bytes nhị phân thành đối tượng MyFSFileEntry."""
        if len(data) != MYFS_FILE_ENTRY_SIZE:
            raise MyFSError(MyFSStatus.ERR_IO_ERROR, "MyFSFileEntry không đủ 1024 bytes.")
        f = struct.unpack(FILE_ENTRY_FMT, data)
        return cls(
            file_id=f[0],
            status=f[1],
            attributes=f[2],
            key_mode=f[3],
            first_cluster=f[4],
            file_size=f[5],
            created_time=f[6],
            modified_time=f[7],
            accessed_time=f[8],
            deleted_time=f[9],
            file_salt=f[10],
            wrap_iv=f[11],
            wrapped_fek=f[12],
            wrap_hmac=f[13],
            data_iv=f[14],
            data_hmac=f[15],
            filename=_unpack_cstr(f[16]),
            original_path=_unpack_cstr(f[17]),
            reserved=f[18],
        )


# ==============================================================================
# 6. HÀM ĐỊNH DẠNG HIỂN THỊ DÙNG CHUNG
# ==============================================================================

def format_uuid(uuid_bytes: bytes) -> str:
    """Chuyển 16 byte UUID sang chuỗi chuẩn xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx."""
    h = uuid_bytes.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def format_attributes(attrs: int) -> str:
    """Chuyển bitmask thuộc tính sang chuỗi 5 ký tự chuẩn RHSAC (VD: 'R--AC')."""
    chars = [
        "R" if (attrs & MYFS_ATTR_READONLY) else "-",
        "H" if (attrs & MYFS_ATTR_HIDDEN) else "-",
        "S" if (attrs & MYFS_ATTR_SYSTEM) else "-",
        "A" if (attrs & MYFS_ATTR_ARCHIVE) else "-",
        "C" if (attrs & MYFS_ATTR_CRITICAL) else "-",
    ]
    return "".join(chars)


def format_protection(key_mode: int) -> str:
    """Chuyển mã key_mode sang nhãn hiển thị dễ đọc."""
    if key_mode == KeyMode.CLEARTEXT:
        return "ClearText"
    if key_mode == KeyMode.MASTER_KEY:
        return "MasterKey"
    if key_mode == KeyMode.CUSTOM_PASSWORD:
        return "CustomPass"
    return "Unknown"


def format_size(num_bytes: int) -> str:
    """Định dạng kích thước byte sang B / KiB / MiB / GiB."""
    if num_bytes >= 1024 ** 3:
        return f"{num_bytes / (1024 ** 3):.2f} GiB"
    if num_bytes >= 1024 ** 2:
        return f"{num_bytes / (1024 ** 2):.2f} MiB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.2f} KiB"
    return f"{num_bytes} B"
