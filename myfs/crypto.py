# -*- coding: utf-8 -*-
"""
myfs/crypto.py
--------------
Tầng mật mã lõi của MyFS theo Mục 3.1 trong MyFS.md:
  - Sinh số ngẫu nhiên an toàn mật mã: os.urandom (gọi BCryptGenRandom trên Windows)
  - PBKDF2-HMAC-SHA256 (mặc định 600,000 vòng) -> KEK_Master (512-bit) / FKEK (512-bit)
  - HKDF-SHA256 (RFC 5869) dẫn xuất khóa con phân cấp từ Master_Key và FEK
  - AES-256-CTR hỗ trợ mã hóa/giải mã ngẫu nhiên theo byte_offset (không cần padding)
  - Encrypt-then-MAC (HMAC-SHA256) cho Master Key, Global MyFS.KEY và nội dung từng tập tin
  - So sánh hằng thời gian (constant-time) chống tấn công kênh kề timing
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def random_bytes(length: int) -> bytes:
    """Sinh chuỗi byte ngẫu nhiên chuẩn mật mã (trên Windows gọi BCryptGenRandom)."""
    return os.urandom(length)


def generate_uuid_v4_bytes() -> bytes:
    """Sinh UUID 128-bit chuẩn RFC 4122 phiên bản 4."""
    raw = bytearray(os.urandom(16))
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return bytes(raw)


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """So sánh hai chuỗi byte trong thời gian hằng để chống tấn công timing."""
    return hmac.compare_digest(a, b)


def secure_zero_bytearray(buf: bytearray) -> None:
    """Ghi đè toàn bộ byte 0 lên vùng nhớ bytearray (dùng ctypes.memset tránh tối ưu hóa)."""
    if not buf:
        return
    arr = (ctypes.c_char * len(buf)).from_buffer(buf)
    ctypes.memset(ctypes.addressof(arr), 0, len(buf))


def pbkdf2_hmac_sha256(password: str, salt: bytes, iterations: int, dklen: int = 64) -> bytes:
    """
    Dẫn xuất khóa từ mật khẩu bằng PBKDF2-HMAC-SHA256 (OpenSSL C backend của Python).
    Trả về 64 bytes (512-bit): 32 byte đầu là khóa Enc, 32 byte sau là khóa Mac.
    """
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=dklen,
    )


def hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    """Tính HMAC-SHA256 (32 bytes) trên một hoặc nhiều khối dữ liệu nối tiếp nhau."""
    h = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        if part:
            h.update(part)
    return h.digest()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Dẫn xuất khóa con theo chuẩn RFC 5869 HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt if salt else None,
        info=info,
    )
    return hkdf.derive(ikm)


def derive_master_subkeys(master_key: bytes, volume_uuid: bytes) -> Tuple[bytes, bytes, bytes]:
    """
    Dẫn xuất 3 khóa con từ Master_Key (256-bit) theo sơ đồ Mục 3.1:
      - K_Meta_Enc     = HKDF-SHA256(Master_Key, volume_uuid, b"META_ENC")
      - K_Meta_Mac     = HKDF-SHA256(Master_Key, volume_uuid, b"META_MAC")
      - K_Default_Wrap = HKDF-SHA256(Master_Key, volume_uuid, b"FILE_WRAP")
    """
    k_meta_enc = hkdf_sha256(master_key, volume_uuid, b"META_ENC", 32)
    k_meta_mac = hkdf_sha256(master_key, volume_uuid, b"META_MAC", 32)
    k_default_wrap = hkdf_sha256(master_key, volume_uuid, b"FILE_WRAP", 32)
    return k_meta_enc, k_meta_mac, k_default_wrap


def derive_file_subkeys(fek: bytes, file_id: int) -> Tuple[bytes, bytes]:
    """
    Dẫn xuất 2 khóa độc lập từ File Encryption Key (FEK 256-bit) theo Mục 3.1:
      - K_Data_Enc = HKDF(FEK, salt=file_id, info=b"DATA_ENC") -> AES-256-CTR
      - K_Data_Mac = HKDF(FEK, salt=file_id, info=b"DATA_MAC") -> HMAC-SHA256
    """
    salt = struct.pack("<B", file_id)
    k_data_enc = hkdf_sha256(fek, salt, b"DATA_ENC", 32)
    k_data_mac = hkdf_sha256(fek, salt, b"DATA_MAC", 32)
    return k_data_enc, k_data_mac


def _add_counter_128_be(iv: bytes, block_index: int) -> bytes:
    """Cộng chỉ số khối 16-byte vào bộ đếm 128-bit Big-Endian (modulo 2^128)."""
    iv_int = int.from_bytes(iv, byteorder="big")
    new_val = (iv_int + block_index) & ((1 << 128) - 1)
    return new_val.to_bytes(16, byteorder="big")


def aes256_ctr_crypt(key: bytes, iv: bytes, data: bytes, byte_offset: int = 0) -> bytes:
    """
    Mã hóa / Giải mã đối xứng AES-256-CTR tại bất kỳ vị trí byte_offset nào.
    Do CTR không cần padding, kích thước ciphertext luôn bằng chính xác kích thước plaintext
    và hỗ trợ đọc ngẫu nhiên từng cluster (phù hợp giao diện ổ đĩa ảo WinFsp).
    """
    if not data:
        return b""
    block_index = byte_offset // 16
    skip_bytes = byte_offset % 16
    counter_iv = _add_counter_128_be(iv, block_index)

    cipher = Cipher(algorithms.AES(key), modes.CTR(counter_iv))
    encryptor = cipher.encryptor()
    if skip_bytes == 0:
        return encryptor.update(data) + encryptor.finalize()
    # Bỏ qua skip_bytes đầu tiên nếu byte_offset không chia hết cho 16
    padded = (b"\x00" * skip_bytes) + data
    out = encryptor.update(padded) + encryptor.finalize()
    return out[skip_bytes:]


class FileDataHmacBuilder:
    """
    Bộ tính HMAC-SHA256 dạng luồng (streaming) cho nội dung tập tin theo công thức Encrypt-then-MAC
    tại Mục 3.1 của MyFS.md:
      data_hmac = HMAC-SHA256(K_Data_Mac, file_id || file_size || data_iv || Ciphertext)

    Việc ràng buộc file_id và file_size chống tấn công hoán đổi ciphertext giữa hai tập tin
    hoặc cắt xén dữ liệu trong MyFS.DRI.
    """
    def __init__(self, k_data_mac: bytes, file_id: int, file_size: int, data_iv: bytes):
        self._hmac = hmac.new(k_data_mac, digestmod=hashlib.sha256)
        header_bind = struct.pack("<BQ", file_id, file_size) + data_iv
        self._hmac.update(header_bind)

    def update(self, ciphertext_chunk: bytes) -> None:
        if ciphertext_chunk:
            self._hmac.update(ciphertext_chunk)

    def digest(self) -> bytes:
        return self._hmac.digest()


def wrap_key_etm(enc_key: bytes, mac_key: bytes, iv: bytes, plaintext_key: bytes) -> Tuple[bytes, bytes]:
    """
    Bọc khóa (Master Key hoặc FEK) theo mô hình Encrypt-then-MAC:
      wrapped = AES-256-CTR(enc_key, iv, plaintext_key)
      tag     = HMAC-SHA256(mac_key, iv || wrapped)
    """
    wrapped = aes256_ctr_crypt(enc_key, iv, plaintext_key, byte_offset=0)
    tag = hmac_sha256(mac_key, iv, wrapped)
    return wrapped, tag


def unwrap_key_etm(
    enc_key: bytes,
    mac_key: bytes,
    iv: bytes,
    wrapped_key: bytes,
    expected_tag: bytes,
) -> bytes | None:
    """
    Xác thực tag HMAC-SHA256 theo thời gian hằng trước khi giải bọc khóa.
    Trả về None nếu mật khẩu / khóa bọc không khớp.
    """
    computed_tag = hmac_sha256(mac_key, iv, wrapped_key)
    if not constant_time_equal(computed_tag, expected_tag):
        return None
    return aes256_ctr_crypt(enc_key, iv, wrapped_key, byte_offset=0)
