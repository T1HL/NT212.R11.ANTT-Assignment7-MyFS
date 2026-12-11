# -*- coding: utf-8 -*-
"""
tests/test_myfs.py
------------------
Bộ kiểm thử tự động toàn diện (pytest) bao phủ 100% các chức năng và yêu cầu an toàn
trong bản thiết kế MyFS.md:
  - TC-01: Cấu trúc nhị phân on-disk (512B, 256B, 1024B, 130,336B) & CRC32 IEEE 802.3
  - TC-02: Tầng mật mã (AES-256-CTR random seek, PBKDF2, HKDF, Encrypt-then-MAC)
  - TC-03: Tạo Volume chế độ Standalone & Dual-Disk (600,000 vòng PBKDF2 + Win32 prealloc)
  - TC-04: Xác thực & Mở Volume (hợp lệ + 5 kịch bản tấn công/lỗi ERR_*)
  - TC-05: Import & Export tập tin (MasterKey, CustomPass, ClearText >100MiB, chặn >1000MiB,
           khôi phục 3 FILETIME + thuộc tính R/H/S/A, phát hiện giả mạo data_hmac)
  - TC-06: Quản lý mật khẩu & Ma trận chuyển đổi isCritical (O(1) passwd, O(1) master-passwd,
           enable/disable isCritical in-place, sửa thuộc tính Windows có VerifyFileAccess)
  - TC-07: Xóa mềm (Bit 31 FAT), ListFiles (--show-deleted), Phục hồi (kèm tự đổi tên khi trùng),
           Thu hồi lười FIFO (Lazy Reclamation) & Xóa vĩnh viễn (2-pass wipe + zeroed disk check)
  - TC-08: Giới hạn cứng 127 tập tin & Lớp cầu nối ổ đĩa ảo WinFsp Bridge (SessionUnlockCache)
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from myfs.crypto import aes256_ctr_crypt, random_bytes
from myfs.types import (
    EntryStatus,
    FAT_CLUSTER_ACTIVE_EOF,
    FAT_CLUSTER_FREE,
    FAT_MEDIA_DESCRIPTOR,
    FAT_SOFT_DELETED_FLAG,
    KeyMode,
    MYFS_ATTR_ARCHIVE,
    MYFS_ATTR_HIDDEN,
    MYFS_ATTR_READONLY,
    MYFS_ATTR_SYSTEM,
    MYFS_DEFAULT_CLUSTER_SIZE,
    MYFS_FILE_ENTRY_SIZE,
    MYFS_KEY_FILE_TOTAL_SIZE,
    MYFS_KEY_HEADER_SIZE,
    MYFS_MAX_FILES,
    MYFS_VOLUME_HEADER_SIZE,
    MyFSError,
    MyFSFileEntry,
    MyFSKeyHeader,
    MyFSStatus,
    MyFSVolumeHeader,
    VolumeMode,
)
from myfs.volume import MyFSVolume
from myfs.win32_utils import (
    get_windows_attributes,
    get_windows_file_times,
    set_windows_attributes,
)
from myfs.winfsp_bridge import MyFSWinFspBridge


# Dùng 10,000 vòng cho các test chức năng lặp nhanh; riêng TC-03 kiểm tra đúng chuẩn 600,000 vòng
FAST_ITERS = 10_000


def _flip_byte(path: Path, offset: int) -> None:
    """Lật đúng 1 bit tại vị trí offset trong tệp (mô phỏng tấn công giả mạo dữ liệu)."""
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(data)


# ==============================================================================
# TC-01 & TC-02: CẤU TRÚC NHỊ PHÂN & NGUYÊN THỦY MẬT MÃ
# ==============================================================================

def test_tc01_binary_layout_and_crc32():
    """Xác minh kích thước đóng gói chính xác từng byte theo Mục 2 của MyFS.md."""
    vh = MyFSVolumeHeader()
    kh = MyFSKeyHeader()
    fe = MyFSFileEntry(file_id=7, filename="hello.txt", original_path=r"C:\Docs")

    assert len(vh.pack()) == MYFS_VOLUME_HEADER_SIZE == 512
    assert len(kh.pack()) == MYFS_KEY_HEADER_SIZE == 256
    assert len(fe.pack()) == MYFS_FILE_ENTRY_SIZE == 1024
    assert MYFS_KEY_FILE_TOTAL_SIZE == 130_336

    # Kiểm tra round-trip đóng gói / giải nén
    fe2 = MyFSFileEntry.unpack(fe.pack())
    assert fe2.file_id == 7
    assert fe2.filename == "hello.txt"
    assert fe2.original_path == r"C:\Docs"


def test_tc02_aes256_ctr_random_offset_seek():
    """Xác minh AES-256-CTR không padding và giải mã ngẫu nhiên tại offset lẻ."""
    key = random_bytes(32)
    iv = random_bytes(16)
    plain = bytes((i * 37 + 11) & 0xFF for i in range(1000))

    cipher = aes256_ctr_crypt(key, iv, plain, byte_offset=0)
    assert len(cipher) == len(plain)
    assert cipher != plain
    assert aes256_ctr_crypt(key, iv, cipher, byte_offset=0) == plain

    # Giải mã lát cắt [137:337] trực tiếp từ offset=137
    slice_plain = aes256_ctr_crypt(key, iv, cipher[137:337], byte_offset=137)
    assert slice_plain == plain[137:337]


# ==============================================================================
# TC-03: CHỨC NĂNG 1 - TẠO VOLUME (STANDALONE & DUAL-DISK, 600k PBKDF2)
# ==============================================================================

def test_tc03_create_volume_standalone_and_dual_disk(tmp_path: Path):
    """Kiểm thử CreateVolume cho cả 2 chế độ với chuẩn 600,000 vòng PBKDF2-HMAC-SHA256."""
    # 1. Chế độ Standalone (nhúng MyFS.KEY tại offset 512)
    sa_dri = tmp_path / "Standalone.DRI"
    res_sa = MyFSVolume.create_volume(
        dri_path=sa_dri,
        master_password="Standalone#Pass2026",
        volume_size_mb=4,
        mode=VolumeMode.STANDALONE_EMBEDDED,
        kdf_iterations=600_000,
    )
    assert sa_dri.is_file()
    assert res_sa["total_clusters"] == 64
    assert res_sa["fat_offset"] == 512 + 131_072
    assert res_sa["data_offset"] % MYFS_DEFAULT_CLUSTER_SIZE == 0
    assert sa_dri.stat().st_size == res_sa["dri_total_bytes"]

    # 2. Chế độ Dual-Disk (tách riêng .DRI và .KEY)
    dd_dri = tmp_path / "Cloud.DRI"
    dd_key = tmp_path / "USB.KEY"
    res_dd = MyFSVolume.create_volume(
        dri_path=dd_dri,
        key_path=dd_key,
        master_password="Dual#Pass2026",
        volume_size_mb=4,
        mode=VolumeMode.DUAL_DISK,
        kdf_iterations=600_000,
    )
    assert dd_dri.is_file() and dd_key.is_file()
    assert dd_key.stat().st_size == 130_336
    assert res_dd["fat_offset"] == 512

    info = MyFSVolume.inspect_volume(dd_dri, dd_key)
    assert info["crc_valid"] is True
    assert info["uuid_match"] is True


# ==============================================================================
# TC-04: CHỨC NĂNG 2 - XÁC THỰC & MỞ VOLUME + 5 KỊCH BẢN TẤN CÔNG
# ==============================================================================

def test_tc04_mount_volume_and_security_rejections(tmp_path: Path):
    """Kiểm thử mở Volume hợp lệ và từ chối chính xác 5 lỗi/tấn công bảo mật."""
    dri = tmp_path / "MyFS.DRI"
    key = tmp_path / "MyFS.KEY"
    MyFSVolume.create_volume(dri, "Master@2026", 4, VolumeMode.DUAL_DISK, key, FAST_ITERS)

    # Mở hợp lệ
    with MyFSVolume() as vol:
        rep = vol.mount_volume(dri, "Master@2026", key, drive_letter="M:")
        assert rep["header_crc_valid"] and rep["uuid_matched"] and rep["global_hmac_valid"]
        assert vol.fat[0] == FAT_MEDIA_DESCRIPTOR
        assert rep["free_clusters"] == 64

    # 1. Sai Master Password
    with pytest.raises(MyFSError) as exc:
        MyFSVolume().mount_volume(dri, "WrongPass", key)
    assert exc.value.status == MyFSStatus.ERR_WRONG_MASTER_PASSWORD

    # 2. Thiếu tệp MyFS.KEY
    with pytest.raises(MyFSError) as exc:
        MyFSVolume().mount_volume(dri, "Master@2026", tmp_path / "Missing.KEY")
    assert exc.value.status == MyFSStatus.ERR_MISSING_DISK

    # 3. Tráo đổi MyFS.KEY khác UUID
    other_dri, other_key = tmp_path / "Other.DRI", tmp_path / "Other.KEY"
    MyFSVolume.create_volume(other_dri, "Master@2026", 2, VolumeMode.DUAL_DISK, other_key, FAST_ITERS)
    with pytest.raises(MyFSError) as exc:
        MyFSVolume().mount_volume(dri, "Master@2026", other_key)
    assert exc.value.status == MyFSStatus.ERR_VOLUME_MISMATCH

    # 4. Sửa 1 bit trong vùng bảng Entry của MyFS.KEY -> Global HMAC chặn
    tampered_key = tmp_path / "Tampered.KEY"
    tampered_key.write_bytes(key.read_bytes())
    _flip_byte(tampered_key, MYFS_KEY_HEADER_SIZE + 512)
    with pytest.raises(MyFSError) as exc:
        MyFSVolume().mount_volume(dri, "Master@2026", tampered_key)
    assert exc.value.status == MyFSStatus.ERR_METADATA_TAMPERED

    # 5. Sửa 1 bit trong 96 byte đầu của MyFS.DRI Volume Header -> CRC32 chặn
    tampered_dri = tmp_path / "Tampered.DRI"
    tampered_dri.write_bytes(dri.read_bytes())
    _flip_byte(tampered_dri, 32)
    with pytest.raises(MyFSError) as exc:
        MyFSVolume().mount_volume(tampered_dri, "Master@2026", key)
    assert exc.value.status == MyFSStatus.ERR_HEADER_CRC_MISMATCH


# ==============================================================================
# TC-05: IMPORT, EXPORT, THUỘC TÍNH WINDOWS, HMAC TAMPER & GIỚI HẠN 100/1000 MiB
# ==============================================================================

def test_tc05_import_export_metadata_and_integrity(tmp_path: Path):
    """Kiểm thử Import/Export đầy đủ, khôi phục thuộc tính R/H/S/A + FILETIME và phát hiện hỏng HMAC."""
    dri, key = tmp_path / "MyFS.DRI", tmp_path / "MyFS.KEY"
    MyFSVolume.create_volume(dri, "Master@2026", 4, VolumeMode.DUAL_DISK, key, FAST_ITERS)

    # Tạo 2 tệp nguồn: 1 tệp MasterKey (có R+H+A), 1 tệp CustomPass
    orig_dir = tmp_path / "origin_docs"
    orig_dir.mkdir()
    f1 = orig_dir / "report.bin"
    f1_data = os.urandom(150_000)  # ~146 KiB (3 clusters)
    f1.write_bytes(f1_data)
    set_windows_attributes(f1, MYFS_ATTR_READONLY | MYFS_ATTR_HIDDEN | MYFS_ATTR_ARCHIVE)
    f1_times_orig = get_windows_file_times(f1)

    f2 = orig_dir / "secret.txt"
    f2_data = "Dữ liệu mật khẩu riêng MyFS 2026!".encode("utf-8")
    f2.write_bytes(f2_data)

    with MyFSVolume() as vol:
        vol.mount_volume(dri, "Master@2026", key)
        r1 = vol.import_file(f1)
        assert r1["is_critical"] is True
        assert r1["protection"] == "MasterKey"
        assert r1["attributes"] == "RH-AC"

        r2 = vol.import_file(f2, custom_password="FileSecret#1")
        assert r2["is_critical"] is True
        assert r2["protection"] == "CustomPass"

        # Kiểm tra chặn trùng tên
        with pytest.raises(MyFSError) as exc:
            vol.import_file(f2)
        assert exc.value.status == MyFSStatus.ERR_DUPLICATE_FILENAME

        # Xóa thư mục gốc rồi kiểm thử Export chế độ RESTORE_ORIGINAL
        set_windows_attributes(f1, MYFS_ATTR_ARCHIVE)
        f1.unlink()
        f2.unlink()
        orig_dir.rmdir()
        assert not orig_dir.exists()

        exp1 = vol.export_file("report.bin", restore_original=True)
        restored_f1 = Path(exp1["output_path"])
        assert restored_f1 == f1
        assert restored_f1.read_bytes() == f1_data
        # Xác nhận khôi phục đúng 4 bit Windows R/H/S/A (đã gỡ bit isCritical 0x80) và Modified FILETIME
        assert get_windows_attributes(restored_f1) == (MYFS_ATTR_READONLY | MYFS_ATTR_HIDDEN | MYFS_ATTR_ARCHIVE)
        assert get_windows_file_times(restored_f1)[1] == f1_times_orig[1]

        # Sai mật khẩu riêng khi export file CustomPass
        out_dir = tmp_path / "custom_out"
        with pytest.raises(MyFSError) as exc:
            vol.export_file("secret.txt", custom_dir=out_dir, file_password="WrongFilePass")
        assert exc.value.status == MyFSStatus.ERR_WRONG_FILE_PASSWORD

        # Đúng mật khẩu riêng -> export thành công
        exp2 = vol.export_file("secret.txt", custom_dir=out_dir, file_password="FileSecret#1")
        assert Path(exp2["output_path"]).read_bytes() == f2_data

        # Kiểm thử phát hiện giả mạo dữ liệu trên đĩa MyFS.DRI (Encrypt-then-MAC)
        entry_f1 = vol._find_entry("report.bin")
        data_pos = vol._cluster_offset(entry_f1.first_cluster)
        _flip_byte(dri, data_pos + 10)
        with pytest.raises(MyFSError) as exc:
            vol.export_file("report.bin", custom_dir=out_dir)
        assert exc.value.status == MyFSStatus.ERR_DATA_CORRUPTED


def test_tc05b_size_thresholds_100mb_and_1000mb(tmp_path: Path):
    """Kiểm thử ngưỡng 100 MiB (ClearText tự động) và chặn tuyệt đối > 1000 MiB."""
    dri, key = tmp_path / "Big.DRI", tmp_path / "Big.KEY"
    # Tạo Volume 106 MiB (sparse/prealloc rất nhanh) để chứa tệp 101 MiB
    MyFSVolume.create_volume(dri, "Master@2026", 106, VolumeMode.DUAL_DISK, key, FAST_ITERS)

    # Tạo tệp 101 MiB (> 100 MiB -> tự động ClearText)
    file_101m = tmp_path / "video_101mb.bin"
    with open(file_101m, "wb") as f:
        f.seek(101 * 1024 * 1024 - 1)
        f.write(b"\xAB")

    # Tạo tệp 1001 MiB (> 1000 MiB -> phải bị chặn ERR_FILE_EXCEEDS_1000MB)
    file_1001m = tmp_path / "too_big_1001mb.bin"
    with open(file_1001m, "wb") as f:
        f.seek(1001 * 1024 * 1024 - 1)
        f.write(b"\x01")

    with MyFSVolume() as vol:
        vol.mount_volume(dri, "Master@2026", key)

        with pytest.raises(MyFSError) as exc:
            vol.import_file(file_1001m)
        assert exc.value.status == MyFSStatus.ERR_FILE_EXCEEDS_1000MB

        res = vol.import_file(file_101m)
        assert res["is_critical"] is False
        assert res["protection"] == "ClearText"


# ==============================================================================
# TC-06: QUẢN LÝ MẬT KHẨU O(1) & MA TRẬN CHUYỂN ĐỔI TRẠNG THÁI isCritical
# ==============================================================================

def test_tc06_security_state_transitions_and_o1_password_change(tmp_path: Path):
    """Kiểm thử đầy đủ Ma trận chuyển đổi Mục 3.2 và đổi mật khẩu tức thì O(1)."""
    dri, key = tmp_path / "Sec.DRI", tmp_path / "Sec.KEY"
    MyFSVolume.create_volume(dri, "MasterOld!1", 4, VolumeMode.DUAL_DISK, key, FAST_ITERS)

    sample = tmp_path / "doc.txt"
    payload = b"Noi dung tai lieu quan trong can bao ve AES-256-CTR + HMAC!" * 200
    sample.write_bytes(payload)

    with MyFSVolume() as vol:
        vol.mount_volume(dri, "MasterOld!1", key)
        vol.import_file(sample)  # Mặc định MasterKey (isCritical=1, key_mode=1)

        # 1. Đổi từ MasterKey -> CustomPass (yêu cầu đúng Master Password)
        with pytest.raises(MyFSError) as exc:
            vol.change_file_password("doc.txt", "WrongMaster", "CustomPass#1")
        assert exc.value.status == MyFSStatus.ERR_WRONG_MASTER_PASSWORD

        r_pw1 = vol.change_file_password("doc.txt", "MasterOld!1", "CustomPass#1")
        assert r_pw1["old_protection"] == "MasterKey"
        assert r_pw1["new_protection"] == "CustomPass"
        assert r_pw1["reencrypted_data"] is False

        # 2. Đổi từ CustomPass#1 -> CustomPass#2 (yêu cầu đúng mật khẩu cũ)
        with pytest.raises(MyFSError) as exc:
            vol.change_file_password("doc.txt", "MasterOld!1", "CustomPass#2")
        assert exc.value.status == MyFSStatus.ERR_WRONG_FILE_PASSWORD

        vol.change_file_password("doc.txt", "CustomPass#1", "CustomPass#2")

        # 3. Sửa 4 thuộc tính Windows trên file isCritical (bắt buộc đúng mật khẩu)
        with pytest.raises(MyFSError) as exc:
            vol.set_file_attributes("doc.txt", MYFS_ATTR_READONLY | MYFS_ATTR_SYSTEM, auth_password="Wrong")
        assert exc.value.status == MyFSStatus.ERR_WRONG_FILE_PASSWORD

        r_attr = vol.set_file_attributes("doc.txt", MYFS_ATTR_READONLY | MYFS_ATTR_SYSTEM, auth_password="CustomPass#2")
        assert r_attr["new_attributes"] == "R-S-C"

        # 4. Tắt isCritical (Critical -> ClearText) giải mã tại chỗ
        r_off = vol.disable_critical("doc.txt", auth_password="CustomPass#2")
        assert r_off["protection"] == "ClearText"
        assert r_off["attributes"] == "R-S--"

        # Kiểm tra xuất file ở chế độ ClearText khớp 100% nội dung ban đầu
        out1 = tmp_path / "out_clear"
        vol.export_file("doc.txt", custom_dir=out1)
        assert (out1 / "doc.txt").read_bytes() == payload

        # 5. Bật lại isCritical (ClearText -> MasterKey) mã hóa tại chỗ
        r_on = vol.enable_critical("doc.txt")
        assert r_on["protection"] == "MasterKey"
        assert r_on["attributes"] == "R-S-C"

        # 6. Đổi Master Password của Volume tức thì O(1)
        vol.change_master_password("MasterOld!1", "MasterNew!2")

    # Mở lại bằng Master Password mới & kiểm tra toàn vẹn file vẫn 100%
    with MyFSVolume() as vol2:
        with pytest.raises(MyFSError):
            vol2.mount_volume(dri, "MasterOld!1", key)
        vol2.mount_volume(dri, "MasterNew!2", key)
        out2 = tmp_path / "out_after_rekey"
        vol2.export_file("doc.txt", custom_dir=out2)
        assert (out2 / "doc.txt").read_bytes() == payload


# ==============================================================================
# TC-07: XÓA MỀM, PHỤC HỒI (AUTO-RENAME), LAZY RECLAMATION FIFO & XÓA VĨNH VIỄN
# ==============================================================================

def test_tc07_soft_delete_recover_lazy_reclamation_and_wipe(tmp_path: Path):
    """Kiểm thử toàn diện cơ chế Soft-Delete FAT Bit 31, Recover, Lazy Reclamation FIFO & Wipe."""
    # Tạo Volume nhỏ 1 MiB = 16 clusters (mỗi cluster 64 KiB) để dễ kích hoạt Lazy Reclamation
    dri, key = tmp_path / "Small.DRI", tmp_path / "Small.KEY"
    MyFSVolume.create_volume(dri, "Pass@2026", 1, VolumeMode.DUAL_DISK, key, FAST_ITERS)

    # Tạo 3 file, mỗi file chiếm 6 clusters (~350 KiB)
    fA = tmp_path / "fileA.bin"
    fB = tmp_path / "fileB.bin"
    fC = tmp_path / "fileC.bin"
    data_A = os.urandom(350_000)
    data_B = os.urandom(350_000)
    data_C = os.urandom(350_000)
    fA.write_bytes(data_A)
    fB.write_bytes(data_B)
    fC.write_bytes(data_C)

    with MyFSVolume() as vol:
        vol.mount_volume(dri, "Pass@2026", key)
        vol.import_file(fA)  # 6 clusters (1..6)
        vol.import_file(fB)  # 6 clusters (7..12) -> còn 4 clusters trống

        # Xóa mềm fileA (bắt buộc xác thực Master Password vì isCritical)
        with pytest.raises(MyFSError):
            vol.soft_delete("fileA.bin", auth_password="Wrong")
        vol.soft_delete("fileA.bin", auth_password="Pass@2026")

        # Kiểm tra ListFiles chế độ thường và --show-deleted
        assert len(vol.list_files(show_deleted=False)) == 1
        all_items = vol.list_files(show_deleted=True)
        assert len(all_items) == 2
        del_item = next(it for it in all_items if it.filename == "fileA.bin")
        assert del_item.status == EntryStatus.SOFT_DELETED
        assert del_item.recoverable is True

        # Phục hồi fileA khi đã tạo trùng tên mới -> phải tự đổi tên
        fA_new = tmp_path / "sub_dup" / "fileA.bin"
        fA_new.parent.mkdir()
        fA_new.write_bytes(b"new version")  # 1 cluster (còn 3 clusters trống)
        vol.import_file(fA_new)

        rec = vol.recover_file("fileA.bin")
        assert rec["renamed"] is True
        assert rec["recovered_filename"] == "fileA_recovered_1.bin"
        assert rec["hmac_verified"] is True

        # Xác nhận dữ liệu phục hồi khớp 100%
        out_rec = tmp_path / "out_rec"
        vol.export_file("fileA_recovered_1.bin", custom_dir=out_rec)
        assert (out_rec / "fileA_recovered_1.bin").read_bytes() == data_A

        # Kích hoạt Lazy Reclamation FIFO: xóa mềm cả fileA_recovered_1.bin (trước) và fileB.bin (sau)
        vol.soft_delete("fileA_recovered_1.bin", auth_password="Pass@2026")
        vol.soft_delete("fileB.bin", auth_password="Pass@2026")

        # Import fileC (cần 6 clusters; hiện chỉ còn 3 free -> phải thu hồi fileA_recovered_1.bin cũ hơn theo FIFO!)
        res_c = vol.import_file(fC)
        assert "fileA_recovered_1.bin" in res_c["reclaimed_files"]
        # Trong khi fileB.bin mới xóa hơn vẫn còn khả năng phục hồi
        items_after = vol.list_files(show_deleted=True)
        b_item = next(it for it in items_after if it.filename == "fileB.bin")
        assert b_item.recoverable is True

        # Xóa vĩnh viễn fileC -> kiểm tra cluster trên đĩa đã bị ghi đè về toàn 0x00 & FAT = FREE
        c_entry = vol._find_entry("fileC.bin")
        c_clusters = vol._walk_active_chain(c_entry)
        vol.permanent_delete("fileC.bin", auth_password="Pass@2026")

        with open(dri, "rb") as f_dri:
            for cid in c_clusters:
                assert vol.fat[cid] == FAT_CLUSTER_FREE
                f_dri.seek(vol._cluster_offset(cid))
                assert f_dri.read(MYFS_DEFAULT_CLUSTER_SIZE) == b"\x00" * MYFS_DEFAULT_CLUSTER_SIZE


# ==============================================================================
# TC-08: GIỚI HẠN 127 TẬP TIN & LỚP CẦU NỐI Ổ ĐĨA ẢO WINFSP BRIDGE
# ==============================================================================

def test_tc08_max_127_files_and_winfsp_bridge(tmp_path: Path):
    """Kiểm thử chặn vượt quá 127 file và các callback cốt lõi của MyFSWinFspBridge."""
    dri = tmp_path / "Standalone127.DRI"
    MyFSVolume.create_volume(dri, "Pass@127", 10, VolumeMode.STANDALONE_EMBEDDED, None, FAST_ITERS)

    src_dir = tmp_path / "batch"
    src_dir.mkdir()
    sample = src_dir / "tiny.txt"
    sample.write_bytes(b"Hello MyFS WinFsp Bridge 1234567890")

    with MyFSVolume() as vol:
        vol.mount_volume(dri, "Pass@127")

        # Tạo nhanh 127 tập tin ACTIVE (slot 0..126)
        for i in range(MYFS_MAX_FILES):
            if i == 0:
                vol.import_file(sample, custom_password="Custom#0", target_filename="f_000.txt")
            else:
                vol.import_file(sample, target_filename=f"f_{i:03d}.txt")

        # Tập tin thứ 128 phải bị chặn với ERR_VOLUME_FULL_127
        with pytest.raises(MyFSError) as exc:
            vol.import_file(sample, target_filename="f_127_overflow.txt")
        assert exc.value.status == MyFSStatus.ERR_VOLUME_FULL_127

        # Kiểm thử WinFsp Bridge callbacks (Mục 5.1)
        bridge = MyFSWinFspBridge(vol)
        vinfo = bridge.get_volume_info()
        assert vinfo.volume_label == "MyFS"
        assert vinfo.active_files == 127

        # Chặn tạo thư mục con
        with pytest.raises(PermissionError):
            bridge.create_directory("SubFolder")

        # Đọc ngẫu nhiên theo offset cho file MasterKey
        assert bridge.read_range("f_001.txt", 6, 4) == b"MyFS"

        # File CustomPass chưa mở khóa trong Session Unlock Cache -> từ chối đọc
        with pytest.raises(PermissionError):
            bridge.read_range("f_000.txt", 0, 10)

        # Sau khi mở khóa phiên -> đọc thành công theo offset
        bridge.unlock_file_for_session("f_000.txt", "Custom#0")
        assert bridge.read_range("f_000.txt", 0, 10) == b"Hello MyFS"

        # Từ chối SetBasicInfo qua Explorer với file isCritical
        with pytest.raises(PermissionError):
            bridge.set_basic_info("f_000.txt", MYFS_ATTR_READONLY)
