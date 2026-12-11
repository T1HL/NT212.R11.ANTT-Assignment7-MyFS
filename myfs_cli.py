# -*- coding: utf-8 -*-
"""
myfs_cli.py
-----------
Giao diện dòng lệnh đầy đủ (MyFS Manager CLI v1.0) cho hệ thống tập tin bảo mật MyFS.

Hỗ trợ trọn vẹn tất cả lệnh theo bản thiết kế MyFS.md:
  create        : Tạo Volume mới (Dual-Disk hoặc Standalone)
  info          : Xem cấu trúc Volume Header & kiểm tra CRC32 (không cần mật khẩu)
  mount         : Xác thực & Mở Volume (CRC32, UUID, PBKDF2, Global HMAC, VirtualLock)
  list          : Liệt kê tập tin (chế độ thường & --show-deleted quét Bit 31 FAT)
  import        : Nhập tập tin từ Windows vào MyFS (<=1000 MiB, tự động isCritical <=100 MiB)
  export        : Xuất tập tin ra thư mục đích hoặc khôi phục đúng đường dẫn gốc Windows
  passwd        : Đổi mật khẩu tập tin tức thì O(1) (Envelope Encryption)
  master-passwd : Đổi Master Password của Volume tức thì O(1)
  critical      : Bật / Tắt thuộc tính isCritical tại chỗ (mã hóa / giải mã in-place)
  attrib        : Sửa 4 thuộc tính Windows (R, H, S, A) có xác thực cho file isCritical
  delete        : Xóa mềm tập tin (bật Bit 31 FAT, có thể phục hồi)
  recover       : Phục hồi tập tin xóa mềm (kiểm tra Bit 31 FAT + toàn vẹn HMAC-SHA256)
  wipe          : Xóa vĩnh viễn (ghi đè Random + 0x00 + Cryptographic Erasure)
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from myfs.types import (
    EntryStatus,
    MYFS_ATTR_ARCHIVE,
    MYFS_ATTR_HIDDEN,
    MYFS_ATTR_READONLY,
    MYFS_ATTR_SYSTEM,
    MYFS_DEFAULT_KDF_ITERATIONS,
    MyFSError,
    MyFSStatus,
    VolumeMode,
    format_size,
    format_uuid,
)
from myfs.volume import MyFSVolume


def _configure_utf8_console() -> None:
    """Đảm bảo stdout/stderr luôn xuất UTF-8 sạch trên Windows PowerShell/CMD."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 3)] + "..."


def _parse_win_attr_string(spec: str) -> int:
    """Chuyển chuỗi ký tự thuộc tính (VD: 'R-A', 'RHSA', 'NONE') sang bitmask Windows."""
    s = spec.strip().upper()
    if s in ("", "-", "NONE", "----"):
        return 0
    val = 0
    for ch in s:
        if ch == "R":
            val |= MYFS_ATTR_READONLY
        elif ch == "H":
            val |= MYFS_ATTR_HIDDEN
        elif ch == "S":
            val |= MYFS_ATTR_SYSTEM
        elif ch == "A":
            val |= MYFS_ATTR_ARCHIVE
        elif ch == "-":
            continue
        else:
            raise MyFSError(
                MyFSStatus.ERR_INVALID_ARGS,
                f"Ký tự thuộc tính không hợp lệ '{ch}' (chỉ hỗ trợ R, H, S, A hoặc '-').",
            )
    return val


def _add_volume_args(p: argparse.ArgumentParser, need_password: bool = True) -> None:
    p.add_argument("--dri", required=True, help="Đường dẫn tệp container MyFS.DRI")
    p.add_argument("--key", default=None, help="Đường dẫn tệp khóa MyFS.KEY (bắt buộc ở chế độ dual)")
    if need_password:
        p.add_argument("--password", required=True, help="Master Password bảo vệ Volume")


def _cmd_create(args: argparse.Namespace) -> int:
    mode = VolumeMode.DUAL_DISK if args.mode == "dual" else VolumeMode.STANDALONE_EMBEDDED
    print(
        f"[MyFS] Dang khoi tao Volume ({mode.name}, {args.size} MiB, "
        f"PBKDF2={args.iterations} rounds)..."
    )
    res = MyFSVolume.create_volume(
        dri_path=args.dri,
        key_path=args.key,
        master_password=args.password,
        volume_size_mb=args.size,
        mode=mode,
        kdf_iterations=args.iterations,
    )
    print("+----------------------------------------------------------------------------+")
    print("| [OK] TAO VOLUME MyFS THANH CONG                                            |")
    print("+----------------------------------------------------------------------------+")
    print(f"  Volume Mode       : {mode.name} ({int(mode)})")
    print(f"  Volume UUID       : {res['volume_uuid']}")
    print(f"  Tep MyFS.DRI      : {res['dri_path']} ({res['dri_total_bytes']} bytes | {format_size(int(res['dri_total_bytes']))})")
    if mode == VolumeMode.DUAL_DISK:
        print(f"  Tep MyFS.KEY      : {res['key_path']} ({res['key_total_bytes']} bytes)")
    else:
        print(f"  Embedded KEY      : Offset 512 (0x0200), Kich thuoc {res['key_total_bytes']} bytes")
    print(f"  Cluster Size      : {res['cluster_size']} bytes (64 KiB)")
    print(f"  Total Clusters    : {res['total_clusters']} (Cluster 1..{res['total_clusters']})")
    print(f"  FAT Offset / Size : {res['fat_offset']} / {res['fat_size_bytes']} bytes")
    print(f"  Data Offset       : {res['data_offset']} bytes (64 KiB aligned)")
    print(f"  Header CRC32      : 0x{int(res['header_crc32']):08X}")
    print(f"  PBKDF2 Iterations : {res['kdf_iterations']} (PBKDF2-HMAC-SHA256)")
    print(f"  Thoi gian tao     : {float(res['elapsed_ms']):.1f} ms")
    print("+----------------------------------------------------------------------------+")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    info = MyFSVolume.inspect_volume(args.dri, args.key)
    vh = info["vol_header"]
    kh = info["key_header"]
    mode_name = VolumeMode(vh.volume_mode).name
    print("+----------------------------------------------------------------------------+")
    print("| THONG TIN CAU TRUC VOLUME HEADER (KHONG CAN MAT KHAU)                      |")
    print("+----------------------------------------------------------------------------+")
    print(f"  Magic / Version   : {vh.magic.decode('ascii')} / v{(vh.version >> 8) & 0xFF}.{vh.version & 0xFF}")
    print(f"  Volume Mode       : {mode_name} ({vh.volume_mode})")
    print(f"  Volume UUID (.DRI): {format_uuid(vh.volume_uuid)}")
    print(f"  Header CRC32      : 0x{vh.header_crc32:08X} ({'VALID' if info['crc_valid'] else 'CORRUPTED!'})")
    print(f"  DRI File Size     : {info['dri_file_size']} bytes ({format_size(info['dri_file_size'])})")
    print(f"  Cluster Size      : {vh.cluster_size} bytes | Total Clusters: {vh.total_clusters}")
    print(f"  FAT Offset / Size : {vh.fat_offset} / {vh.fat_size_bytes} bytes")
    print(f"  Data Offset       : {vh.data_offset} bytes")
    print(f"  Embedded KEY      : Offset={vh.key_embedded_offset}, Size={vh.key_embedded_size} bytes")
    print(f"  Limits            : MaxFiles={vh.max_files}, MaxFile={vh.max_file_size // (1024*1024)} MiB, Critical<={vh.critical_threshold // (1024*1024)} MiB")
    if kh is not None:
        print(f"  Key Header Magic  : {kh.magic.decode('ascii')} | PBKDF2={kh.kdf_iterations} rounds")
        print(f"  Volume UUID (.KEY): {format_uuid(kh.volume_uuid)} ({'UUID MATCHED' if info['uuid_match'] else 'UUID MISMATCH!'})")
    print("+----------------------------------------------------------------------------+")
    return 0


def _cmd_mount(args: argparse.Namespace) -> int:
    print(f"[MyFS] Dang xac thuc & mo Volume: {args.dri} ...")
    with MyFSVolume() as vol:
        rep = vol.mount_volume(
            dri_path=args.dri,
            master_password=args.password,
            key_path=args.key,
            drive_letter=args.drive,
        )
        print("+----------------------------------------------------------------------------+")
        print("| [OK] XAC THUC & MO VOLUME THANH CONG                                       |")
        print("+----------------------------------------------------------------------------+")
        print(f"  Volume Mode       : {rep['mode'].name}")
        print(f"  Volume UUID       : {rep['volume_uuid']} [MATCHED]")
        print(f"  Header CRC32      : VALID")
        print(f"  Master Password   : VERIFIED (PBKDF2={rep['kdf_iterations']} + master_key_hmac)")
        print(f"  Global HMAC-256   : VALID (MyFS.KEY toan ven 100%)")
        print(
            f"  RAM VirtualLock   : Entries={'LOCKED' if rep['ram_locked_entries'] else 'ALLOCATED'}"
            f" | FAT={'LOCKED' if rep['ram_locked_fat'] else 'ALLOCATED'}"
        )
        free_slots = 127 - int(rep["active_files"]) - int(rep["soft_deleted_files"])
        print(
            f"  Tap tin trong Vol : Active={rep['active_files']}"
            f" | Soft-Deleted={rep['soft_deleted_files']} | Free Slots={free_slots}/127"
        )
        print(
            f"  Trang thai FAT    : Free={rep['free_clusters']}"
            f" | Used={rep['used_clusters']}"
            f" | Soft-Deleted={rep['soft_deleted_clusters']}"
            f" / Total={rep['total_clusters']} clusters"
        )
        print(f"  WinFsp Bridge     : {rep['winfsp_note']}")
        print(f"  Thoi gian xac thuc: {float(rep['elapsed_ms']):.1f} ms")
        print("+----------------------------------------------------------------------------+")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        rep = vol.mount_volume(args.dri, args.password, key_path=args.key)
        items = vol.list_files(show_deleted=args.show_deleted)

        mode_label = "ACTIVE + SOFT_DELETED (--show-deleted)" if args.show_deleted else "ACTIVE ONLY"
        print(f"[MyFS] Volume UUID: {rep['volume_uuid']} | Che do: {rep['mode'].name} | Loc: {mode_label}")
        if not items:
            print("+----------------------------------------------------------------------------+")
            print("| (Volume hien tai chua co tap tin nao phu hop bo loc)                       |")
            print("+----------------------------------------------------------------------------+")
            return 0

        if not args.show_deleted:
            print("+----+----------------------+------------+-------+------------+------------------------+---------------------+")
            print("| ID | Filename             | Size       | Attr  | Protection | Original Path          | Modified Time       |")
            print("+----+----------------------+------------+-------+------------+------------------------+---------------------+")
            for it in items:
                print(
                    f"| {it.file_id:>2} "
                    f"| {_truncate(it.filename, 20):<20} "
                    f"| {it.size_human:>10} "
                    f"| {it.attributes_str:<5} "
                    f"| {it.protection_str:<10} "
                    f"| {_truncate(it.original_path, 22):<22} "
                    f"| {it.modified_str:<19} |"
                )
            print("+----+----------------------+------------+-------+------------+------------------------+---------------------+")
            print(f"Tong cong: {len(items)} tap tin ACTIVE (Toi da 127).")
        else:
            print("+----+---------+----------------------+------------+-------+------------+---------------------+---------------------------------------------+")
            print("| ID | Status  | Filename             | Size       | Attr  | Protection | Modified Time       | Recovery Status (FAT Bit 31 Scan)           |")
            print("+----+---------+----------------------+------------+-------+------------+---------------------+---------------------------------------------+")
            active_n = deleted_n = rec_n = 0
            for it in items:
                st = "ACTIVE" if it.status == EntryStatus.ACTIVE else "DELETED"
                if it.status == EntryStatus.ACTIVE:
                    active_n += 1
                else:
                    deleted_n += 1
                    if it.recoverable:
                        rec_n += 1
                print(
                    f"| {it.file_id:>2} "
                    f"| {st:<7} "
                    f"| {_truncate(it.filename, 20):<20} "
                    f"| {it.size_human:>10} "
                    f"| {it.attributes_str:<5} "
                    f"| {it.protection_str:<10} "
                    f"| {it.modified_str:<19} "
                    f"| {_truncate(it.recovery_note, 43):<43} |"
                )
            print("+----+---------+----------------------+------------+-------+------------+---------------------+---------------------------------------------+")
            print(
                f"Tong cong: {len(items)} muc ({active_n} ACTIVE, {deleted_n} SOFT_DELETED; "
                f"trong do {rec_n}/{deleted_n} co the phuc hoi)."
            )
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.import_file(
            host_filepath=args.file,
            custom_password=args.file_password,
            force_critical=args.critical,
            target_filename=args.name,
        )
        print("+----------------------------------------------------------------------------+")
        print("| [OK] IMPORT TAP TIN VAO MyFS THANH CONG                                    |")
        print("+----------------------------------------------------------------------------+")
        print(f"  File ID           : {res['file_id']}")
        print(f"  Filename          : {res['filename']}")
        print(f"  Original Path     : {res['original_path']}")
        print(f"  File Size         : {res['file_size']} bytes ({format_size(int(res['file_size']))})")
        print(f"  Attributes (RHSAC): {res['attributes']}")
        print(f"  Protection        : {res['protection']} (isCritical={res['is_critical']})")
        print(f"  Clusters Allocated: {res['clusters_allocated']}")
        if res["reclaimed_files"]:
            print(f"  Lazy Reclaimed    : {', '.join(res['reclaimed_files'])} (FIFO)")
        print("+----------------------------------------------------------------------------+")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.export_file(
            identifier=args.target,
            restore_original=args.restore_original,
            custom_dir=args.out_dir,
            file_password=args.file_password,
        )
        print("+----------------------------------------------------------------------------+")
        print("| [OK] EXPORT TAP TIN RA WINDOWS THANH CONG                                  |")
        print("+----------------------------------------------------------------------------+")
        print(f"  File ID / Name    : #{res['file_id']} - {res['filename']}")
        print(f"  Output Path       : {res['output_path']}")
        print(f"  File Size         : {res['file_size']} bytes ({format_size(int(res['file_size']))})")
        print(f"  HMAC-SHA256 Check : {'VERIFIED (100% toan ven)' if res['hmac_verified'] else 'N/A (ClearText)'}")
        print(f"  Restored Win Attr : {res['restored_attributes']} (da khôi phuc 3 moc FILETIME)")
        print("+----------------------------------------------------------------------------+")
    return 0


def _cmd_passwd(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.change_file_password(
            identifier=args.target,
            auth_password=args.auth_password,
            new_password=args.new_password,
        )
        print(
            f"[OK] Da cap nhat mat khau cho '{res['filename']}' (ID={res['file_id']}) "
            f"[{res['old_protection']} -> {res['new_protection']}] tuc thi O(1) (khong ma hoa lai du lieu .DRI)."
        )
    return 0


def _cmd_master_passwd(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.change_master_password(args.password, args.new_password)
        print(
            f"[OK] Da doi Master Password cho Volume {res['volume_uuid']} tuc thi O(1) "
            f"(chi boc lai Master Key, khong ma hoa lai du lieu)."
        )
    return 0


def _cmd_critical(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        if args.enable:
            res = vol.enable_critical(args.target, custom_password=args.file_password)
            print(
                f"[OK] Da BAT isCritical tai cho cho '{res['filename']}' (ID={res['file_id']}) | "
                f"Attr={res['attributes']} | Protection={res['protection']}"
            )
        else:
            res = vol.disable_critical(args.target, auth_password=args.auth_password)
            print(
                f"[OK] Da TAT isCritical (giai ma ve ClearText) cho '{res['filename']}' (ID={res['file_id']}) | "
                f"Attr={res['attributes']} | Protection={res['protection']}"
            )
    return 0


def _cmd_attrib(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        win_bits = _parse_win_attr_string(args.set)
        res = vol.set_file_attributes(args.target, win_bits, auth_password=args.auth_password)
        print(
            f"[OK] Da cap nhat thuoc tinh Windows cho '{res['filename']}' (ID={res['file_id']}): "
            f"{res['old_attributes']} -> {res['new_attributes']}"
        )
    return 0


def _cmd_delete(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.soft_delete(args.target, auth_password=args.auth_password)
        print(
            f"[OK] Da XOA MEM '{res['filename']}' (ID={res['file_id']}) | "
            f"Da bat Bit 31 tren {res['soft_deleted_clusters']} clusters FAT (co the phuc hoi)."
        )
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.recover_file(args.target, auth_password=args.file_password)
        rename_note = f" (doi ten thanh '{res['recovered_filename']}' do trung ten)" if res["renamed"] else ""
        print(
            f"[OK] Da PHUC HOI '{res['original_filename']}'{rename_note} (ID={res['file_id']}) | "
            f"Khoi phuc {res['clusters_restored']} clusters | HMAC={'VERIFIED' if res['hmac_verified'] else 'N/A'}"
        )
    return 0


def _cmd_wipe(args: argparse.Namespace) -> int:
    with MyFSVolume() as vol:
        vol.mount_volume(args.dri, args.password, key_path=args.key)
        res = vol.permanent_delete(args.target, auth_password=args.auth_password)
        print(
            f"[OK] Da XOA VINH VIEN '{res['filename']}' (ID={res['file_id']}) | "
            f"Da ghi de {res['clusters_wiped']} clusters ({res['passes']})."
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="myfs_cli.py",
        description="MyFS Manager CLI v1.0 - He thong Tap tin Bao mat (Python + AES-256-CTR + HMAC-SHA256 + Soft-Delete FAT)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. create
    p = sub.add_parser("create", help="Tao Volume moi (dual hoac standalone)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--mode", choices=["dual", "standalone"], default="dual")
    p.add_argument("--size", type=int, default=16, help="Dung luong vung du lieu theo MiB (mac dinh: 16)")
    p.add_argument("--iterations", type=int, default=MYFS_DEFAULT_KDF_ITERATIONS, help="So vong PBKDF2 (mac dinh: 600000)")
    p.set_defaults(func=_cmd_create)

    # 2. info
    p = sub.add_parser("info", help="Xem Volume Header & kiem tra CRC32 (khong can mat khau)")
    _add_volume_args(p, need_password=False)
    p.set_defaults(func=_cmd_info)

    # 3. mount
    p = sub.add_parser("mount", help="Xac thuc & Mo Volume (CRC32, UUID, PBKDF2, Global HMAC, VirtualLock)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--drive", default=None, help="Ky tu o dia ao Windows (VD: M:) cho tang WinFsp")
    p.set_defaults(func=_cmd_mount)

    # 4. list
    p = sub.add_parser("list", help="Liet ke tap tin trong Volume")
    _add_volume_args(p, need_password=True)
    p.add_argument("--show-deleted", action="store_true", help="Hien thi them file xoa mem + quet Bit 31 FAT")
    p.set_defaults(func=_cmd_list)

    # 5. import
    p = sub.add_parser("import", help="Nhap tap tin tu Windows vao MyFS")
    _add_volume_args(p, need_password=True)
    p.add_argument("--file", required=True, help="Duong dan tap tin nguon tren Windows")
    p.add_argument("--file-password", default=None, help="Mat khau rieng bao ve tap tin (CustomPass)")
    p.add_argument("--critical", action="store_true", help="Ep bat isCritical ke ca voi file > 100 MiB")
    p.add_argument("--name", default=None, help="Doi ten tap tin khi luu vao Volume")
    p.set_defaults(func=_cmd_import)

    # 6. export
    p = sub.add_parser("export", help="Xuat tap tin tu MyFS ra Windows")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin can xuat")
    grp_dest = p.add_mutually_exclusive_group(required=True)
    grp_dest.add_argument("--out-dir", default=None, help="Thu muc dich tuy chon (CUSTOM_DIR)")
    grp_dest.add_argument("--restore-original", action="store_true", help="Khoi phuc dung duong dan goc Windows")
    p.add_argument("--file-password", default=None, help="Mat khau rieng (neu file la CustomPass)")
    p.set_defaults(func=_cmd_export)

    # 7. passwd
    p = sub.add_parser("passwd", help="Dat/Doi mat khau rieng cua tap tin tuc thi O(1)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin")
    p.add_argument("--auth-password", required=True, help="Mat khau hien tai (MasterPass neu MasterKey; Pass cu neu CustomPass)")
    p.add_argument("--new-password", required=True, help="Mat khau rieng moi cho tap tin")
    p.set_defaults(func=_cmd_passwd)

    # 8. master-passwd
    p = sub.add_parser("master-passwd", help="Doi Master Password cua Volume tuc thi O(1)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--new-password", required=True, help="Master Password moi")
    p.set_defaults(func=_cmd_master_passwd)

    # 9. critical
    p = sub.add_parser("critical", help="Bat / Tat isCritical tai cho (ma hoa / giai ma in-place)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin")
    grp_c = p.add_mutually_exclusive_group(required=True)
    grp_c.add_argument("--enable", action="store_true", help="Bat isCritical (ClearText -> Encrypted)")
    grp_c.add_argument("--disable", action="store_true", help="Tat isCritical (Encrypted -> ClearText)")
    p.add_argument("--auth-password", default=None, help="Mat khau xac thuc khi tat isCritical")
    p.add_argument("--file-password", default=None, help="Mat khau rieng tuy chon khi bat isCritical")
    p.set_defaults(func=_cmd_critical)

    # 10. attrib
    p = sub.add_parser("attrib", help="Sua 4 thuoc tinh Windows (R, H, S, A)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin")
    p.add_argument("--set", required=True, help="Chuoi thuoc tinh moi (VD: 'R-A', 'RHSA', 'NONE')")
    p.add_argument("--auth-password", default=None, help="Mat khau xac thuc (bat buoc neu file isCritical)")
    p.set_defaults(func=_cmd_attrib)

    # 11. delete (Soft Delete)
    p = sub.add_parser("delete", help="Xoa mem tap tin (bat Bit 31 FAT, co the phuc hoi)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin")
    p.add_argument("--auth-password", default=None, help="Mat khau xac thuc (bat buoc neu file isCritical)")
    p.set_defaults(func=_cmd_delete)

    # 12. recover
    p = sub.add_parser("recover", help="Phuc hoi tap tin da xoa mem")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin da xoa mem")
    p.add_argument("--file-password", default=None, help="Mat khau rieng (neu file xoa mem la CustomPass)")
    p.set_defaults(func=_cmd_recover)

    # 13. wipe (Permanent Delete)
    p = sub.add_parser("wipe", help="Xoa vinh vien tap tin (ghi de Random + 0x00 + Cryptographic Erasure)")
    _add_volume_args(p, need_password=True)
    p.add_argument("--target", required=True, help="ID hoac ten tap tin")
    p.add_argument("--auth-password", default=None, help="Mat khau xac thuc (bat buoc neu file isCritical)")
    p.set_defaults(func=_cmd_wipe)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    _configure_utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except MyFSError as err:
        print(f"[FAIL] Thao tac bi tu choi | Ma loi: {err.status.name}", file=sys.stderr)
        print(f"       Chi tiet: {err.message}", file=sys.stderr)
        return int(err.status)
    except Exception as exc:
        print(f"[ERROR] Loi he thong ngoai du kien: {exc}", file=sys.stderr)
        return 99


if __name__ == "__main__":
    sys.exit(main())
