# MyFS — Hệ thống Tập tin Bảo mật (v1.0 - Python)

Hiện thực đầy đủ bản thiết kế kiến trúc hệ thống tập tin bảo mật **MyFS** trên Windows bằng **Python 3** (`cryptography` + Win32 API `ctypes`), hỗ trợ mô hình lưu trữ **Split Dual-Disk** (`MyFS.DRI` + `MyFS.KEY`) và **Standalone** (nhúng `MyFS.KEY` trong `MyFS.DRI`).

## Tính năng đã hiện thực (100% theo `MyFS.md`)

1. **Tạo Volume (`create`):** Chế độ Dual-Disk & Standalone, cấu trúc nhị phân chính xác (`512B` Volume Header + CRC32, `256B` Key Header, `127 × 1024B` Encrypted Entry Table, `32B` Global HMAC -> `MyFS.KEY = 130,336B`), cấp phát đĩa bằng `SetFilePointerEx` + `SetEndOfFile`.
2. **Xác thực & Mở Volume (`mount`, `info`):** Kiểm tra 4 tầng (CRC32, khớp `volume_uuid`, `PBKDF2-HMAC-SHA256` 600,000 vòng + `master_key_hmac`, `Global HMAC-SHA256`), khóa RAM bằng `VirtualLock` và xóa trắng an toàn khi đóng.
3. **Liệt kê tập tin (`list`, `list --show-deleted`):** Hiển thị đầy đủ `RHSAC`, chế độ bảo vệ (`ClearText` / `MasterKey` / `CustomPass`), đường dẫn gốc Windows và quét Bit 31 bảng FAT đánh giá khả năng phục hồi.
4. **Nhập / Xuất tập tin (`import`, `export`):** Chặn cứng `> 1000 MiB`, tự động bật `isCritical` cho tập tin $\le 100\text{ MiB}$, đọc/khôi phục 4 thuộc tính Windows (`R, H, S, A`) và 3 mốc `FILETIME`, kiểm tra toàn vẹn Encrypt-then-MAC trước khi xuất.
5. **Quản lý mật khẩu & `isCritical` (`passwd`, `master-passwd`, `critical`, `attrib`):** Đổi mật khẩu tập tin và Master Password tức thì $O(1)$ (Envelope Encryption), bật/tắt `isCritical` tại chỗ, kiểm soát sửa thuộc tính qua `VerifyFileAccess`.
6. **Xóa mềm, Thu hồi lười FIFO, Phục hồi & Xóa vĩnh viễn (`delete`, `recover`, `wipe`):** Soft-Delete FAT Bit 31, Lazy Reclamation FIFO, phục hồi có kiểm chứng HMAC (tự đổi tên nếu trùng), và xóa vĩnh viễn 2-Pass (`CSPRNG Random + 0x00 + Cryptographic Erasure`).
7. **Lớp cầu nối ổ đĩa ảo WinFsp (`myfs/winfsp_bridge.py`):** Ánh xạ các callback WinFsp kèm `SessionUnlockCache` trên RAM.

## Chạy nhanh

```powershell
python -m pip install -r requirements.txt
python -m pytest -v
python myfs_cli.py --help
```

## Tài liệu chi tiết

* Bản thiết kế kiến trúc gốc: [MyFS.md](MyFS.md)
* Kiến trúc & hàm ý chức năng các tệp mã nguồn: [KIEN_TRUC_MA_NGUON.md](KIEN_TRUC_MA_NGUON.md)
* Hướng dẫn cài đặt, sử dụng & bảng kiểm thử: [HUONG_DAN_SU_DUNG.md](HUONG_DAN_SU_DUNG.md)
* Báo cáo kết quả kiểm thử từng bước kèm 10 ảnh chụp CLI thực tế: [BAO_CAO_KIEM_THU.md](BAO_CAO_KIEM_THU.md)
