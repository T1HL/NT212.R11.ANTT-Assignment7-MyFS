# BÁO CÁO QUÁ TRÌNH KIỂM THỬ TOÀN BỘ KỊCH BẢN HỆ THỐNG TẬP TIN MyFS

Tài liệu này ghi nhận chi tiết **từng bước quá trình kiểm thử thực tế** toàn bộ các chức năng và yêu cầu bảo mật của hệ thống tập tin **MyFS (v1.0 - Python)** theo bản thiết kế [MyFS.md](MyFS.md), kèm **ảnh chụp màn hình dòng lệnh thực tế** được trích xuất nguyên văn từ quá trình chạy trên Windows PowerShell.

* **Môi trường kiểm thử:** Windows x64, Python 3.13.2, `cryptography 44.0.3`, `pytest 9.2.0`, `Pillow 13.0.0`, `rich 15.0.0`.
* **Công cụ tái lập tự động:** Chạy lại toàn bộ 10 kịch bản và tái tạo ảnh chụp bằng lệnh `python scripts/capture_test_walkthrough.py`.

---

## Tổng kết kết quả kiểm thử toàn diện

| Kịch bản | Nhóm tính năng (Theo `MyFS.md`) | Kết quả thực tế | Trạng thái |
| :---: | :--- | :--- | :---: |
| **KB-01** | Kiểm tra môi trường & Bộ kiểm thử tự động `pytest -v` (`TC-01` -> `TC-08`) | `9 passed, 0 failed, 0 warnings` | **PASS** |
| **KB-02** | Giao diện dòng lệnh tổng hợp (`myfs_cli.py --help`) | Hiển thị đủ 13 lệnh con | **PASS** |
| **KB-03** | **Mục 4.1:** Tạo Volume (`Standalone` & `Dual-Disk`, 600,000 vòng PBKDF2) + `info` | Đúng hình học, `CRC32 VALID`, `UUID MATCHED` | **PASS** |
| **KB-04** | **Mục 4.2:** Xác thực & Mở Volume hợp lệ (`Standalone` + `--drive M:`, `Dual-Disk`) | Đủ 4 tầng xác thực, `RAM VirtualLock: LOCKED` | **PASS** |
| **KB-05** | **Mục 4.2 (Bảo mật):** 4 kịch bản từ chối Mount (sai pass, thiếu `.KEY`, lệch UUID, sửa 1 bit `.KEY`) | Chặn chính xác 4 mã lỗi `ERR_*` (8, 6, 7, 9) | **PASS** |
| **KB-06** | **Mục 4.3 & 4.4:** Import tập tin (`MasterKey`, `CustomPass`, chặn `>1000 MiB`) & `list` | Tự gán `isCritical`, giữ `RH-AC`, chặn `>1000 MiB` (11) | **PASS** |
| **KB-07** | **Mục 4.5:** Export (`RESTORE_ORIGINAL`, `CUSTOM_DIR`, sai mật khẩu file, giả mạo 1 bit `.DRI`) | Khôi phục đường dẫn/thuộc tính/FILETIME; chặn HMAC hỏng (17) | **PASS** |
| **KB-08** | **Mục 3.2 & 4.6:** `passwd` $O(1)$, `attrib`, `critical` (`--disable`/`--enable`), `master-passwd` $O(1)$ | Tuân thủ đúng ma trận chuyển đổi & `VerifyFileAccess` | **PASS** |
| **KB-09** | **Mục 4.7A & 4.7C:** Xóa mềm (`delete`), `list --show-deleted` (Bit 31 FAT) & Phục hồi (`recover`) | Báo `RECOVERABLE (3/3 clusters intact)`, phục hồi + HMAC OK | **PASS** |
| **KB-10** | **Mục 4.7B & 4.7D:** Thu hồi lười FIFO (`Lazy Reclamation`) & Xóa vĩnh viễn 2-Pass (`wipe`) | Tự thu hồi `chunk_A.bin` (FIFO); `wipe` xóa sạch hoàn toàn | **PASS** |

---

## Chi tiết quá trình kiểm thử từng kịch bản

### Kịch bản 1: Kiểm tra môi trường & Chạy bộ kiểm thử tự động (`pytest -v`)

* **Mục tiêu:** Xác minh toàn bộ cấu trúc nhị phân (`512B`, `256B`, `1024B`, `130,336B`), thuật toán mật mã (`AES-256-CTR` giải mã ngẫu nhiên tại offset lẻ `137`), giới hạn `100 MiB` / `1000 MiB` / `127` tập tin, cơ chế Win32 API và lớp cầu nối `MyFSWinFspBridge`.
* **Các bước thực hiện:**
  1. Kiểm tra phiên bản trình thông dịch `python --version`.
  2. Chạy toàn bộ bộ kiểm thử tự động `python -m pytest -v`.
* **Kết quả thực tế:** Cả **9/9 bài kiểm thử** đều vượt qua (`PASSED`) không có lỗi và không có cảnh báo (`0 warnings`).

![Kịch bản 1 - Kiểm tra môi trường và pytest](docs/screenshots/01_env_and_pytest.png)

---

### Kịch bản 2: Kiểm tra giao diện trợ giúp dòng lệnh (`myfs_cli.py --help`)

* **Mục tiêu:** Đảm bảo giao diện CLI hiển thị rõ ràng danh sách 13 lệnh quản trị bao phủ toàn bộ yêu cầu trong `MyFS.md`.
* **Bước thực hiện:** Chạy `python myfs_cli.py --help`.
* **Kết quả thực tế:** Hiển thị đầy đủ 13 lệnh (`create`, `info`, `mount`, `list`, `import`, `export`, `passwd`, `master-passwd`, `critical`, `attrib`, `delete`, `recover`, `wipe`), exit code `0`.

![Kịch bản 2 - Giao diện trợ giúp dòng lệnh](docs/screenshots/02_cli_help.png)

---

### Kịch bản 3: Chức năng 1 — Tạo Volume (`Standalone` & `Dual-Disk`) và Kiểm tra Header (`info`)

* **Mục tiêu:** Xác minh `CreateVolume` (Mục 4.1) hoạt động đúng cho cả hai chế độ lưu trữ với chuẩn **600,000 vòng PBKDF2-HMAC-SHA256**, cấp phát dung lượng bằng Win32 `SetFilePointerEx` + `SetEndOfFile` và tính đúng mã `CRC32` trên 96 byte đầu.
* **Các bước thực hiện:**
  1. Tạo Volume **Standalone** 4 MiB (`demo_work\Standalone.DRI`).
  2. Tạo Volume **Dual-Disk** 2 MiB (`demo_work\Cloud_MyFS.DRI` + `demo_work\USB_MyFS.KEY`).
  3. Chạy `info` (không cần mật khẩu) kiểm tra hình học và tính hợp lệ của `Header CRC32` & `Volume UUID`.
* **Kết quả thực tế:**
  * Standalone: `Embedded KEY` nằm tại offset `512` (`130,336 B`), `FAT Offset = 131,584`, `Data Offset = 196,608` (căn lề bội số 64 KiB).
  * Dual-Disk: `USB_MyFS.KEY` có kích thước chính xác **130,336 bytes**, `FAT Offset = 512`, `Data Offset = 65,536`.
  * Lệnh `info` xác nhận `Header CRC32: VALID` và `UUID MATCHED`.

![Kịch bản 3 - Tạo Volume Standalone, Dual-Disk và Inspect Header](docs/screenshots/03_create_and_info.png)

---

### Kịch bản 4: Chức năng 2 — Xác thực & Mở Volume hợp lệ (`mount`)

* **Mục tiêu:** Kiểm chứng đủ 8 bước của `MountVolume` (Mục 4.2) bao gồm kiểm tra `CRC32`, khớp `UUID`, xác thực `PBKDF2 (600,000) + master_key_hmac`, kiểm tra `Global HMAC-SHA256`, khóa vùng nhớ RAM bằng Win32 `VirtualLock` và kiểm tra sẵn sàng cầu nối WinFsp khi truyền `--drive M:`.
* **Các bước thực hiện:**
  1. Chạy `mount` trên `Standalone.DRI` kèm `--drive M:`.
  2. Chạy `mount` trên cặp tệp Dual-Disk `Cloud_MyFS.DRI` + `USB_MyFS.KEY`.
* **Kết quả thực tế:** Cả hai chế độ đều xác thực thành công, hiển thị `RAM VirtualLock: Entries=LOCKED | FAT=LOCKED`, `Global HMAC-256: VALID`, thống kê chính xác số cluster trống (64 clusters / 32 clusters) và báo trạng thái cầu nối WinFsp minh bạch.

![Kịch bản 4 - Xác thực và Mở Volume hợp lệ](docs/screenshots/04_mount_valid.png)

---

### Kịch bản 5: Chức năng 2 (Bảo mật) — Từ chối Mount trước 4 kịch bản lỗi & tấn công giả mạo

* **Mục tiêu:** Chứng minh hàng rào bảo vệ đa tầng của `MountVolume` chặn đứng mọi truy cập trái phép hoặc can thiệp nhị phân.
* **Các bước thực hiện:**
  1. Nhập sai Master Password (`"SaiMatKhau999"`).
  2. Gỡ/truyền đường dẫn `Missing_USB.KEY` không tồn tại.
  3. Tráo tệp `Other.KEY` lấy từ một Volume khác (khác `volume_uuid`).
  4. Tạo bản sao `Tampered_USB.KEY` và **lật đúng 1 bit** tại byte thứ `256 + 600` trong vùng Encrypted Entry Table rồi tiến hành `mount`.
* **Kết quả thực tế:** Hệ thống từ chối Mount ngay lập tức trong cả 4 tình huống với mã lỗi chuẩn:
  1. `ERR_WRONG_MASTER_PASSWORD` (exit code `8`)
  2. `ERR_MISSING_DISK` (exit code `6`)
  3. `ERR_VOLUME_MISMATCH` (exit code `7`)
  4. `ERR_METADATA_TAMPERED` (exit code `9` — Global HMAC-SHA256 phát hiện tức thì sự thay đổi 1 bit)

![Kịch bản 5 - Kiểm thử bảo mật MountVolume](docs/screenshots/05_mount_security_errors.png)

---

### Kịch bản 6: Chức năng 3 & 4 — Nhập tập tin (`import`) & Liệt kê tập tin (`list`)

* **Mục tiêu:** Xác minh quy trình `ImportFile` (Mục 4.4) và `ListFiles` (Mục 4.3): tự động đọc thuộc tính Windows `R, H, S, A`, tự động gán `isCritical = 1` cho tập tin $\le 100\text{ MiB}$, hỗ trợ mật khẩu riêng `CustomPass`, chặn tuyệt đối tập tin $> 1000\text{ MiB}$ và hiển thị bảng tập tin chuẩn.
* **Các bước thực hiện:**
  1. Gán thuộc tính Windows `ReadOnly + Hidden + Archive` cho `BaoCao_Mat.pdf` (~175 KiB) rồi chạy `import`.
  2. Import `private_key.pem` kèm mật khẩu riêng `--file-password "FilePass#123"`.
  3. Tạo tệp `over_1000mb.iso` kích thước `1001 MiB` và thử `import`.
  4. Chạy `list` để kiểm tra danh sách tập tin `ACTIVE`.
* **Kết quả thực tế:**
  * `BaoCao_Mat.pdf` được lưu ở chế độ `MasterKey`, `Attributes (RHSAC): RH-AC`, chiếm 3 clusters.
  * `private_key.pem` được lưu ở chế độ `CustomPass`, `Attributes (RHSAC): ---AC`, chiếm 1 cluster.
  * `over_1000mb.iso` bị chặn tuyệt đối với `ERR_FILE_EXCEEDS_1000MB` (exit code `11`).
  * Lệnh `list` hiển thị chính xác bảng 2 tập tin `ACTIVE` với đủ 7 cột.

![Kịch bản 6 - Import tập tin và ListFiles](docs/screenshots/06_import_and_list.png)

---

### Kịch bản 7: Chức năng 5 — Xuất tập tin (`export`) & Chặn xuất khi phát hiện giả mạo dữ liệu

* **Mục tiêu:** Xác minh `ExportFile` (Mục 4.5) với cả hai chế độ `RESTORE_ORIGINAL` và `CUSTOM_DIR`, xác thực mật khẩu riêng, khôi phục 3 mốc `FILETIME` + 4 thuộc tính Windows, và kiểm tra tính toàn vẹn **Encrypt-then-MAC (`data_hmac`)** trước khi ghi file đích.
* **Các bước thực hiện:**
  1. Xóa tệp gốc `demo_work\host_origin\BaoCao_Mat.pdf` rồi chạy `export --restore-original`.
  2. Thử export `private_key.pem` với sai mật khẩu riêng (`"WrongFilePass"`).
  3. Export `private_key.pem` ra `demo_work\exported` với đúng mật khẩu (`"FilePass#123"`).
  4. Tạo bản sao `CorruptedData.DRI` có **1 byte bị sửa đổi** ngay trong Cluster 1 của vùng dữ liệu rồi chạy `export`.
* **Kết quả thực tế:**
  * Bước 1: Tệp được khôi phục về đúng đường dẫn gốc, `HMAC-SHA256 Check: VERIFIED`, khôi phục thuộc tính `RH-A-` (đã loại bit `C`) và 3 mốc `FILETIME`.
  * Bước 2: Bị chặn với `ERR_WRONG_FILE_PASSWORD` (exit code `16`).
  * Bước 3: Export thành công ra thư mục `demo_work\exported`, `HMAC-SHA256 Check: VERIFIED`.
  * Bước 4: Hệ thống phát hiện sai lệch `data_hmac`, dừng xuất ngay và trả về `ERR_DATA_CORRUPTED` (exit code `17`).

![Kịch bản 7 - Export và kiểm tra toàn vẹn HMAC](docs/screenshots/07_export_and_tamper.png)

---

### Kịch bản 8: Chức năng 6 — Quản lý mật khẩu $O(1)$, sửa thuộc tính & chuyển đổi `isCritical` tại chỗ

* **Mục tiêu:** Kiểm chứng trọn vẹn Ma trận chuyển đổi trạng thái Mục 3.2 và hàm gác cổng `VerifyFileAccess` (Mục 4.6).
* **Các bước thực hiện:**
  1. Chạy `passwd` chuyển `BaoCao_Mat.pdf` từ `MasterKey` sang `CustomPass` (`"ReportPass#99"`) bằng xác thực Master Password.
  2. Thử đổi thuộc tính Windows (`attrib --set R-SA`) với mật khẩu sai -> sau đó chạy lại với mật khẩu đúng `"ReportPass#99"`.
  3. Chạy `critical --disable` để giải mã tại chỗ về `ClearText`, rồi chạy `critical --enable` để mã hóa tại chỗ trở lại `MasterKey`.
  4. Chạy `master-passwd` đổi Master Password sang `"MasterNew@2026!"` tức thì $O(1)$.
* **Kết quả thực tế:**
  * `passwd` cập nhật `[MasterKey -> CustomPass]` tức thì $O(1)$ không mã hóa lại `.DRI`.
  * `attrib` chặn mật khẩu sai (`ERR_WRONG_FILE_PASSWORD`, exit code `16`), cho phép khi đúng mật khẩu (`RH-AC -> R-SAC`).
  * `critical --disable` giải mã về `ClearText` (`Attr=R-SA-`), xóa sạch khóa; `critical --enable` mã hóa lại thành `MasterKey` (`Attr=R-SAC`).
  * `master-passwd` bọc lại `Master_Key` tức thì $O(1)$ thành công.

![Kịch bản 8 - Quản lý mật khẩu O(1), thuộc tính và chuyển đổi isCritical](docs/screenshots/08_security_and_passwd.png)

---

### Kịch bản 9: Chức năng 7 (A & C) — Xóa mềm (`delete`), `list --show-deleted` & Phục hồi (`recover`)

* **Mục tiêu:** Xác minh cơ chế **Soft-Delete FAT (Bit 31 `0x80000000`)** không phá hủy chuỗi liên kết cluster và cho phép phục hồi có kiểm chứng toàn vẹn `HMAC-SHA256`.
* **Các bước thực hiện:**
  1. Chạy `delete` xóa mềm `BaoCao_Mat.pdf` (xác thực bằng Master Password mới `"MasterNew@2026!"`).
  2. Chạy `list --show-deleted` để quét Bit 31 bảng FAT.
  3. Chạy `recover` phục hồi `BaoCao_Mat.pdf`.
  4. Chạy `list` xác nhận tập tin đã quay lại trạng thái `ACTIVE`.
* **Kết quả thực tế:**
  * `delete` bật Bit 31 trên cả 3 clusters FAT mà không đụng vùng dữ liệu `.DRI`.
  * `list --show-deleted` hiển thị `DELETED | BaoCao_Mat.pdf | RECOVERABLE (3/3 clusters intact)`.
  * `recover` kiểm tra toàn vẹn `HMAC=VERIFIED`, xóa Bit 31 trên 3 clusters và khôi phục tập tin về `ACTIVE` thành công.

![Kịch bản 9 - Xóa mềm, List --show-deleted và Phục hồi](docs/screenshots/09_soft_delete_and_recover.png)

---

### Kịch bản 10: Chức năng 7 (B & D) — Thu hồi lười FIFO (`Lazy Reclamation`) & Xóa vĩnh viễn (`wipe`)

* **Mục tiêu:** Chứng minh hai cơ chế quản trị không gian đĩa nâng cao ở Mục 4.7B và 4.7D:
  * Tự động thu hồi cluster của tập tin xóa mềm cũ nhất theo thứ tự **FIFO** khi vùng trống không đủ.
  * Xóa vĩnh viễn 2 lượt (**CSPRNG Random + `0x00` + Cryptographic Erasure**) không để lại khả năng phục hồi.
* **Các bước thực hiện:**
  1. Tạo Volume `Small_1MB.DRI` dung lượng 1 MiB (16 clusters), import `chunk_A.bin` (7 clusters) và `chunk_B.bin` (7 clusters) -> chỉ còn 2 clusters trống.
  2. Xóa mềm `chunk_A.bin` (`delete`).
  3. Import `chunk_C.bin` (cần 7 clusters > 2 clusters trống) để kích hoạt **Lazy Reclamation FIFO**.
  4. Chạy `wipe` xóa vĩnh viễn `chunk_B.bin`.
  5. Chạy `list --show-deleted` để kiểm tra trạng thái cuối cùng của Volume.
* **Kết quả thực tế:**
  * Khi import `chunk_C.bin`, hệ thống tự động thu hồi chuỗi cluster của `chunk_A.bin` và báo rõ: `Lazy Reclaimed : chunk_A.bin (FIFO)`.
  * Lệnh `wipe` ghi đè sạch 7 clusters của `chunk_B.bin` (`2-Pass (CSPRNG Random + 0x00 + Cryptographic Erasure)`).
  * Lệnh `list --show-deleted` xác nhận chỉ còn duy nhất `chunk_C.bin` (`ACTIVE`), hoàn toàn không còn vết `chunk_A.bin` hay `chunk_B.bin`.

![Kịch bản 10 - Lazy Reclamation FIFO và Xóa vĩnh viễn Wipe](docs/screenshots/10_lazy_reclaim_and_wipe.png)
