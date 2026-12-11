# KIẾN TRÚC & CHỨC NĂNG CÁC TỆP MÃ NGUỒN MyFS (v1.0 - Python)

Tài liệu này mô tả **hàm ý thiết kế, vai trò kiến trúc và các lớp/hàm cốt lõi** của toàn bộ các tệp mã nguồn trong dự án **MyFS**, giúp người đọc nhanh chóng nắm bắt luồng xử lý từ giao diện dòng lệnh đến tầng lõi mật mã và Win32 API.

---

## 1. Sơ đồ quan hệ giữa các tệp mã nguồn

```mermaid
flowchart TD
    CLI["myfs_cli.py<br/>(Giao diện dòng lệnh 13 lệnh)"] --> VOL["myfs/volume.py<br/>(MyFS Core Engine - 7 nhóm chức năng)"]
    BRIDGE["myfs/winfsp_bridge.py<br/>(Cầu nối ổ đĩa ảo WinFsp + Session Cache)"] --> VOL
    TEST["tests/test_myfs.py<br/>(Bộ kiểm thử tự động pytest)"] --> VOL
    TEST --> BRIDGE
    CAPTURE["scripts/capture_test_walkthrough.py<br/>(Chạy 10 kịch bản CLI & chụp ảnh Pillow)"] --> CLI

    VOL --> TYPES["myfs/types.py<br/>(Cấu trúc nhị phân 512B/256B/1024B & mã lỗi)"]
    VOL --> CRYPTO["myfs/crypto.py<br/>(PBKDF2, HKDF, AES-256-CTR, HMAC-SHA256)"]
    VOL --> WIN32["myfs/win32_utils.py<br/>(Win32 API: Attr, FILETIME, VirtualLock, Atomic I/O)"]
```

---

## 2. Bảng tổng quan vai trò từng tệp mã nguồn

| Tệp mã nguồn | Nhóm tầng | Hàm ý & Vai trò chính |
| :--- | :--- | :--- |
| `myfs/__init__.py` | Gói lõi | Khai báo gói `myfs`, phiên bản `1.0.0` và xuất các biểu tượng API công khai (`MyFSVolume`, `VolumeMode`, `MyFSError`, ...). |
| `myfs/types.py` | Cấu trúc dữ liệu | Định nghĩa toàn bộ định dạng nhị phân on-disk (Little-Endian, `pack(1)`), hằng số hình học, cờ Soft-Delete FAT Bit 31, bitmask thuộc tính Windows `RHSAC` và 19 mã lỗi chuẩn `ERR_*`. |
| `myfs/crypto.py` | Tầng mật mã | Hiện thực mô hình phân cấp khóa (Envelope Encryption), PBKDF2-HMAC-SHA256 (600,000 vòng), HKDF-SHA256, AES-256-CTR hỗ trợ đọc ngẫu nhiên theo offset và Encrypt-then-MAC (HMAC-SHA256). |
| `myfs/win32_utils.py` | Tầng hệ điều hành | Giao tiếp trực tiếp Windows `kernel32.dll` qua `ctypes` để đọc/khôi phục thuộc tính & mốc thời gian Windows, cấp phát tệp `.DRI`, khóa RAM chống swap (`VirtualLock`) và ghi nguyên tử (`Atomic Rename`). |
| `myfs/volume.py` | Lõi xử lý (Core Engine) | Trái tim của hệ thống, hiện thực trọn vẹn cả 7 nhóm chức năng từ Mục 4.1 đến 4.7 và ma trận bảo mật Mục 3.2 trong `MyFS.md`. |
| `myfs/winfsp_bridge.py` | Tầng ổ đĩa ảo | Hiện thực kiến trúc cầu nối WinFsp (Mục 5.1) ánh xạ các thao tác Windows Explorer sang `MyFSVolume`, quản lý `SessionUnlockCache` trên RAM cho tập tin có mật khẩu riêng. |
| `myfs_cli.py` | Ứng dụng CLI | Cung cấp 13 lệnh quản trị người dùng cuối, phân tích tham số dòng lệnh, định dạng bảng hiển thị UTF-8 và ánh xạ ngoại lệ `MyFSError` sang mã thoát chuẩn. |
| `tests/test_myfs.py` | Kiểm thử tự động | Bộ kiểm thử `pytest` gồm 9 bài kiểm thử (`TC-01` -> `TC-08`) bao phủ toàn bộ cấu trúc nhị phân, mật mã, tấn công giả mạo, giới hạn `100/1000 MiB`, `127` file, Lazy Reclamation và WinFsp Bridge. |
| `scripts/capture_test_walkthrough.py` | Tự động hóa báo cáo | Thực thi toàn bộ 10 kịch bản CLI thực tế, thu thập nguyên văn `stdout`/`stderr` và vẽ 10 ảnh chụp khung Windows PowerShell sắc nét bằng Pillow vào `docs/screenshots/`. |

---

## 3. Phân tích chi tiết chức năng & hàm chính trong từng tệp

### 3.1. `myfs/__init__.py`
* **Hàm ý thiết kế:** Đóng gói thư mục `myfs/` thành một Python package gọn gàng để cả `myfs_cli.py`, `tests/` hoặc ứng dụng GUI tương lai có thể `from myfs import MyFSVolume, VolumeMode, MyFSError` trực tiếp.

---

### 3.2. `myfs/types.py` — Đặc tả nhị phân On-Disk & Mã lỗi
* **Hàm ý thiết kế:** Tách biệt hoàn toàn định nghĩa cấu trúc nhị phân khỏi logic nghiệp vụ, đảm bảo từng byte ghi xuống `MyFS.DRI` và `MyFS.KEY` khớp tuyệt đối với các struct C `#pragma pack(push, 1)` trong Mục 2 của `MyFS.md` (có `assert struct.calcsize(...)` kiểm chứng ngay khi nạp mô-đun).
* **Các lớp & hàm cốt lõi:**
  * `VolumeMode`, `EntryStatus`, `KeyMode`, `MyFSStatus`, `MyFSError`: Định nghĩa toàn bộ enum trạng thái và ngoại lệ mang mã lỗi chuẩn (`ERR_MISSING_DISK`, `ERR_VOLUME_MISMATCH`, `ERR_WRONG_MASTER_PASSWORD`, `ERR_METADATA_TAMPERED`, `ERR_FILE_EXCEEDS_1000MB`, `ERR_DATA_CORRUPTED`, ...).
  * `MyFSVolumeHeader` (**512 bytes**):
    * `compute_crc32()`: Tính mã CRC32 (IEEE 802.3) cho đúng 96 byte đầu của header.
    * `pack(update_crc=True)` / `unpack(data)`: Đóng gói / giải mã 512 bytes chuẩn Little-Endian (`<8sHHI16sQQQQQIIQQI412s`).
  * `MyFSKeyHeader` (**256 bytes**): `pack()` / `unpack()` chứa `magic`, `kdf_iterations`, `volume_uuid`, `master_salt`, `master_wrap_iv`, `wrapped_master_key`, `master_key_hmac`, `table_iv`.
  * `MyFSFileEntry` (**1024 bytes**):
    * `is_critical`: Kiểm tra bit `0x80` trong `attributes`.
    * `clear_crypto_fields()`: Xóa trắng các trường khóa/HMAC khi tắt `isCritical`.
    * `wipe_all()`: Xóa trắng toàn bộ 1,024 bytes Entry (Cryptographic Erasure) khi xóa vĩnh viễn.
    * `pack()` / `unpack()`: Đóng gói / giải mã 1,024 bytes kèm chuỗi UTF-8 `filename` (256B) và `original_path` (512B).
  * Nhóm hàm định dạng hiển thị: `format_uuid()`, `format_attributes()` (dạng 5 ký tự `RHSAC`), `format_protection()` (`ClearText`/`MasterKey`/`CustomPass`), `format_size()`.

---

### 3.3. `myfs/crypto.py` — Tầng mật mã & Phân cấp khóa
* **Hàm ý thiết kế:** Cô lập mọi thuật toán mật mã chuẩn công nghiệp tại một nơi duy nhất để dễ kiểm toán an toàn (security audit), áp dụng triệt để nguyên tắc **Encrypt-then-MAC** và **so sánh hằng thời gian** nhằm chống tấn công padding oracle, bit-flip và timing side-channel.
* **Các hàm & lớp cốt lõi:**
  * `random_bytes(length)` & `generate_uuid_v4_bytes()`: Sinh byte ngẫu nhiên mật mã từ `os.urandom` (gọi Windows CNG `BCryptGenRandom`) và tạo UUID 128-bit chuẩn RFC 4122 v4.
  * `constant_time_equal(a, b)`: So sánh `hmac.compare_digest` theo thời gian hằng.
  * `pbkdf2_hmac_sha256(password, salt, iterations, dklen=64)`: Dẫn xuất khóa 512-bit (`KEK_Master` hoặc `FKEK` gồm 256-bit Enc + 256-bit Mac) với mặc định 600,000 vòng.
  * `hkdf_sha256()` / `derive_master_subkeys()` / `derive_file_subkeys()`: Dẫn xuất phân cấp khóa độc lập bằng HKDF-SHA256 (`K_Meta_Enc`, `K_Meta_Mac`, `K_Default_Wrap` từ `Master_Key`; `K_Data_Enc`, `K_Data_Mac` từ `FEK`).
  * `aes256_ctr_crypt(key, iv, data, byte_offset=0)`: Mã hóa/giải mã đối xứng AES-256-CTR không padding, tự động cộng chỉ số khối 128-bit Big-Endian để hỗ trợ đọc/giải mã ngẫu nhiên tại bất kỳ `byte_offset` nào.
  * `FileDataHmacBuilder`: Tính luồng `HMAC-SHA256(K_Data_Mac, file_id || file_size || data_iv || Ciphertext)` theo từng chunk 64 KiB, tiết kiệm RAM cho tệp hàng trăm MB và chống hoán đổi/cắt xén dữ liệu.
  * `wrap_key_etm()` / `unwrap_key_etm()`: Bọc và giải bọc khóa (Master Key / FEK) có xác thực HMAC trước khi giải mã.

---

### 3.4. `myfs/win32_utils.py` — Tầng tích hợp Windows Win32 API
* **Hàm ý thiết kế:** Bổ sung những năng lực cấp hệ điều hành mà thư viện chuẩn Python không hỗ trợ đầy đủ (thuộc tính `R/H/S/A`, 3 mốc `FILETIME` chính xác đến 100ns, khóa trang RAM chống swap và cấp phát đĩa nhanh).
* **Các hàm & lớp cốt lõi:**
  * `get_windows_attributes(path)` / `set_windows_attributes(path, attrs)`: Gọi `GetFileAttributesW` / `SetFileAttributesW`, lọc đúng mặt nạ 4 bit `0x27` (`R, H, S, A`) và loại bỏ bit `isCritical` (`0x80`) khi xuất ra Windows.
  * `get_windows_file_times(path)` / `set_windows_file_times(path, created, modified, accessed)`: Gọi `GetFileTime` / `SetFileTime` (tự động xử lý tạm gỡ thuộc tính ReadOnly nếu cần khi khôi phục timestamp).
  * `current_windows_filetime()` / `filetime_to_str(ft_int)`: Lấy và định dạng thời gian Windows FILETIME 64-bit.
  * `preallocate_file_win32(path, total_bytes)`: Cấp phát nhanh toàn bộ dung lượng `MyFS.DRI` bằng `SetFilePointerEx` + `SetEndOfFile` + `FlushFileBuffers`.
  * `atomic_write_file(path, data)`: Ghi ra tệp tạm `*.myfs_tmp` -> `os.fsync()` -> `os.replace()` đảm bảo `MyFS.KEY` không bao giờ bị hỏng nửa chừng khi mất điện.
  * `SecureLockedBuffer`: Cấp phát vùng nhớ căn lề trang qua `VirtualAlloc`, khóa trên RAM vật lý bằng `VirtualLock` (chống Windows đẩy khóa mật mã xuống `pagefile.sys`), và tự động ghi đè `0x00` + `VirtualUnlock` + `VirtualFree` khi hủy.
  * `detect_winfsp_installed()`: Kiểm tra sự hiện diện của `winfsp-x64.dll` trên máy host.

---

### 3.5. `myfs/volume.py` — MyFS Core Engine (Lõi xử lý trung tâm)
* **Hàm ý thiết kế:** Hiện thực đầy đủ toàn bộ vòng đời và thuật toán hệ thống tập tin theo Mục 3 & Mục 4 của `MyFS.md` bên trong lớp `MyFSVolume` (hỗ trợ context manager `with MyFSVolume() as vol:` để luôn tự động `unmount()` xóa sạch RAM khóa).
* **Nhóm phương thức cốt lõi:**
  1. **Quản trị Volume (Mục 4.1 & 4.2):**
     * `create_volume(...)`: Tạo Volume chế độ `DUAL_DISK` hoặc `STANDALONE_EMBEDDED`, sinh khóa CSPRNG, khởi tạo 127 entries rỗng, bảng FAT (`FAT[0]=0x0FFFFFF8`), ghi `MyFS.KEY` nguyên tử và cấp phát `MyFS.DRI`.
     * `inspect_volume(...)`: Đọc nhanh Volume Header & Key Header không cần mật khẩu, kiểm tra `CRC32` và `UUID`.
     * `mount_volume(...)`: Thực thi đủ 8 bước kiểm tra bảo mật (Magic, CRC32, đủ 2 đĩa, khớp UUID, PBKDF2 + `master_key_hmac`, `Global HMAC-SHA256`, nạp bảng 127 Entries + FAT vào `SecureLockedBuffer` khóa RAM, kiểm tra WinFsp).
     * `save_metadata()` & `unmount()`: Sinh `table_iv` mới chống tái sử dụng nonce AES-CTR, mã hóa lại bảng Entry, tính lại Global HMAC, flush FAT + ghi nguyên tử `MyFS.KEY`; xóa sạch khóa khỏi RAM khi đóng.
  2. **Liệt kê & Quản lý bảng FAT (Mục 4.3 & 4.7B):**
     * `list_files(show_deleted=False)`: Liệt kê tập tin `ACTIVE`, và khi bật `show_deleted=True` hiển thị thêm `SOFT_DELETED` kèm kết quả quét Bit 31 FAT.
     * `check_soft_deleted_recoverable(entry)`: Duyệt chuỗi cluster xóa mềm, kiểm tra mọi ô đều còn bật Bit 31 (`0x80000000`), không vòng lặp, kết thúc đúng `0x8FFFFFFF` và khớp số cluster kỳ vọng.
     * `allocate_clusters(needed)`: Thuật toán **Lazy Reclamation** — Lượt 1 ưu tiên `CLUSTER_FREE (0x00000000)`; Lượt 2 tự động thu hồi chuỗi cluster của các tập tin `SOFT_DELETED` cũ nhất theo **FIFO** (`deleted_time`).
  3. **Nhập & Xuất tập tin (Mục 4.4 & 4.5):**
     * `import_file(...)`: Chặn tuyệt đối `> 1000 MiB`, kiểm tra trần `127` file và trùng tên, đọc thuộc tính & `FILETIME` Windows, tự động bật `isCritical` cho tập tin $\le 100\text{ MiB}$, cấp phát cluster bằng Lazy Reclamation, mã hóa luồng 64 KiB AES-256-CTR + `FileDataHmacBuilder`.
     * `export_file(...)`: Kiểm chứng mật khẩu file (nếu `CustomPass`), xác thực `data_hmac` **trước khi ghi file đích**, hỗ trợ `RESTORE_ORIGINAL` (tự tạo lại thư mục cha đã bị xóa) và `CUSTOM_DIR`, giải mã luồng và khôi phục 3 `FILETIME` + 4 thuộc tính `R/H/S/A`.
  4. **Bảo mật tập tin & Chuyển đổi `isCritical` (Mục 3.2 & 4.6):**
     * `verify_file_access(entry, auth_password)`: Hàm gác cổng bắt buộc xác thực lại Master Password (nếu `MasterKey`) hoặc mật khẩu file (nếu `CustomPass`) trước mọi thao tác nhạy cảm trên file `isCritical`.
     * `change_file_password(...)` & `change_master_password(...)`: Đổi mật khẩu tức thì **$O(1)$** nhờ Envelope Encryption (chỉ bọc lại FEK hoặc Master Key, không đụng dữ liệu `.DRI`).
     * `enable_critical(...)` & `disable_critical(...)`: Mã hóa / giải mã tại chỗ (**in-place**) từng cluster 64 KiB trong `.DRI` kèm cập nhật/xóa trắng các trường khóa trong Entry.
     * `set_file_attributes(...)`: Cập nhật 4 thuộc tính Windows (`R, H, S, A`), yêu cầu qua `verify_file_access` nếu tập tin là `isCritical`.
  5. **Xóa mềm, Phục hồi & Xóa vĩnh viễn (Mục 4.7):**
     * `soft_delete(...)`: Xác thực (nếu critical), đặt `status = SOFT_DELETED`, ghi `deleted_time` và bật Bit 31 trên toàn bộ chuỗi FAT mà không chạm dữ liệu `.DRI`.
     * `recover_file(...)`: Quét Bit 31 FAT, xác thực `HMAC-SHA256` 100% toàn vẹn, xóa Bit 31 trên FAT và tự đổi tên (`*_recovered_N`) nếu trùng tên file đang `ACTIVE`.
     * `permanent_delete(...)`: Xác thực (nếu critical), ghi đè 2 lượt lên mọi cluster 64 KiB (**Pass 1: Random CSPRNG + `fsync`**, **Pass 2: `0x00` + `fsync`**), đặt `FAT[c] = 0x00000000` và gọi `entry.wipe_all()` (**Cryptographic Erasure**).

---

### 3.6. `myfs/winfsp_bridge.py` — Lớp cầu nối ổ đĩa ảo WinFsp
* **Hàm ý thiết kế:** Chuẩn bị sẵn tầng ánh xạ IRP/Callback của Windows Explorer theo Mục 5.1 của `MyFS.md` để tách biệt giao diện hệ điều hành khỏi lõi `MyFSVolume`.
* **Các phương thức chính trong `MyFSWinFspBridge`:**
  * `unlock_file_for_session()` / `lock_all_session_files()`: Quản lý **Session Unlock Cache** trên RAM cho các tập tin `CustomPass`.
  * `get_volume_info()`: Trả về nhãn `MyFS`, tổng dung lượng và dung lượng trống (`free + soft_deleted`).
  * `read_directory()` & `create_directory()`: Trả danh sách file `ACTIVE` ở gốc ổ đĩa và từ chối tạo thư mục con (`STATUS_ACCESS_DENIED`).
  * `read_range(filename, offset, length)`: Giải mã ngẫu nhiên theo offset bằng AES-256-CTR (kiểm tra `SessionUnlockCache` nếu `key_mode == 2`).
  * `set_basic_info()` & `cleanup_delete()`: Chặn đổi thuộc tính file `isCritical` qua Explorer và ánh xạ thao tác `Delete` sang `soft_delete()`.

---

### 3.7. `myfs_cli.py` — Ứng dụng dòng lệnh MyFS Manager CLI
* **Hàm ý thiết kế:** Cung cấp giao diện vận hành trực quan, nhất quán và dễ tự động hóa cho toàn bộ 13 chức năng.
* **Các hàm chính:**
  * `build_parser()`: Định nghĩa cấu trúc subcommand (`argparse`) cho 13 lệnh (`create`, `info`, `mount`, `list`, `import`, `export`, `passwd`, `master-passwd`, `critical`, `attrib`, `delete`, `recover`, `wipe`).
  * Nhóm hàm điều phối `_cmd_create` .. `_cmd_wipe`: Gọi `MyFSVolume`, trình bày kết quả rõ ràng theo khung bảng UTF-8 căn lề chuẩn.
  * `main()`: Thiết lập console UTF-8, thực thi lệnh và bắt `MyFSError` để in mã lỗi + thông điệp chi tiết ra `stderr` kèm exit code tương ứng `int(err.status)`.

---

### 3.8. `tests/test_myfs.py` & `scripts/capture_test_walkthrough.py`
* **`tests/test_myfs.py`:** Gồm 9 hàm kiểm thử `test_tc01_*` .. `test_tc08_*` dùng `pytest` + `tmp_path` độc lập, kiểm chứng tự động mọi yêu cầu chức năng, điều kiện biên (`100 MiB`, `1000 MiB`, `127` files) và các kịch bản tấn công sửa bit trên cả `.DRI` và `.KEY`.
* **`scripts/capture_test_walkthrough.py`:** Chạy trực tiếp 10 kịch bản CLI thực tế qua `subprocess.run`, phân tích màu sắc đầu ra (`[OK]`, `[FAIL]`, `ERR_*`, `RECOVERABLE`, `MasterKey`/`CustomPass`) và dùng **Pillow** kết xuất 10 ảnh chụp khung PowerShell độ phân giải cao vào `docs/screenshots/`, sau đó tự động dọn sạch thư mục tạm `demo_work/`.
