# HƯỚNG DẪN SỬ DỤNG HỆ THỐNG TẬP TIN BẢO MẬT MyFS (v1.0 - Python)

Tài liệu này cung cấp hướng dẫn đầy đủ từ giới thiệu kiến trúc, thiết lập môi trường, sử dụng chi tiết tất cả các lệnh dòng lệnh (`myfs_cli.py`) đến quy trình kiểm thử từng chức năng (gồm các bước thực hiện và kết quả mong đợi) theo đúng đặc tả trong [MyFS.md](MyFS.md).

---

## 1. Giới thiệu chương trình

**MyFS** là hệ thống tập tin bảo mật dành cho nền tảng Windows, hiện thực bằng **Python 3** kết hợp **cryptography** và **Win32 API (`ctypes`)**, tuân thủ trọn vẹn bản thiết kế kiến trúc trong `MyFS.md`:

* **Hai chế độ lưu trữ linh hoạt:**
  * **Dual-Disk (`dual` - mặc định):** Tách rời tệp dữ liệu `MyFS.DRI` (đặt trên Cloud Disk) và tệp khóa/siêu dữ liệu `MyFS.KEY` cố định **130,336 bytes** (đặt trên Removable USB), ràng buộc chéo bằng `volume_uuid` 128-bit.
  * **Standalone (`standalone` - giản lược):** Nhúng toàn bộ cấu trúc nhị phân `MyFS.KEY` vào vùng dự phòng căn lề 128 KiB ngay tại offset `512` bên trong `MyFS.DRI`.
* **Cấu trúc nhị phân chuẩn Little-Endian (`pack(1)`):**
  * `MyFSVolumeHeader`: Đúng **512 bytes**, chữ ký `"MYFSDRI1"`, kiểm tra toàn vẹn 96 byte đầu bằng **CRC32 (IEEE 802.3)**.
  * `MyFSKeyHeader`: Đúng **256 bytes**, chữ ký `"MYFSKEY1"`, bảo vệ Master Key bằng **PBKDF2-HMAC-SHA256 (mặc định 600,000 vòng)**.
  * `Encrypted File Entry Table`: **127 entries × 1,024 bytes = 130,048 bytes**, mã hóa hoàn toàn bằng `AES-256-CTR` (`K_Meta_Enc`).
  * `Global Integrity Footer`: **32 bytes** `HMAC-SHA256` (`K_Meta_Mac`) bảo vệ toàn bộ `MyFSKeyHeader || Encrypted_Entry_Table`.
* **Mô hình Mã hóa Phong bì (Envelope Encryption) & Encrypt-then-MAC:**
  * Đổi **Master Password** hoặc đổi **mật khẩu từng tập tin** tức thì **$O(1)$** mà không cần mã hóa lại dữ liệu trong `MyFS.DRI`.
  * Tự động gán `isCritical = 1` cho tập tin $\le 100\text{ MiB}$ hoặc có mật khẩu riêng; chặn tuyệt đối tập tin $> 1000\text{ MiB}$; giới hạn tối đa **127 tập tin**.
  * Ràng buộc toàn vẹn theo công thức `HMAC-SHA256(K_Data_Mac, file_id || file_size || data_iv || Ciphertext)` chống tráo đổi hoặc cắt xén dữ liệu.
* **Bảng FAT hỗ trợ Xóa mềm & Thu hồi lười (Soft-Delete FAT + Lazy Reclamation):**
  * Sử dụng **Bit 31 (`0x80000000`)** của phần tử FAT 32-bit để đánh dấu cluster đã xóa mềm mà vẫn giữ nguyên chuỗi liên kết phục vụ phục hồi (`recover`).
  * Khi hết cluster trống, tự động thu hồi tập tin xóa mềm cũ nhất theo thứ tự **FIFO** (`deleted_time`).
  * Xóa vĩnh viễn (`wipe`) ghi đè 2 lượt (**CSPRNG Random + `0x00` + `fsync`**) và xóa trắng 1,024 bytes Entry (**Cryptographic Erasure**).
* **Tích hợp Win32 API:** Tự động đọc/khôi phục 4 thuộc tính Windows (`R, H, S, A`), 3 mốc thời gian 64-bit `FILETIME` (`created`, `modified`, `accessed`), cấp phát nhanh bằng `SetFilePointerEx` + `SetEndOfFile`, khóa RAM nhạy cảm bằng `VirtualLock` và ghi `MyFS.KEY` theo cơ chế nguyên tử (**Atomic Rename**).

### Cấu trúc thư mục mã nguồn

```text
.
├── myfs/
│   ├── __init__.py        # Khai báo gói MyFS v1.0
│   ├── types.py           # Cấu trúc nhị phân (512B/256B/1024B), hằng số FAT, bitmask RHSAC, mã lỗi
│   ├── crypto.py          # PBKDF2-HMAC-SHA256, HKDF-SHA256, AES-256-CTR seek, Encrypt-then-MAC
│   ├── win32_utils.py     # Win32 API: Get/SetFileAttributesW, Get/SetFileTime, VirtualLock, Atomic Write
│   ├── volume.py          # MyFS Core Engine (đầy đủ 7 nhóm chức năng 4.1 -> 4.7)
│   └── winfsp_bridge.py   # Lớp cầu nối ổ đĩa ảo WinFsp (Mục 5.1, SessionUnlockCache)
├── myfs_cli.py            # Chương trình dòng lệnh MyFS Manager CLI (13 lệnh)
├── tests/
│   └── test_myfs.py       # Bộ kiểm thử tự động pytest (TC-01 -> TC-08)
├── scripts/
│   └── capture_test_walkthrough.py  # Kịch bản chạy kiểm thử thực tế & chụp ảnh CLI bằng Pillow
├── docs/screenshots/      # 10 ảnh chụp màn hình dòng lệnh thực tế
├── MyFS.md                # Bản thiết kế kiến trúc gốc
├── HUONG_DAN_SU_DUNG.md   # Tài liệu hướng dẫn sử dụng (file này)
├── BAO_CAO_KIEM_THU.md    # Báo cáo quá trình kiểm thử từng bước kèm ảnh chụp CLI
├── requirements.txt       # Danh sách thư viện Python phụ thuộc
└── .gitignore             # Loại trừ tệp khóa (*.KEY), container (*.DRI), file tạm
```

---

## 2. Thiết lập môi trường

### 2.1. Yêu cầu hệ thống
* **Hệ điều hành:** Windows 10 / Windows 11 (x64) — hỗ trợ đầy đủ Win32 API (`kernel32.dll`).
* **Python:** Phiên bản **3.10 trở lên** (đã kiểm thử ổn định trên Python 3.13.2).
* **Tùy chọn (Giai đoạn 3 - Mount ổ đĩa ảo `M:\`):** Cài đặt [WinFsp](https://winfsp.dev/) nếu muốn gắn thành phân vùng ảo trên Windows Explorer. Ở chế độ CLI Core Engine, hệ thống chạy độc lập không cần WinFsp.

### 2.2. Các bước cài đặt

Mở **Windows PowerShell** tại thư mục gốc dự án và chạy lần lượt:

```powershell
# 1. Kiểm tra phiên bản Python
python --version

# 2. (Khuyến nghị) Tạo và kích hoạt môi trường ảo Python
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Cài đặt toàn bộ thư viện cần thiết
python -m pip install -r requirements.txt

# 4. Xác nhận cài đặt thành công bằng cách chạy trợ giúp CLI và bộ kiểm thử tự động
python myfs_cli.py --help
python -m pytest -v
```

> **Lưu ý bảo mật:** Luôn giữ tệp `MyFS.KEY` ở thiết bị lưu trữ ngoài (USB) và **không bao giờ** đưa các tệp `*.DRI`, `*.KEY` lên Git repository (đã được cấu hình chặn sẵn trong `.gitignore`).

---

## 3. Hướng dẫn sử dụng chương trình (`myfs_cli.py`)

Chương trình dòng lệnh cung cấp **13 lệnh** bao phủ toàn bộ vòng đời quản trị Volume và tập tin.

### 3.1. Tạo Volume (`create`)

Khởi tạo mới Volume ở chế độ `dual` hoặc `standalone`.

```powershell
# Chế độ Dual-Disk (mặc định, tách MyFS.DRI và MyFS.KEY)
python myfs_cli.py create --dri <MyFS.DRI> --key <MyFS.KEY> --mode dual --size <MiB> --password "<MasterPass>" [--iterations 600000]

# Chế độ Standalone (nhúng MyFS.KEY tại offset 512 trong MyFS.DRI)
python myfs_cli.py create --dri <MyFS.DRI> --mode standalone --size <MiB> --password "<MasterPass>"
```

### 3.2. Kiểm tra cấu trúc Header không cần mật khẩu (`info`)

Hiển thị Magic, Version, Volume Mode, UUID, trạng thái CRC32, bảng FAT, giới hạn hệ thống và kiểm tra khớp UUID giữa `.DRI` và `.KEY`.

```powershell
python myfs_cli.py info --dri <MyFS.DRI> [--key <MyFS.KEY>]
```

### 3.3. Xác thực & Mở Volume (`mount`)

Thực hiện đủ 8 bước kiểm tra an toàn (CRC32, sự tồn tại 2 đĩa, khớp UUID, PBKDF2 + `master_key_hmac`, `Global HMAC-SHA256`, nạp bảng Entry + FAT vào RAM khóa bằng `VirtualLock` và kiểm tra WinFsp).

```powershell
python myfs_cli.py mount --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" [--drive M:]
```

### 3.4. Liệt kê tập tin (`list`)

Hiển thị danh sách tập tin gồm `ID`, `Filename`, `Size`, `Attr` (5 ký tự `RHSAC`, ví dụ `R--AC`), `Protection` (`ClearText` / `MasterKey` / `CustomPass`), `Original Path` và `Modified Time`.

```powershell
# Chế độ thường (chỉ tập tin ACTIVE)
python myfs_cli.py list --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>"

# Chế độ hiển thị thêm tập tin đã xóa mềm kèm quét Bit 31 FAT đánh giá khả năng phục hồi
python myfs_cli.py list --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --show-deleted
```

### 3.5. Nhập tập tin từ Windows (`import`)

Tự động đọc thuộc tính Windows (`R, H, S, A`), 3 mốc `FILETIME`, tự động mã hóa `isCritical = 1` nếu kích thước $\le 100\text{ MiB}$ (hoặc truyền `--file-password` / `--critical`), chặn tuyệt đối nếu $> 1000\text{ MiB}$.

```powershell
# Import mặc định (<=100 MiB tự động bọc bằng MasterKey; >100 MiB là ClearText)
python myfs_cli.py import --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --file <duong_dan_file>

# Import kèm đặt mật khẩu riêng cho tập tin (CustomPass) hoặc đổi tên khi lưu
python myfs_cli.py import --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --file <duong_dan_file> --file-password "<FilePass>" [--name <ten_moi>]
```

### 3.6. Xuất tập tin ra Windows (`export`)

Kiểm tra toàn vẹn `HMAC-SHA256` **trước khi xuất** (dừng ngay nếu dữ liệu bị hỏng/giả mạo), giải mã và tự động khôi phục 3 mốc `FILETIME` cùng 4 thuộc tính Windows `R, H, S, A`.

```powershell
# Xuất về đúng thư mục gốc trên Windows (tự tạo lại thư mục cha nếu đã bị xóa)
python myfs_cli.py export --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --restore-original [--file-password "<FilePass>"]

# Xuất ra thư mục tùy chọn
python myfs_cli.py export --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --out-dir <thu_muc_dich> [--file-password "<FilePass>"]
```

### 3.7. Đổi mật khẩu tập tin $O(1)$ (`passwd`) & Đổi Master Password $O(1)$ (`master-passwd`)

Nhờ Envelope Encryption, thao tác chỉ giải bọc và bọc lại khóa 256-bit mà **không cần mã hóa lại dữ liệu trong `MyFS.DRI`**.

```powershell
# Đổi mật khẩu riêng của tập tin (hoặc chuyển MasterKey -> CustomPass)
# --auth-password: nhập Master Password nếu file đang là MasterKey; nhập mật khẩu file cũ nếu đang là CustomPass
python myfs_cli.py passwd --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --auth-password "<PassHienTai>" --new-password "<PassMoi>"

# Đổi Master Password của toàn bộ Volume
python myfs_cli.py master-passwd --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPassCu>" --new-password "<MasterPassMoi>"
```

### 3.8. Chuyển đổi trạng thái `isCritical` tại chỗ (`critical`) & Sửa thuộc tính Windows (`attrib`)

```powershell
# Tắt isCritical (yêu cầu mật khẩu hiện tại, kiểm tra HMAC rồi giải mã tại chỗ về ClearText)
python myfs_cli.py critical --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --disable --auth-password "<PassHienTai>"

# Bật isCritical (mã hóa tại chỗ bằng MasterKey, hoặc CustomPass nếu truyền thêm --file-password)
python myfs_cli.py critical --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --enable [--file-password "<FilePass>"]

# Sửa 4 thuộc tính Windows (R, H, S, A). Nếu file isCritical bắt buộc truyền --auth-password
python myfs_cli.py attrib --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --set R-SA --auth-password "<PassHienTai>"
```

### 3.9. Xóa mềm (`delete`), Phục hồi (`recover`) & Xóa vĩnh viễn (`wipe`)

```powershell
# Xóa mềm (bật Bit 31 FAT, không đụng dữ liệu .DRI; cần --auth-password nếu file isCritical)
python myfs_cli.py delete --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --auth-password "<PassHienTai>"

# Phục hồi tập tin xóa mềm (quét Bit 31 FAT + kiểm tra HMAC; tự đổi tên nếu bị trùng)
python myfs_cli.py recover --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> [--file-password "<FilePass>"]

# Xóa vĩnh viễn (ghi đè Random + 0x00 + xóa trắng Entry 1024B -> không thể phục hồi)
python myfs_cli.py wipe --dri <MyFS.DRI> [--key <MyFS.KEY>] --password "<MasterPass>" --target <ID_hoac_TenFile> --auth-password "<PassHienTai>"
```

### 3.10. Bảng mã lỗi chuẩn (`MyFSStatus`)

| Mã thoát | Tên mã lỗi | Ý nghĩa |
| :---: | :--- | :--- |
| `0` | `OK` | Thực thi thành công |
| `5` | `ERR_HEADER_CRC_MISMATCH` | 96 byte đầu của `MyFS.DRI` bị hỏng hoặc sửa đổi |
| `6` | `ERR_MISSING_DISK` | Thiếu tệp `MyFS.DRI` hoặc `MyFS.KEY` ở chế độ Dual-Disk |
| `7` | `ERR_VOLUME_MISMATCH` | `volume_uuid` giữa `MyFS.DRI` và `MyFS.KEY` không khớp |
| `8` | `ERR_WRONG_MASTER_PASSWORD` | Sai Master Password (`master_key_hmac` không khớp) |
| `9` | `ERR_METADATA_TAMPERED` | `Global HMAC-SHA256` của `MyFS.KEY` sai lệch (metadata bị giả mạo) |
| `11` | `ERR_FILE_EXCEEDS_1000MB` | Kích thước tập tin vượt giới hạn cứng 1000 MiB |
| `12` | `ERR_VOLUME_FULL_127` | Đã đạt giới hạn tối đa 127 tập tin `ACTIVE` |
| `13` | `ERR_DISK_FULL` | Hết cluster trống kể cả sau khi thu hồi lười FIFO |
| `14` | `ERR_DUPLICATE_FILENAME` | Trùng tên tập tin đang hoạt động trong Volume |
| `16` | `ERR_WRONG_FILE_PASSWORD` | Sai mật khẩu riêng của tập tin (`wrap_hmac` không khớp) |
| `17` | `ERR_DATA_CORRUPTED` | `data_hmac` không khớp (nội dung trong `.DRI` bị hỏng/giả mạo) |
| `18` | `ERR_NOT_RECOVERABLE` | Tập tin xóa mềm đã mất chuỗi cluster Bit 31 (đã bị thu hồi/ghi đè) |

---

## 4. Hướng dẫn kiểm thử các tính năng (Các bước thực hiện & Kết quả mong đợi)

### 4.1. Kiểm thử tự động toàn diện bằng `pytest`

* **Bước thực hiện:** Chạy `python -m pytest -v`.
* **Kết quả mong đợi:** Tất cả **9/9 bài kiểm thử (`TC-01` đến `TC-08`)** đều báo `PASSED` với `0 failed, 0 warnings`.

### 4.2. Bảng kịch bản kiểm thử thủ công qua CLI (Từng bước & Kết quả mong đợi)

| STT | Tính năng cần kiểm thử | Các bước thực hiện | Kết quả mong đợi |
| :---: | :--- | :--- | :--- |
| **1** | **Tạo Volume (Standalone & Dual-Disk)** | 1. Chạy `create --mode standalone --size 4`.<br>2. Chạy `create --mode dual --size 2 --key USB.KEY`.<br>3. Chạy `info` trên cặp tệp Dual-Disk. | - Standalone: `fat_offset = 131584`, Embedded KEY tại `512` (`130336 B`), `data_offset` căn lề 64 KiB.<br>- Dual-Disk: `USB.KEY` đúng `130336 B`, `fat_offset = 512`.<br>- `info` báo `Header CRC32: VALID` và `UUID MATCHED`. |
| **2** | **Xác thực & Mở Volume hợp lệ** | Chạy `mount` trên cả Volume Standalone (kèm `--drive M:`) và Dual-Disk với đúng Master Password. | In `[OK] XAC THUC & MO VOLUME THANH CONG`, xác nhận đủ 4 tầng (`CRC32`, `UUID`, `PBKDF2 600000`, `Global HMAC`), `RAM VirtualLock: LOCKED`, exit code `0`. |
| **3** | **Phát hiện 4 tình huống lỗi/tấn công khi Mount** | 1. Nhập sai Master Password.<br>2. Chỉ định sai/thiếu tệp `.KEY`.<br>3. Truyền `.KEY` từ Volume khác.<br>4. Lật 1 bit trong tệp `.KEY` rồi `mount`. | Hệ thống từ chối Mount ngay lập tức và trả đúng mã lỗi tương ứng:<br>- Sai pass -> `ERR_WRONG_MASTER_PASSWORD` (8)<br>- Thiếu `.KEY` -> `ERR_MISSING_DISK` (6)<br>- Lệch UUID -> `ERR_VOLUME_MISMATCH` (7)<br>- Sửa 1 bit `.KEY` -> `ERR_METADATA_TAMPERED` (9) |
| **4** | **Import tập tin & Liệt kê (`list`)** | 1. Gán thuộc tính `R+H+A` cho 1 file $\le 100\text{ MiB}$, chạy `import`.<br>2. Import 1 file kèm `--file-password`.<br>3. Thử import 1 file $> 1000\text{ MiB}$.<br>4. Chạy `list`. | - File 1 lưu dạng `MasterKey`, `Attr = RH-AC`.<br>- File 2 lưu dạng `CustomPass`, `Attr = ---AC`.<br>- File $> 1000\text{ MiB}$ bị chặn với `ERR_FILE_EXCEEDS_1000MB` (11).<br>- `list` hiển thị đủ 2 file `ACTIVE` với đầy đủ 7 cột. |
| **5** | **Export tập tin & Chống giả mạo HMAC** | 1. Xóa file gốc rồi chạy `export --restore-original`.<br>2. Export file `CustomPass` với mật khẩu sai, rồi mật khẩu đúng.<br>3. Lật 1 bit vùng dữ liệu `.DRI` rồi thử `export`. | - `RESTORE_ORIGINAL` tự khôi phục đúng đường dẫn gốc, nội dung khớp 100%, thuộc tính `RH-A-` (gỡ bit `C`) và 3 mốc `FILETIME`.<br>- Sai mật khẩu file -> `ERR_WRONG_FILE_PASSWORD` (16).<br>- Dữ liệu `.DRI` bị sửa 1 bit -> dừng xuất, báo `ERR_DATA_CORRUPTED` (17). |
| **6** | **Quản lý mật khẩu $O(1)$, `attrib`, `critical`** | 1. Chạy `passwd` đổi `MasterKey -> CustomPass`.<br>2. Chạy `attrib --set R-SA` với mật khẩu sai, rồi mật khẩu đúng.<br>3. Chạy `critical --disable` rồi `critical --enable`.<br>4. Chạy `master-passwd` đổi Master Password. | - `passwd` thành công tức thì $O(1)$ không mã hóa lại `.DRI`.<br>- `attrib` sai pass bị chặn (16), đúng pass đổi thành `R-SAC`.<br>- `critical --disable` giải mã về `ClearText` (`R-SA-`); `--enable` mã hóa lại (`MasterKey`, `R-SAC`).<br>- `master-passwd` đổi khóa tức thì $O(1)$, mở lại bằng mật khẩu mới thành công. |
| **7** | **Xóa mềm (`delete`), `--show-deleted` & Phục hồi (`recover`)** | 1. Chạy `delete` với đúng `--auth-password`.<br>2. Chạy `list --show-deleted`.<br>3. Chạy `recover` và `list`. | - `delete` bật Bit 31 trên chuỗi FAT.<br>- `list --show-deleted` hiển thị trạng thái `DELETED` kèm `RECOVERABLE (N/N clusters intact)`.<br>- `recover` xác thực HMAC thành công và đưa tập tin về `ACTIVE`. |
| **8** | **Thu hồi lười FIFO (`Lazy Reclamation`) & Xóa vĩnh viễn (`wipe`)** | 1. Tạo Volume 1 MiB (16 clusters), import `chunk_A` (7c) và `chunk_B` (7c).<br>2. Xóa mềm `chunk_A`.<br>3. Import `chunk_C` (7c).<br>4. Chạy `wipe` trên `chunk_B`, sau đó kiểm tra `list --show-deleted`. | - Khi import `chunk_C`, do chỉ còn 2 free clusters, hệ thống tự thu hồi `chunk_A` theo FIFO (`Lazy Reclaimed: chunk_A.bin (FIFO)`).<br>- `wipe` ghi đè 2 lượt (Random + `0x00`) & xóa trắng Entry.<br>- `list --show-deleted` chỉ còn `chunk_C.bin`, không còn dấu vết `chunk_A` hay `chunk_B`. |

Xem kết quả chạy thực tế kèm toàn bộ ảnh chụp màn hình dòng lệnh chi tiết trong tài liệu [BAO_CAO_KIEM_THU.md](BAO_CAO_KIEM_THU.md).
