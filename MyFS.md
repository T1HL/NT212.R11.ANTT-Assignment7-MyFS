# BẢN THIẾT KẾ KIẾN TRÚC CHI TIẾT HỆ THỐNG TẬP TIN MyFS

**Phiên bản:** 1.0  
**Môi trường mục tiêu:** Windows (Win32 API / WinFsp)  
**Mô hình lưu trữ:** Split Dual-Disk (`MyFS.DRI` trên Cloud Disk + `MyFS.KEY` trên Removable Disk) & Chế độ giản lược Standalone (`MyFS.DRI` nhúng `MyFS.KEY`).

---

## 1. KIẾN TRÚC TỔNG THỂ & CƠ CHẾ MOUNT VOLUME TRÊN WINDOWS

Để máy host Windows có thể nhìn thấy `MyFS.DRI` như một phân vùng/ổ đĩa thực thụ (ví dụ: `M:\`) mà không cần lập trình Kernel-mode Driver phức tạp, hệ thống được phân tầng thành 3 lớp độc lập. Kiến trúc đồng thời hỗ trợ 2 chế độ hoạt động được khai báo ngay trong Volume Header:

* **Chế độ Dual-Disk (Mặc định theo thiết kế gốc):** `MyFS.DRI` nằm trên Cloud Disk và `MyFS.KEY` nằm trên Removable Disk.
* **Chế độ Standalone (Giản lược cho giai đoạn hiện thực/kiểm thử):** Nhúng toàn bộ cấu trúc nhị phân của `MyFS.KEY` vào vùng dự phòng ngay sau Volume Header bên trong `MyFS.DRI`.

```text
+-----------------------------------------------------------------------------+
|                         LỚP ỨNG DỤNG & GIAO DIỆN (WINDOWS)                  |
|  +----------------------------------+   +--------------------------------+  |
|  | Windows Explorer / Ứng dụng Host |   |  MyFS Manager (CLI / GUI App)  |  |
|  | (Đọc/Ghi/Xem file trên ổ M:\)    |   |  (Format, Mount, Import/Export |  |
|  |                                  |   |   Đổi Pass, isCritical, Wipe,  |  |
|  |                                  |   |   Recover, List chi tiết)      |  |
|  +----------------+-----------------+   +---------------+----------------+  |
+-------------------|-------------------------------------|-------------------+
                    | Windows I/O API                     | Direct API Call
                    v                                     v
+-----------------------------------------------------------------------------+
|                      LỚP HỆ THỐNG TẬP TIN & XỬ LÝ LÕI                       |
|  +----------------------------------+                                       |
|  |  Virtual Volume Bridge (WinFsp)  |  <-- Ánh xạ IRP của Windows sang      |
|  |  (User-mode File System Driver)  |      các hàm của MyFS Core Engine     |
|  +----------------+-----------------+                                       |
|                   |                                                         |
|                   v                                                         |
|  +-----------------------------------------------------------------------+  |
|  |                           MyFS CORE ENGINE                            |  |
|  | [Auth & Key Manager] [Crypto: AES-256-CTR + HMAC-SHA256 + PBKDF2]     |  |
|  | [FAT Allocator & Lazy Reclaimer] [Windows Attr & Path Importer]       |  |
|  +-------------------+-------------------------------+-------------------+  |
+----------------------|-------------------------------|----------------------+
                       | Block I/O                     | Metadata & Key I/O
                       v                               v
+--------------------------------------+   +----------------------------------+
|        CLOUD DISK (MyFS.DRI)         |   |    REMOVABLE DISK (MyFS.KEY)     |
| +----------------------------------+ |   | +------------------------------+ |
| | Volume Header (512 Bytes)        | |   | | Key Header (256 Bytes)       | |
| +----------------------------------+ |   | +------------------------------+ |
| | [Optional: Embedded KEY Region]  | |   | | Encrypted File Entry Table   | |
| +----------------------------------+ |   | | (127 Entries x 1024 Bytes)   | |
| | Bảng FAT (4 Bytes / Cluster)     | |   | +------------------------------+ |
| +----------------------------------+ |   | | Global HMAC-SHA256 (32 Bytes)| |
| | Data Clusters (64 KB / Cluster)  | |   | +------------------------------+ |
| +----------------------------------+ |   +----------------------------------+
+--------------------------------------+   (Liên kết ràng buộc qua Volume_UUID)
```

---

## 2. ĐẶC TẢ CẤU TRÚC LƯU TRỮ NHỊ PHÂN (ON-DISK LAYOUT)

Tất cả các cấu trúc dữ liệu sử dụng định dạng **Little-Endian** và đóng gói chặt (`#pragma pack(push, 1)`).

### 2.1. Cấu trúc tệp container `MyFS.DRI`

Tệp `MyFS.DRI` chia thành 3 vùng chính (hoặc 4 vùng nếu bật chế độ Standalone). Kích thước đơn vị cấp phát mặc định là **1 Cluster = 64 KB (65.536 bytes)** nhằm giữ kích thước bảng FAT gọn nhẹ (với volume 10 GB, bảng FAT chỉ tốn ~640 KB).

| Offset (Byte) | Kích thước | Thành phần | Mô tả |
| :--- | :--- | :--- | :--- |
| `0x0000` | 512 B | **Volume Header** | Thông tin hình học của volume, UUID liên kết, chế độ lưu trữ. |
| `0x0200` | 0 B (Dual) hoặc 131.072 B (Standalone) | **Embedded KEY Region** | Vùng trống nếu chạy Dual-Disk; chứa bản sao `MyFS.KEY` (căn lề 128 KB) nếu chạy Standalone. |
| `fat_offset` | `total_clusters * 4` B | **FAT Region** | Mảng `uint32_t` quản lý chuỗi cluster (đánh chỉ số từ Cluster 1 đến N). |
| `data_offset` | `total_clusters * cluster_size` | **Data Region** | Vùng lưu nội dung tập tin (dạng ciphertext nếu `isCritical = 1`, plaintext nếu `isCritical = 0`). |

**Cấu trúc `MyFSVolumeHeader` (Đúng 512 Bytes):**
```c
#pragma pack(push, 1)
typedef struct {
    char     magic[8];              // "MYFSDRI1"
    uint16_t version;               // 0x0100 (v1.0)
    uint16_t volume_mode;           // 0 = DUAL_DISK, 1 = STANDALONE_EMBEDDED
    uint32_t cluster_size;          // Mặc định: 65536 (64 KB)
    uint8_t  volume_uuid[16];       // UUID 128-bit bắt buộc khớp với MyFS.KEY
    uint64_t total_clusters;        // Tổng số cluster dữ liệu trong volume
    uint64_t fat_offset;            // Vị trí bắt đầu bảng FAT trong file
    uint64_t fat_size_bytes;        // Tổng kích thước bảng FAT (bytes)
    uint64_t data_offset;           // Vị trí bắt đầu Cluster 1 (căn lề 64 KB)
    uint64_t key_embedded_offset;   // 0 nếu DUAL_DISK; 512 nếu STANDALONE
    uint32_t key_embedded_size;     // 0 nếu DUAL_DISK; 130336 nếu STANDALONE
    uint32_t max_files;             // Cố định = 127
    uint64_t max_file_size;         // Cố định = 1048576000 (1000 MiB)
    uint64_t critical_threshold;    // Cố định = 104857600 (100 MiB)
    uint32_t header_crc32;          // CRC32 kiểm tra lỗi cấu trúc 96 bytes đầu
    uint8_t  reserved[412];         // Dự phòng (Zero-filled)
} MyFSVolumeHeader; // Tổng = 512 bytes
#pragma pack(pop)
```

### 2.2. Thiết kế Bảng FAT hỗ trợ Phục hồi Dữ liệu (Soft-Delete FAT)

Trong hệ thống FAT truyền thống, khi xóa file các ô FAT bị ghi về `0`, làm đứt gãy chuỗi liên kết của các file phân mảnh. MyFS khắc phục bằng cách sử dụng **Bit cao nhất (Bit 31: `0x80000000`)** của mỗi phần tử 32-bit làm cờ đánh dấu **Xóa mềm (`SOFT_DELETED_FLAG`)**:

| Giá trị ô `FAT[i]` | Trạng thái | Ý nghĩa |
| :--- | :--- | :--- |
| `0x00000000` | `CLUSTER_FREE` | Cluster hoàn toàn trống, ưu tiên cấp phát trước. |
| `0x00000001` – `0x0FFFFFF6` | `CLUSTER_ACTIVE_NEXT` | Cluster đang dùng, giá trị là chỉ số cluster kế tiếp của file. |
| `0x0FFFFFFF` | `CLUSTER_ACTIVE_EOF` | Cluster cuối cùng của một file đang hoạt động (`ACTIVE`). |
| `0x80000001` – `0x8FFFFFF6` | `CLUSTER_DELETED_NEXT` | Cluster đã xóa mềm nhưng **vẫn giữ nguyên liên kết tới cluster kế tiếp** (`val & 0x7FFFFFFF`). |
| `0x8FFFFFFF` | `CLUSTER_DELETED_EOF` | Cluster cuối cùng của một file đã xóa mềm. |

> **Lưu ý:** Vị trí `FAT[0]` được giữ làm giá trị dự phòng (Media Descriptor `0x0FFFFFF8`), dữ liệu thực tế bắt đầu từ **Cluster 1** tại `data_offset + (cluster_idx - 1) * cluster_size`.

### 2.3. Cấu trúc tệp `MyFS.KEY`

Tệp `MyFS.KEY` có kích thước cố định chính xác **130.336 bytes (~127,3 KB)** gồm 3 phần nối tiếp nhau:

1. **`MyFSKeyHeader` (256 Bytes - Không mã hóa, được bảo vệ toàn vẹn bằng HMAC):**
```c
#pragma pack(push, 1)
typedef struct {
    char     magic[8];              // "MYFSKEY1"
    uint16_t version;               // 0x0100
    uint16_t flags;                 // Dự phòng
    uint32_t kdf_iterations;        // Số vòng lặp PBKDF2-HMAC-SHA256 (mặc định: 600,000)
    uint8_t  volume_uuid[16];       // Khớp với MyFS.DRI
    uint8_t  master_salt[32];       // Salt ngẫu nhiên cho Master Password
    uint8_t  master_wrap_iv[16];    // IV để mã hóa Master Key
    uint8_t  wrapped_master_key[32];// Master Key (256-bit) đã được mã hóa bởi KEK_Master
    uint8_t  master_key_hmac[32];   // HMAC-SHA256 xác thực đúng Master Password ngay lập tức
    uint8_t  table_iv[16];          // IV dùng để mã hóa toàn bộ bảng 127 Entries bên dưới
    uint8_t  reserved[96];          // Dự phòng
} MyFSKeyHeader; // Tổng = 256 bytes
#pragma pack(pop)
```

2. **`Encrypted File Entry Table` (127 x 1024 = 130.048 Bytes):**
Toàn bộ mảng 127 phần tử `MyFSFileEntry` được mã hóa bằng khóa dẫn xuất từ `Master Key` (`K_Meta_Enc`, AES-256-CTR với `table_iv`). Nếu không có Master Password, kẻ tấn công lấy được USB cũng không thể đọc được tên file, đường dẫn gốc hay danh sách file.

**Cấu trúc từng phần tử `MyFSFileEntry` (Đúng 1024 Bytes):**
```c
#pragma pack(push, 1)
typedef struct {
    // --- Thông tin quản lý (48 Bytes) ---
    uint8_t  file_id;               // 0..126
    uint8_t  status;                // 0 = EMPTY, 1 = ACTIVE, 2 = SOFT_DELETED
    uint8_t  attributes;            // Bitmask 5 thuộc tính Windows + isCritical
    uint8_t  key_mode;              // 0 = CLEARTEXT, 1 = MASTER_KEY, 2 = CUSTOM_PASSWORD
    uint32_t first_cluster;         // Cluster đầu tiên trong MyFS.DRI (0 nếu file 0 byte)
    uint64_t file_size;             // Kích thước thực (bytes), <= 1000 MiB
    uint64_t created_time;          // Windows FILETIME (64-bit)
    uint64_t modified_time;         // Windows FILETIME (64-bit)
    uint64_t accessed_time;         // Windows FILETIME (64-bit)
    uint64_t deleted_time;          // Thời điểm xóa mềm (dùng cho thu hồi theo FIFO)

    // --- Mật mã & Toàn vẹn cấp tập tin (144 Bytes) ---
    uint8_t  file_salt[16];         // Salt PBKDF2 cho mật khẩu riêng của file (nếu key_mode = 2)
    uint8_t  wrap_iv[16];           // IV để bọc (wrap) FEK
    uint8_t  wrapped_fek[32];       // File Encryption Key (256-bit) đã mã hóa
    uint8_t  wrap_hmac[32];         // HMAC-SHA256 xác thực đúng mật khẩu file trước khi giải mã data
    uint8_t  data_iv[16];           // IV (Nonce) cho AES-256-CTR mã hóa nội dung file trong .DRI
    uint8_t  data_hmac[32];         // HMAC-SHA256 toàn vẹn nội dung file (Encrypt-then-MAC)

    // --- Danh tính & Đường dẫn gốc Windows (768 Bytes) ---
    char     filename[256];         // Tên tập tin (UTF-8, null-terminated)
    char     original_path[512];    // Đường dẫn thư mục gốc trên Windows (VD: "C:\Docs\A")

    uint8_t  reserved[64];          // Dự phòng
} MyFSFileEntry; // Tổng = 1024 bytes
#pragma pack(pop)
```

**Định nghĩa Bitmask cho trường `attributes` (tương thích trực tiếp Windows API):**

| Bit | Giá trị Hex | Hằng số MyFS | Ánh xạ Windows (`GetFileAttributesW`) |
| :--- | :--- | :--- | :--- |
| Bit 0 | `0x01` | `MYFS_ATTR_READONLY` | `FILE_ATTRIBUTE_READONLY` (`0x01`) |
| Bit 1 | `0x02` | `MYFS_ATTR_HIDDEN` | `FILE_ATTRIBUTE_HIDDEN` (`0x02`) |
| Bit 2 | `0x04` | `MYFS_ATTR_SYSTEM` | `FILE_ATTRIBUTE_SYSTEM` (`0x04`) |
| Bit 5 | `0x20` | `MYFS_ATTR_ARCHIVE` | `FILE_ATTRIBUTE_ARCHIVE` (`0x20`) |
| Bit 7 | `0x80` | `MYFS_ATTR_CRITICAL` | Thuộc tính nội bộ của MyFS (`isCritical`) |

3. **`Global Integrity Footer` (32 Bytes cuối cùng của `MyFS.KEY`):**
Chứa mã `HMAC-SHA256` được tính bằng khóa `K_Meta_Mac` trên toàn bộ `MyFSKeyHeader (256 B) || Encrypted_Entry_Table (130.048 B)`. Mọi sửa đổi trái phép lên `MyFS.KEY` sẽ bị chặn ngay từ bước Mount.

---

## 3. KIẾN TRÚC MẬT MÃ & TOÀN VẸN DỮ LIỆU

### 3.1. Phân cấp khóa (Key Hierarchy & Envelope Encryption)

Để hỗ trợ đổi mật khẩu Master hoặc đổi mật khẩu từng file **tức thì mà không cần mã hóa lại dữ liệu hàng trăm MB**, MyFS áp dụng mô hình **Mã hóa Phong bì (Envelope Encryption)** kết hợp **AES-256-CTR + Encrypt-then-MAC (HMAC-SHA256)**.

*(Lý do chọn AES-256-CTR: không cần padding, kích thước ciphertext bằng đúng kích thước plaintext, và hỗ trợ giải mã ngẫu nhiên theo từng offset/cluster khi Windows đọc một phần file qua giao diện ổ đĩa ảo).*

```text
[Master Password] + master_salt
       |  PBKDF2-HMAC-SHA256 (600,000 vòng)
       v
  KEK_Master (512-bit: 256-bit Enc + 256-bit Mac)
       |  Xác thực master_key_hmac -> Giải mã wrapped_master_key
       v
  Master_Key (256-bit ngẫu nhiên)
       +--> HKDF-SHA256("META_ENC")  --> K_Meta_Enc (Mã hóa bảng 127 Entries)
       +--> HKDF-SHA256("META_MAC")  --> K_Meta_Mac (Tính Global HMAC của MyFS.KEY)
       +--> HKDF-SHA256("FILE_WRAP") --> K_Default_Wrap (Dùng bọc FEK cho file critical mặc định)
```

Đối với mỗi tập tin quan trọng (`isCritical = 1`):
* Hệ thống sinh ngẫu nhiên một khóa gốc **File Key (`FEK`, 256-bit)**. Từ `FEK`, dẫn xuất ra 2 khóa độc lập qua `HKDF-SHA256`:
  * `K_Data_Enc = HKDF(FEK, "DATA_ENC")` $\rightarrow$ Dùng cho **AES-256-CTR**.
  * `K_Data_Mac = HKDF(FEK, "DATA_MAC")` $\rightarrow$ Dùng cho **HMAC-SHA256**.
* Mã toàn vẹn tập tin được tính theo chuẩn **Encrypt-then-MAC**:
  $$\text{data\_hmac} = \text{HMAC-SHA256}\Big(K_{\text{Data\_Mac}},\; \text{file\_id} \parallel \text{file\_size} \parallel \text{data\_iv} \parallel \text{Ciphertext}\Big)$$
  *(Việc ràng buộc thêm `file_id` và `file_size` ngăn chặn tấn công hoán đổi ciphertext giữa hai tập tin khác nhau trong `MyFS.DRI` hoặc cắt xén dữ liệu).*

### 3.2. Ma trận chuyển đổi trạng thái `isCritical` & Mật khẩu tập tin

| Trạng thái hiện tại | Thao tác yêu cầu | Xác thực bắt buộc | Xử lý dữ liệu trên `MyFS.DRI` | Xử lý khóa trên `MyFS.KEY` |
| :--- | :--- | :--- | :--- | :--- |
| **Clear text** (`isCritical=0`, `key_mode=0`) | Bật `isCritical` (Mặc định Master Key) | Đã mở khóa Volume | Mã hóa toàn bộ cluster bằng `FEK` mới | Lưu `FEK` bọc bằng `K_Default_Wrap`, `key_mode=1`, ghi `data_hmac` |
| **Clear text** (`isCritical=0`, `key_mode=0`) | Bật `isCritical` + Đặt mật khẩu riêng $P_{\text{new}}$ | Đã mở khóa Volume | Mã hóa toàn bộ cluster bằng `FEK` mới | Sinh `file_salt`, bọc `FEK` bằng $P_{\text{new}}$, `key_mode=2`, ghi `data_hmac` |
| **Critical - Master** (`isCritical=1`, `key_mode=1`) | Đặt mật khẩu riêng $P_{\text{new}}$ | **Nhập đúng Master Password** | **Không cần mã hóa lại** | Bọc lại `FEK` cũ bằng $P_{\text{new}}$, đổi `key_mode=2` |
| **Critical - Custom** (`isCritical=1`, `key_mode=2`) | Đổi mật khẩu sang $P_{\text{new}}$ | **Nhập đúng mật khẩu cũ $P_{\text{old}}$** | **Không cần mã hóa lại** | Giải bọc `FEK` bằng $P_{\text{old}}$, bọc lại bằng $P_{\text{new}}$ + salt mới |
| **Critical** (`key_mode=1` hoặc `2`) | Bỏ `isCritical` (về Clear text) | **Nhập đúng mật khẩu hiện tại** (Master Pass nếu mode 1; $P_{\text{old}}$ nếu mode 2) | Kiểm tra `data_hmac`, giải mã toàn bộ cluster về Clear text | Xóa sạch (`memset 0`) `wrapped_fek`, `file_salt`, `data_hmac`, `key_mode=0`, `isCritical=0` |
| **Critical** (`key_mode=1` hoặc `2`) | Sửa 4 thuộc tính Windows (`R, H, S, A`) | **Nhập đúng mật khẩu hiện tại của file** | Không thay đổi | Cập nhật bitmask `attributes`, tính lại `Global HMAC` |

---

## 4. ĐẶC TẢ CHI TIẾT CÁC CHỨC NĂNG & THUẬT TOÁN

### 4.1. Tạo Volume (`CreateVolume`)
**Đầu vào:** `dri_path`, `key_path` (nếu Dual-Disk), `volume_size_mb`, `master_password`, `mode` (`DUAL_DISK` hoặc `STANDALONE`).
1. Tính `total_clusters = (volume_size_mb * 1024 * 1024) / 65536`.
2. Sinh ngẫu nhiên `volume_uuid` (16B), `master_salt` (32B), `Master_Key` (32B), `master_wrap_iv` (16B), `table_iv` (16B) bằng bộ sinh số ngẫu nhiên mật mã Windows (`BCryptGenRandom`).
3. Dẫn xuất `KEK_Master` từ `master_password` + `master_salt` (PBKDF2-HMAC-SHA256). Bọc `Master_Key` và tính `master_key_hmac`.
4. Khởi tạo bảng 127 `MyFSFileEntry` rỗng (`status = 0`), mã hóa bảng bằng `K_Meta_Enc`, tính `Global HMAC` bằng `K_Meta_Mac`.
5. Ghi file `MyFS.KEY` (hoặc ghi vào vùng `Embedded KEY Region` nếu là chế độ `STANDALONE`).
6. Tạo file `MyFS.DRI`: ghi `MyFSVolumeHeader` (512B), khởi tạo toàn bộ vùng FAT về `0x00000000` (riêng `FAT[0] = 0x0FFFFFF8`), cấp phát dung lượng đĩa tương ứng cho Data Region (dùng `SetFilePointerEx` + `SetEndOfFile` trên Windows để tạo nhanh dạng sparse/pre-allocated).

### 4.2. Xác thực & Mở Volume (`MountVolume`)
**Đầu vào:** `dri_path`, `key_path` (nếu Dual-Disk), `master_password`, `drive_letter` (VD: `M:`).
1. Mở `MyFS.DRI`, đọc 512 bytes đầu, kiểm tra `magic == "MYFSDRI1"` và `header_crc32`.
2. Kiểm tra `volume_mode`: nếu `DUAL_DISK`, mở `MyFS.KEY` trên removable disk; nếu `STANDALONE`, đọc từ `key_embedded_offset`. Nếu thiếu 1 trong 2 file $\rightarrow$ báo lỗi `ERR_MISSING_DISK`.
3. Kiểm tra `MyFS.DRI.volume_uuid == MyFS.KEY.volume_uuid`. Nếu sai $\rightarrow$ báo lỗi `ERR_VOLUME_MISMATCH`.
4. Dẫn xuất `KEK_Master` từ `master_password` $\rightarrow$ kiểm tra `master_key_hmac`. Nếu sai $\rightarrow$ báo lỗi `ERR_WRONG_MASTER_PASSWORD`.
5. Giải bọc `Master_Key`, dẫn xuất `K_Meta_Enc` và `K_Meta_Mac`.
6. Kiểm tra `Global HMAC` trên toàn bộ `MyFS.KEY`. Nếu sai $\rightarrow$ cảnh báo `ERR_METADATA_TAMPERED` và từ chối mount.
7. Giải mã bảng 127 Entries và bảng FAT nạp vào RAM (vùng nhớ được bảo vệ bằng `VirtualLock` tránh swap ra pagefile).
8. Đăng ký ổ đĩa ảo `drive_letter` với WinFsp (nếu người dùng chọn mount dạng Volume).

### 4.3. Liệt kê tập tin (`ListFiles`)
Duyệt qua mảng 127 phần tử trong RAM:
* **Chế độ thường:** Hiển thị các entry có `status == ACTIVE (1)`, bao gồm: `ID`, `Filename`, `Size`, `Attributes` (dạng chuỗi 5 ký tự `RHSAC`, ví dụ `R--AC`), `Protection` (`ClearText` / `MasterKey` / `CustomPass`), `Original Path`, `Modified Time`.
* **Chế độ hiển thị file đã xóa (`--show-deleted`):** Liệt kê thêm các entry có `status == SOFT_DELETED (2)` kèm cờ kiểm tra khả năng phục hồi (quét nhanh chuỗi FAT xem còn giữ nguyên bit 31 không).

### 4.4. Import Tập tin (`ImportFile`)
**Đầu vào:** `host_filepath`, `custom_password` (tùy chọn).
```text
1. Kiểm tra file tồn tại trên Windows. Lấy kích thước file_size bằng GetFileSizeEx().
2. KIỂM TRA GIỚI HẠN CỨNG:
   Nếu file_size > 1000 MiB (1,048,576,000 bytes):
       Trả về lỗi ERR_FILE_EXCEEDS_1000MB (Chặn tuyệt đối).
3. Tìm 1 slot có status == EMPTY trong 127 entries (nếu không còn -> tìm slot SOFT_DELETED cũ nhất để ghi đè nếu người dùng cho phép; nếu cả 127 đều ACTIVE -> ERR_VOLUME_FULL_127).
4. Kiểm tra trùng tên trong các file ACTIVE -> nếu trùng báo lỗi hoặc yêu cầu đổi tên.
5. Đọc thuộc tính Windows bằng GetFileAttributesW():
   win_attr = raw_attr & (0x01 | 0x02 | 0x04 | 0x20) // Chỉ giữ R, H, S, A
   Đọc 3 mốc thời gian bằng GetFileTime() -> created, modified, accessed.
   Tách filename và thư mục cha original_path.
6. Phân loại bảo mật:
   - Nếu file_size <= 100 MiB HOẶC có truyền custom_password:
       is_critical = true; win_attr |= 0x80;
       Sinh FEK (32B), data_iv (16B).
       Nếu có custom_password: bọc FEK bằng custom_password (key_mode = 2).
       Ngược lại: bọc FEK bằng K_Default_Wrap (key_mode = 1).
   - Ngược lại (100 MiB < file_size <= 1000 MiB và không ép critical):
       is_critical = false; key_mode = 0.
7. Cấp phát clusters: needed = ceil(file_size / cluster_size).
   Gọi AllocateClusters(needed) (Chi tiết cơ chế Lazy Reclamation ở mục 4.7).
8. Đọc từng chunk 64 KB từ host_filepath:
   - Nếu is_critical: mã hóa chunk bằng AES-256-CTR (counter tăng theo offset), cập nhật luồng HMAC-SHA256.
   - Ghi chunk vào cluster tương ứng trong MyFS.DRI.
9. Kết thúc HMAC -> ghi data_hmac vào Entry. Đặt status = ACTIVE.
10. Đồng bộ (Flush) bảng FAT ra MyFS.DRI, sau đó mã hóa lại bảng 127 Entries + cập nhật Global HMAC ghi ra MyFS.KEY (sử dụng cơ chế ghi file tạm rồi Atomic Rename để chống hỏng file khi mất điện).
```

### 4.5. Export Tập tin (`ExportFile`)
**Đầu vào:** `file_id` (hoặc tên file), `target_mode` (`RESTORE_ORIGINAL` hoặc `CUSTOM_DIR`), `custom_dir`, `file_password` (nếu `key_mode == 2`).
1. Tìm entry `ACTIVE`.
2. Nếu `isCritical == 1`:
   * Lấy khóa `FEK` (nếu `key_mode == 2`, kiểm tra `wrap_hmac` với `file_password` trước; sai mật khẩu $\rightarrow$ `ERR_WRONG_FILE_PASSWORD`).
   * **Kiểm tra toàn vẹn trước khi xuất:** Duyệt chuỗi FAT, đọc ciphertext để tính `HMAC-SHA256` so sánh với `entry.data_hmac`. Nếu khác $\rightarrow$ báo `ERR_DATA_CORRUPTED` và dừng xuất (tránh trả về file lỗi/bị giả mạo).
3. Xác định đường dẫn đích:
   * Nếu `RESTORE_ORIGINAL`: ghép `entry.original_path + "\" + entry.filename`. Gọi đệ quy tạo thư mục cha nếu đường dẫn gốc trên máy đã bị xóa.
   * Nếu `CUSTOM_DIR`: ghép `custom_dir + "\" + entry.filename`.
4. Duyệt chuỗi FAT, đọc từng cluster, giải mã (nếu `isCritical == 1`), cắt đúng `file_size` bytes ở cluster cuối và ghi ra file đích.
5. Phục hồi siêu dữ liệu Windows:
   * Gọi `SetFileTime()` khôi phục `created_time`, `modified_time`, `accessed_time`.
   * Gọi `SetFileAttributesW()` với `entry.attributes & 0x27` (chỉ áp 4 bit `R, H, S, A`, loại bỏ bit `isCritical`).

### 4.6. Quản lý Mật khẩu & Chuyển đổi `isCritical` (`ManageFileSecurity`)
Mọi thao tác sửa đổi trên tập tin đang có `isCritical == 1` đều chạy qua hàm gác cổng `VerifyFileAccess(entry, input_password)`:
* Nếu `key_mode == 1`: bắt buộc người dùng nhập lại **Master Password** và kiểm chứng lại `master_key_hmac`.
* Nếu `key_mode == 2`: kiểm chứng `input_password` qua PBKDF2 + `wrap_hmac`.

Sau khi xác thực thành công:
* **Đổi mật khẩu (`ChangeFilePassword`):** Giải bọc `FEK` bằng khóa cũ $\rightarrow$ sinh `file_salt` và `wrap_iv` mới $\rightarrow$ bọc `FEK` bằng mật khẩu mới $\rightarrow$ tính lại `wrap_hmac` $\rightarrow$ set `key_mode = 2` $\rightarrow$ ghi `MyFS.KEY`. (Tốc độ tức thì, $O(1)$).
* **Bật `isCritical` (`EnableCritical`):** Áp dụng cho file `key_mode == 0`. Sinh `FEK` mới, duyệt chuỗi cluster trong `MyFS.DRI` thực hiện mã hóa tại chỗ (in-place AES-256-CTR từng cluster 64 KB) + tính `data_hmac` $\rightarrow$ bọc `FEK` theo lựa chọn (Master Key hoặc Custom Password) $\rightarrow$ cập nhật `MyFS.KEY`.
* **Tắt `isCritical` (`DisableCritical`):** Sau khi qua `VerifyFileAccess`, kiểm tra `data_hmac` toàn vẹn $\rightarrow$ giải mã tại chỗ từng cluster về Clear Text trong `MyFS.DRI` $\rightarrow$ xóa trắng toàn bộ trường khóa/HMAC trong Entry (`memset 0`), đặt `key_mode = 0`, tắt bit `0x80` $\rightarrow$ ghi `MyFS.KEY`.

### 4.7. Xóa tập tin (Mềm / Vĩnh viễn), Cấp phát & Phục hồi

#### A. Xóa mềm (`SoftDelete` - Có thể phục hồi)
1. Nếu file đang có `isCritical == 1`, yêu cầu xác thực mật khẩu file (tránh người khác xóa nhầm file quan trọng).
2. Cập nhật trong `MyFS.KEY`: `entry.status = SOFT_DELETED (2)`, ghi `entry.deleted_time = CurrentTime()`.
3. Duyệt chuỗi cluster từ `entry.first_cluster` trên bảng FAT: với mỗi cluster $c$, bật Bit 31 (`FAT[c] |= 0x80000000`). **Không đụng vào vùng dữ liệu trên `MyFS.DRI`**.
4. Lưu bảng FAT và `MyFS.KEY`.

#### B. Cơ chế Thu hồi lười (`AllocateClusters` - Lazy Reclamation)
Khi `ImportFile` cần $N$ cluster:
1. **Lượt 1 (Ưu tiên tuyệt đối):** Quét bảng FAT lấy các cluster có giá trị `0x00000000` (`CLUSTER_FREE`).
2. **Lượt 2 (Thu hồi khi hết vùng trống):** Nếu số cluster `FREE` nhỏ hơn $N$, sắp xếp các file `SOFT_DELETED` theo `deleted_time` tăng dần (cũ nhất trước - FIFO).
   * Chọn file cũ nhất, chuyển toàn bộ chuỗi cluster của nó thành `0x00000000` để tái sử dụng, đồng thời đánh dấu Entry của file đó về `EMPTY (0)` (không thể phục hồi nữa).
   * Lặp lại cho đến khi đủ $N$ cluster (nếu vẫn không đủ $\rightarrow$ báo `ERR_DISK_FULL`).

#### C. Phục hồi tập tin (`RecoverFile`)
1. Tìm Entry có `status == SOFT_DELETED`.
2. Quét thử chuỗi cluster bắt đầu từ `entry.first_cluster` theo quy tắc `next = FAT[c] & 0x7FFFFFFF`. Kiểm tra xem **mọi cluster** trong chuỗi đều có Bit 31 bật (`(FAT[c] & 0x80000000) != 0`) và tổng số cluster khớp với `ceil(file_size / cluster_size)`.
3. Nếu `isCritical == 1`: chạy kiểm tra `HMAC-SHA256` trên chuỗi dữ liệu đó để đảm bảo dữ liệu phục hồi còn nguyên vẹn 100%.
4. Nếu đạt: xóa Bit 31 trên toàn bộ chuỗi FAT (`FAT[c] &= 0x7FFFFFFF`), đổi `entry.status = ACTIVE (1)` (tự động đổi tên nếu bị trùng tên với file mới). Lưu FAT và `MyFS.KEY`.

#### D. Xóa vĩnh viễn (`PermanentDelete` - Không thể phục hồi)
1. Nếu `isCritical == 1`, yêu cầu xác thực mật khẩu file.
2. Duyệt chuỗi cluster từ `entry.first_cluster`:
   * Ghi đè toàn bộ 64 KB của từng cluster trong `MyFS.DRI` bằng dữ liệu ngẫu nhiên (`BCryptGenRandom`), sau đó ghi đè thêm 1 lượt toàn byte `0x00` và gọi `FlushFileBuffers()`.
   * Gán `FAT[c] = 0x00000000`.
3. Xóa trắng toàn bộ 1024 bytes của Entry tương ứng trong RAM (`SecureZeroMemory`), đặt `status = EMPTY (0)`.
4. Lưu bảng FAT và mã hóa ghi lại `MyFS.KEY` (việc hủy `wrapped_fek` đồng thời tạo hiệu ứng *Cryptographic Erasure*, đảm bảo không thể phục hồi kể cả bằng công cụ phân tích đĩa sâu).

---

## 5. ÁNH XẠ VOLUME VỚI WINDOWS (WINFSP) & GỢI Ý HIỆN THỰC

### 5.1. Ánh xạ thao tác Windows Explorer sang MyFS Core

| Callback của WinFsp | Cách xử lý trong MyFS Engine |
| :--- | :--- |
| `GetVolumeInfo` | Trả về tên nhãn `MyFS`, tổng dung lượng (`total_clusters * 64KB`), dung lượng trống (`free + soft_deleted`). |
| `ReadDirectory` | Chỉ trả về danh sách các entry `ACTIVE` ở thư mục gốc `M:\` (trả về lỗi `STATUS_ACCESS_DENIED` nếu người dùng cố tạo thư mục con vì MyFS không có thư mục). |
| `Create` / `Write` | Chặn nếu tạo quá 127 file hoặc kích thước ghi vượt quá `1000 MiB` (`STATUS_DISK_FULL`). Nếu file mới $\le 100\text{ MiB}$, tự động gán `isCritical = 1` (bọc bằng Master Key). |
| `Read` | Nếu `key_mode == 1`: giải mã trực tiếp bằng `Master_Key` theo offset (nhờ AES-CTR). Nếu `key_mode == 2` (có mật khẩu riêng): kiểm tra **Session Unlock Cache** trong RAM; nếu file chưa được mở khóa qua `MyFS Manager`, trả về `STATUS_ACCESS_DENIED`. |
| `SetBasicInfo` | Cho phép cập nhật `R, H, S, A` và timestamps đối với file thường; từ chối qua Explorer nếu là file `isCritical` (bắt buộc đổi qua `MyFS Manager` để xác thực mật khẩu). |
| `Cleanup` (cờ Delete) | Thực thi `SoftDelete` mặc định khi người dùng nhấn `Delete` trên Windows Explorer. |

### 5.2. Gợi ý Bộ công cụ Hiện thực hóa (Tech Stack)

* **Ngôn ngữ khuyên dùng:** **C++17/20** hoặc **C# (.NET 8)**.
* **Thư viện Mật mã:**
  * Nếu dùng C++: **OpenSSL 3.x** hoặc **Windows CNG (`bcrypt.h`)**.
  * Nếu dùng C#: **`System.Security.Cryptography`** hoặc **BouncyCastle.Cryptography**.
* **Thư viện Mount Volume Windows:** **WinFsp** (hỗ trợ cả C/C++ và C# `Fsp.FileSystemBase`).
* **Lộ trình hiện thực đề xuất (3 Giai đoạn):**
  1. **Giai đoạn 1 (Core + CLI - Standalone Mode):** Hiện thực cấu trúc nhị phân `MyFS.DRI`, bảng FAT, mật mã hóa, các lệnh CLI (`create`, `list`, `import`, `export`, `passwd`, `critical`, `delete`, `wipe`, `recover`).
  2. **Giai đoạn 2 (Dual-Disk Split):** Tách vùng `MyFS.KEY` ra đường dẫn ổ USB độc lập và kiểm thử cơ chế khóa chéo `volume_uuid`.
  3. **Giai đoạn 3 (Windows Volume Mount):** Tích hợp WinFsp để mount `MyFS.DRI` thành ổ đĩa `M:\` trên Windows Explorer.