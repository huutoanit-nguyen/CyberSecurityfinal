# FIM - File Integrity Monitoring System (Giám sát toàn vẹn tệp)

Hệ thống giám sát toàn vẹn tệp (**File Integrity Monitoring - FIM**) chuyên sâu dành cho hệ điều hành Windows, phục vụ học tập, nghiên cứu và ứng dụng trong An toàn thông tin mạng (ANM).

---

## 📌 Tính năng nổi bật

1. **Khởi tạo & Bảo vệ Baseline chống can thiệp (Anti-tamper)**:
   - Tính toán mã băm **SHA-256** của từng tệp trong phạm vi giám sát.
   - Thu thập thông tin phân quyền Windows: **Owner** và **DACL** (dưới dạng chuỗi định dạng SDDL thông qua `pywin32`), kích thước tệp, thời gian chỉnh sửa (`mtime`) và thuộc tính tệp.
   - Ký số và xác thực tính toàn vẹn của `baseline.json` bằng **HMAC-SHA256**. Sử dụng `hmac.compare_digest` để chống tấn công đo thời gian (*timing attacks*) và cơ chế ghi nguyên tử (*atomic write*) tránh hỏng dữ liệu.

2. **Giám sát thời gian thực (Real-time File Monitoring)**:
   - Sử dụng thư viện `watchdog` để bắt kịp thời các sự kiện cấp hệ điều hành: tạo mới (`created`), sửa đổi (`modified`), xóa (`deleted`), đổi tên/di chuyển (`moved`).
   - Tích hợp bộ đệm **Debounce** (mặc định `0.8s`) nhằm gộp các sự kiện liên tiếp của cùng một tệp, chống ngập lụt cảnh báo khi ứng dụng ghi file liên tục.
   - Cơ chế **quét định kỳ dự phòng** (*periodic fallback scan*) giúp không bỏ sót bất kỳ thay đổi nào ngay cả khi sự kiện watchdog bị trễ hoặc nghẽn.

3. **Phân loại & Đánh giá mức độ nghiêm trọng**:
   - Tự động phân loại 4 trạng thái: `ADDED`, `MODIFIED`, `DELETED`, `PERM_CHANGED` (thay đổi quyền truy cập).
   - Đánh giá mức độ cảnh báo: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` dựa trên đường dẫn tệp (ví dụ các tệp quan trọng như `System32`, `hosts` được tự động nâng mức cảnh báo lên `HIGH`/`CRITICAL`).

4. **Cảnh báo đa kênh thông minh**:
   - Ghi nhật ký cảnh báo định dạng **JSON Lines** vào tệp xoay vòng (`RotatingFileHandler`) với giới hạn kích thước tối đa.
   - Báo động tức thì qua **Telegram Bot** trong luồng xử lý riêng biệt (*asynchronous thread*): có rate limit, tự động gom cụm thông báo (*batching*) khi có nhiều tệp thay đổi đồng thời, tự động retry khi mất mạng và che giấu token an toàn khi phát sinh lỗi.

5. **Kết xuất báo cáo trực quan**:
   - Tự động sinh báo cáo HTML chi tiết, giao diện trực quan và chuyên nghiệp từ template **Jinja2** (`report.html.j2`).

---

## 📂 Cấu trúc thư mục

```text
├── Fim.py              # Mã nguồn chính của hệ thống FIM
├── config.json         # Tệp cấu hình giám sát và tham số hoạt động
├── env.example         # Tệp mẫu thiết lập biến môi trường
├── .env                # Biến môi trường local (chứa token, HMAC key - KHÔNG commit lên Git)
├── .gitignore          # Cấu hình bỏ qua các tệp nhạy cảm và thư mục sinh ra
├── requirements.txt    # Danh sách thư viện Python phụ thuộc
├── report.html.j2      # Template Jinja2 cho báo cáo kết xuất dạng HTML
├── README.md           # Hướng dẫn sử dụng dự án
├── data/               # Thư mục chứa baseline.json và baseline.json.hmac (tự động tạo)
└── reports/            # Thư mục lưu trữ các báo cáo HTML kết xuất (tự động tạo)
```

---

## ⚙️ Cài đặt & Chuẩn bị môi trường

### 1. Yêu cầu hệ thống
- **Hệ điều hành**: Windows 10/11 hoặc Windows Server (khuyến nghị chạy với quyền **Administrator** để đọc đầy đủ ACL/DACL của tệp hệ thống).
- **Python**: Phiên bản 3.8 trở lên.

### 2. Cài đặt thư viện phụ thuộc
Mở terminal / cmd tại thư mục dự án và chạy:
```bash
pip install -r requirements.txt
```

### 3. Cấu hình biến môi trường (`.env`)
Sao chép từ tệp mẫu `env.example` thành `.env`:
```bash
# Windows PowerShell
copy env.example .env

# Hoặc trên Command Prompt (CMD)
copy env.example .env
```

Mở tệp `.env` và cập nhật thông tin của bạn:
```env
# Cấu hình nhận cảnh báo qua Telegram (tùy chọn)
TELEGRAM_BOT_TOKEN=123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ
TELEGRAM_CHAT_ID=987654321

# Khóa HMAC dùng để bảo vệ baseline (Chọn 1 trong 2 cách):
# Cách 1: Đặt chuỗi bí mật trực tiếp
FIM_HMAC_KEY=your_super_secret_hmac_key_here

# Cách 2: Trỏ tới tệp chứa khóa bí mật
# FIM_HMAC_KEY_FILE=C:\fim_secret\hmac.key
```
> [!IMPORTANT]
> Tuyệt đối **không** chia sẻ hoặc push tệp `.env` lên kho lưu trữ Git để bảo vệ khóa bí mật và token bot Telegram.

### 4. Tùy chỉnh cấu hình giám sát (`config.json`)
Bạn có thể điều chỉnh các tham số trong `config.json` theo nhu cầu:
```json
{
  "watch_paths": [
    "C:\\inetpub\\wwwroot",
    "C:\\Windows\\System32\\drivers\\etc"
  ],
  "exclude": ["*.log", "*.tmp", "Thumbs.db"],
  "baseline_dir": "data",
  "report_dir": "reports",
  "log_file": "fim.log",
  "scan_mode": "strict",
  "scan_interval_sec": 3600,
  "debounce_sec": 0.8,
  "alert_min_interval_sec": 10,
  "high_patterns": ["*\\windows\\system32\\*", "*\\drivers\\etc\\hosts"],
  "low_patterns": ["*\\temp\\*"]
}
```

---

## 🚀 Hướng dẫn sử dụng

Chạy chương trình với Command Prompt hoặc PowerShell (khuyến nghị **Run as Administrator**):

### 1. Khởi tạo Baseline ban đầu (`init`)
Quét toàn bộ các tệp trong `watch_paths`, tạo tệp `data/baseline.json` và ký số `data/baseline.json.hmac`:
```bash
python Fim.py init
```
*Lưu ý: Nếu baseline đã tồn tại, dùng cờ `--force` để ghi đè tạo mới:*
```bash
python Fim.py init --force
```

### 2. Kiểm tra tính toàn vẹn của Baseline (`verify`)
Xác thực lại chữ ký HMAC để phát hiện xem file baseline có bị hacker can thiệp hay không:
```bash
python Fim.py verify
```

### 3. Quét kiểm tra 1 lần & Xuất báo cáo (`check`)
Quét toàn bộ thư mục chỉ định một lần, so sánh sự khác biệt so với baseline, in ra các thay đổi và tự động kết xuất báo cáo HTML vào thư mục `reports/`:
```bash
python Fim.py check
```

### 4. Giám sát thời gian thực (`watch`)
Khởi động giám sát thời gian thực, lắng nghe sự kiện ghi/xóa/đổi tên file, tự động bắn cảnh báo qua Telegram:
```bash
python Fim.py watch
```
- Khi muốn kết thúc phiên giám sát, nhấn tổ hợp phím **`Ctrl + C`**. Chương trình sẽ tự động tổng hợp toàn bộ các thay đổi trong phiên và kết xuất file báo cáo HTML tại `reports/report_YYYYMMDD_HHMM.html`.

---

## 🛡️ Đánh giá an toàn & Cơ chế phòng vệ

| Thành phần | Kỹ thuật bảo vệ |
| :--- | :--- |
| **Baseline Integrity** | Ký HMAC-SHA256, xác thực với `hmac.compare_digest` chống Timing Attack |
| **File I/O Reliability** | Ghi tệp nguyên tử (Atomic write qua temp file và `os.replace`) |
| **Quyền truy cập Windows** | Giám sát SDDL (Owner/DACL) qua `win32security` |
| **Hiệu năng & Ổn định** | Cơ chế Debounce 0.8s tránh nghẽn I/O khi file bị ghi lặp lại |
| **Bảo mật cảnh báo** | Tự động ẩn Token bot khỏi log khi có lỗi mạng, giới hạn độ dài thông báo 4096 ký tự |
