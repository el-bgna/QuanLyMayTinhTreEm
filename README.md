# OGK – Hệ thống hỗ trợ phụ huynh quản lý máy tính của trẻ

OGK giúp phụ huynh chặn web và ứng dụng, giới hạn giờ sử dụng, xem thống kê và duyệt yêu cầu của con qua trang web.

## 1. Thành phần

| Thành phần | Thư mục | Chạy ở đâu | Cổng |
|---|---|---|---|
| Server (API) | `server/` | Máy phụ huynh | 8000 |
| Dashboard (trang web) | `dashboard/` | Máy phụ huynh | 8001 |
| Agent (dịch vụ Windows) | `agent/` | Máy của trẻ | 53, 8765 (nội bộ) |
| Tiện ích trình duyệt | `browser_extension/` | Máy của trẻ | – |

Có thể chạy thử tất cả trên một máy, hoặc dùng máy thật làm server và máy ảo làm máy trẻ.

## 2. Yêu cầu

- Windows 10/11.
- Python 3.11 trở lên từ python.org. Khi cài, chọn **Add to PATH** và **Install for all users**.
- Có mạng Internet ở lần cài đầu để tải thư viện.
- Microsoft Edge hoặc Google Chrome.
- Trên máy trẻ: một tài khoản Admin để cài đặt, và trẻ dùng tài khoản **Standard user**.

## 3. Cài và chạy server (máy phụ huynh)

Giải nén đồ án vào một thư mục.

### 3.1. Làm mới dữ liệu (chỉ ở lần cài đầu trên máy mới)

Bộ mã nguồn có thể kèm dữ liệu và chứng chỉ của máy phát triển. Để bắt đầu sạch, hãy xóa các mục sau **nếu có**:

- `server\certs\` (thư mục)
- `server\ogk_server.db`, `server\ogk_server.db-wal`, `server\ogk_server.db-shm`
- `server\.data_key`, `server\.dashboard_key`
- `dashboard\auth_store.json`, `dashboard\admin_store.json`

> **Cảnh báo:** việc này xóa toàn bộ tài khoản và lịch sử. Không làm nếu đang cần giữ dữ liệu.

### 3.2. Khởi động

Bấm đúp `start_server.bat`. Script sẽ tự:

1. Tạo môi trường `.venv` và cài thư viện.
2. Tạo chứng chỉ HTTPS và chép `server_cert.pem` sang thư mục `agent`.
3. Mở server (8000), dashboard (8001) và trang `https://127.0.0.1:8001/dashboard`.

Trình duyệt sẽ cảnh báo vì chứng chỉ tự ký. Bấm **Nâng cao → Tiếp tục**.

Giữ hai cửa sổ lệnh mở trong khi sử dụng. Để tắt, chạy `stop_server.bat`.

### 3.3. Mở tường lửa (khi máy trẻ là máy khác)

Mở PowerShell bằng quyền Admin:

```powershell
New-NetFirewallRule -DisplayName "OGK" -Direction Inbound -Protocol TCP -LocalPort 8000,8001 -Action Allow
```

Xem địa chỉ IP của máy server bằng lệnh `ipconfig`.

> Chứng chỉ ghi sẵn các địa chỉ IP tại thời điểm tạo. Nếu IP máy server thay đổi, hãy xóa `server\certs\`, chạy lại server, rồi chép lại thư mục `agent` sang máy trẻ và cài lại.

## 4. Tạo tài khoản

### Phụ huynh

1. Mở `https://127.0.0.1:8001/signup`.
2. Nhập email, mật khẩu và tên của bé.
3. Mật khẩu cần ít nhất 10 ký tự, gồm chữ hoa, chữ thường, số và ký tự đặc biệt.

### Tài khoản demo

Dùng khi trình diễn hoặc chấm bài. Tài khoản này không tự có, phải tạo bằng lệnh. Chạy `start_server.bat` ít nhất một lần, chạy `stop_server.bat`, rồi mở cửa sổ lệnh tại thư mục đồ án:

```bat
.venv\Scripts\python -m dashboard.make_demo
```

| Email | Mật khẩu |
|---|---|
| `demo@ogk.test` | `PhuHuynhDemo#2026` |

Sau đó chạy lại `start_server.bat` và đăng nhập. Mật khẩu này công khai, chỉ dùng để chạy thử.

### Quản trị viên (không bắt buộc)

Admin có thể khóa, mở tài khoản phụ huynh và xóa khóa tạm do nhập sai mật khẩu. Mở cửa sổ lệnh tại thư mục đồ án:

```bat
.venv\Scripts\python -m dashboard.make_admin
```

Dùng email khác với email phụ huynh, rồi đăng nhập tại `/login`.

## 5. Cài agent (máy trẻ)

1. Trên máy server, chạy `start_server.bat` ít nhất một lần.
2. Chép thư mục `agent` sang máy trẻ.
3. Trên dashboard, bấm **Ghép đôi thiết bị mới** để lấy mã 8 ký tự. Mã có hạn 10 phút.
4. Trên máy trẻ, chạy `install_service.bat` và chấp nhận quyền Admin.
5. Nhập địa chỉ server, ví dụ `https://192.168.1.10:8000` (nếu chạy cùng máy: `https://127.0.0.1:8000`), rồi nhập mã ghép đôi.
6. Đăng xuất và đăng nhập lại để biểu tượng ở khay hệ thống xuất hiện.

Agent được cài vào `C:\Program Files\OGK\agent`.

## 6. Cài tiện ích trình duyệt (máy trẻ)

1. Chép thư mục `browser_extension` sang máy trẻ, đặt ở nơi cố định.
2. Mở `edge://extensions` hoặc `chrome://extensions`.
3. Bật **Developer mode**.
4. Bấm **Load unpacked** và chọn thư mục `browser_extension`.

## 7. Kiểm tra hoạt động

1. Trên máy trẻ, chạy `sc query OGKAgent`. Trạng thái phải là `RUNNING`.
2. Trên dashboard, thiết bị của bé hiển thị đang trực tuyến.
3. Thêm một tên miền vào danh sách chặn và bấm **Xác nhận**.
4. Trên máy trẻ, đóng hẳn trình duyệt, mở lại và truy cập tên miền đó. Trang phải bị chặn.

Để thử chặn theo phân loại, truy cập `http://ruou.vidu.test` trên máy trẻ. Nhóm "không phù hợp lứa tuổi" dùng 10 tên miền mô phỏng đuôi `.vidu.test` trong `agent/categories.csv`. Đuôi `.test` được dành riêng cho thử nghiệm, không trỏ tới trang thật.

### Chạy kiểm thử tự động

Chạy `start_server.bat` ít nhất một lần để có `.venv`, chạy `stop_server.bat`, rồi:

```bat
.venv\Scripts\python tests\run_all.py
```

Kết quả được chia hai nhóm: unit test và kịch bản tích hợp. Test dùng cơ sở dữ liệu tạm, không đụng dữ liệu thật. Dùng lệnh trên, không dùng `pytest`.

## 8. Sử dụng nhanh

| Việc cần làm | Trên dashboard |
|---|---|
| Đặt giờ dùng, chặn web và ứng dụng | **Cấu hình hạn mức & danh sách chặn** → **Lưu chính sách mới** |
| Khóa máy ngay | **Khóa máy ngay** |
| Cho thêm 15 phút | **Mở khóa (+15 phút)** |
| Xử lý yêu cầu của con | Mục **Yêu cầu từ bé** → **Duyệt** hoặc **Từ chối** |
| Xem thống kê | Thời lượng theo ngày, tuần; top ứng dụng và tên miền |
| Xem ai đã đổi luật | **Nhật ký thay đổi luật** |
| Xóa dữ liệu của con | Mục **Quyền riêng tư & Xóa dữ liệu** |

## 9. Gỡ cài đặt

- **Máy trẻ:** chạy `uninstall_service.bat`, rồi gỡ tiện ích trong trình duyệt.
- Nếu còn trang bị chặn, xóa phần giữa hai dòng `OGK-AGENT BLOCK` trong `C:\Windows\System32\drivers\etc\hosts`.
- **Máy phụ huynh:** chạy `stop_server.bat`, rồi xóa thư mục đồ án.

## 10. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Không tạo được môi trường | Cài lại Python, chọn **Add to PATH** |
| Cổng 8000 hoặc 8001 đang bận | Chạy `stop_server.bat` rồi mở lại |
| Máy trẻ không kết nối được server | Kiểm tra IP, mạng và tường lửa (mục 3.3) |
| Lỗi chứng chỉ sau khi đổi mạng | Làm theo ghi chú ở mục 3.3 |
| Mã ghép đôi không dùng được | Mã đã hết hạn, hãy tạo mã mới |
| Web không bị chặn | Đóng hẳn trình duyệt; tắt VPN và proxy |
| Máy trẻ mất mạng sau khi tắt agent | PowerShell Admin: `Get-NetAdapter \| Set-DnsClientServerAddress -ResetServerAddresses` |

Xem thêm `agent/README.md`, `browser_extension/README.md` và các tài liệu trong `docs/`.

## 11. Lưu ý bảo mật

- Không chia sẻ các file khóa (`.data_key`, `.dashboard_key`, `server_key.pem`) và cơ sở dữ liệu.
- Sao lưu `.data_key` cùng với cơ sở dữ liệu. Mất khóa thì không đọc lại được dữ liệu đã mã hóa.
- `start_server.bat` chạy chế độ phát triển (`--reload`) và mở cho cả mạng nội bộ. Chỉ dùng trong mạng tin cậy, không đưa thẳng ra Internet.
