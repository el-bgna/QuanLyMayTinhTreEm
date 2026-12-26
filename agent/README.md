# Cách chạy OGK Agent (máy trẻ, Windows)

Agent chạy dưới dạng Windows Service tên `OGKAgent`: chặn web và ứng dụng, tính giờ sử dụng, đồng bộ với server. `tray_ui.py` chạy trong phiên của trẻ để hiện thông báo và báo thời gian không thao tác.

## 1. Chuẩn bị

- Python 3.10 trở lên, cài với **Install for all users** và **Add to PATH**.
- Tài khoản của trẻ là **Standard user**. Tài khoản Admin có thể tắt service.
- Server đang chạy và máy trẻ truy cập được. Nếu server ở máy khác, dùng địa chỉ IP của máy đó (không dùng `127.0.0.1`), và server phải lắng nghe trên mạng LAN (ví dụ `--host 0.0.0.0`).
- Trên dashboard phụ huynh, tạo **mã ghép đôi** 8 ký tự (hạn 10 phút).

## 2. Cài đặt

1. Chép thư mục `agent` sang máy trẻ.
2. Chạy `install_service.bat` và chấp nhận quyền Admin.
3. Nhập địa chỉ server (ví dụ `https://192.168.56.1:8000`) và mã ghép đôi. Trước đó phải chạy `start_server.bat` trên máy server một lần để có `server_cert.pem` trong thư mục `agent`.
4. Đăng xuất rồi đăng nhập lại để tray tự chạy.

Chương trình được cài vào `C:\Program Files\OGK\agent`.

## 3. Kiểm tra

```
sc query OGKAgent
```

- Trạng thái phải là `RUNNING`.
- File `C:\Program Files\OGK\agent\agent.log` có dòng `Heartbeat OK` và `Da chuyen DNS he thong ve 127.0.0.1`.
- Thêm một tên miền trên dashboard và bấm **Xác nhận** (lưu ngay). Sau vài giây, `agent.log` phải có dòng `Ap dung policy ... web chan=[...]`. Đóng hẳn trình duyệt trên máy trẻ rồi mở lại để thử.

## 4. Bật, tắt service

Chạy bằng quyền Admin:

```
net start OGKAgent
net stop OGKAgent
```

## 5. Chạy trực tiếp để debug

Mở PowerShell bằng quyền Admin:

```
net stop OGKAgent
cd "C:\Program Files\OGK\agent"
python agent.py --interval 3 --capture-dns
```

Nhấn `Ctrl+C` để dừng, sau đó chạy `net start OGKAgent`. Không chạy đồng thời với service vì hai bản sẽ tranh cổng 53 và 8765.

## 6. Cập nhật, ghép đôi lại, gỡ cài đặt

- **Cập nhật code:** chạy lại `install_service.bat` từ thư mục mới. `data\config.json` đã cài được giữ nguyên.
- **Ghép đôi lại:** chạy `net stop OGKAgent`, xóa `data\config.json` trong thư mục cài (và trong thư mục nguồn nếu có), rồi chạy lại `install_service.bat`.
- **Gỡ:** chạy `uninstall_service.bat`. Các mục chặn cũ có thể còn trong file hosts (giữa hai dòng `OGK-AGENT BLOCK`) và cần xóa tay.

## 7. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `net start` báo lỗi 1053 | Chạy `python -m pywin32_postinstall -install` bằng quyền Admin, cài lại. Kiểm tra Python đã cài cho mọi người dùng |
| `Heartbeat loi` trong log | Kiểm tra địa chỉ server, mạng và tường lửa ở cổng 8000 |
| `chua chuyen duoc DNS` | Kiểm tra mạng và xem chương trình nào đang chiếm cổng 53: `netstat -ano \| findstr :53` |
| Không chặn được web | Đóng hẳn trình duyệt rồi mở lại; tắt VPN/proxy |
| Máy mất mạng sau khi tắt agent | `Get-NetAdapter \| Set-DnsClientServerAddress -ResetServerAddresses` (PowerShell Admin) |
| Không thấy tray | Đăng nhập lại, hoặc chạy `pythonw "C:\Program Files\OGK\agent\tray_ui.py"` |

## 8. Bảo mật cục bộ

- Service tạo tệp `local_token` mới mỗi lần khởi động; tray phải gửi token này. Trẻ đọc được tệp nên đây không phải hàng rào tuyệt đối.
- Máy đã ghép đôi từ trước cần ghép đôi lại để gắn device fingerprint.
