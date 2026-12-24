# Hướng dẫn cài Browser Extension trên máy ảo (VM)

Thư mục này chứa extension phục vụ chặn domain và đồng bộ cấu hình với Agent chạy trên máy ảo Windows (`127.0.0.1:8765`).

## Cấu trúc thư mục
- `manifest.json`: khai báo Manifest V3, quyền và script nền
- `background.js`: xử lý chặn/chuyển hướng domain và lấy cấu hình từ Agent
- `blocked.html` / `blocked.js`: trang thông báo khi tên miền bị chặn
- `popup.html` / `popup.js`: giao diện popup nhanh trên trình duyệt
- `icon.png`: biểu tượng extension

## Điều kiện trước khi cài
1. Agent (`agent/agent.py`) đang chạy trên máy ảo để mở local bridge tại `http://127.0.0.1:8765/extension-config`.
2. Có trình duyệt nền Chromium (Microsoft Edge hoặc Google Chrome).

## Các bước cài đặt (Load Unpacked)
(Phải có thư mục `browser_extension` trên máy ảo)
1. Mở trình duyệt trên VM và truy cập trang quản lý extension:
   - Edge: `edge://extensions/`
   - Chrome: `chrome://extensions/`
2. Bật **Developer mode** (Chế độ dành cho nhà phát triển).
3. Bấm **Load unpacked** (Tải tiện ích đã giải nén).
<<<<<<< HEAD
4. Chọn đúng thư mục `browser_extension` (thư mục chứa `manifest.json`)[cite: 15].
=======
4. Chọn đúng thư mục `browser_extension` (thư mục chứa `manifest.json`).
>>>>>>> them-enroll-code-and-fix-agent
5. Ghim extension lên thanh công cụ để tiện kiểm tra trạng thái.

## Kiểm tra nhanh sau khi cài
1. Mở DevTools của Service Worker / Background page trong trang extensions để kiểm tra không có lỗi đỏ.
2. Kiểm tra endpoint cấu hình của Agent bằng trình duyệt hoặc PowerShell:
   ```powershell
<<<<<<< HEAD
   Invoke-RestMethod http://127.0.0.1:8765/extension-config
=======
   Invoke-RestMethod http://127.0.0.1:8765/extension-config
   ```
>>>>>>> them-enroll-code-and-fix-agent
