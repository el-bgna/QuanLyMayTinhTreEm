# Mô hình mối đe dọa

## 1. Phạm vi sử dụng hợp pháp

- Chỉ dùng cho phụ huynh hoặc người giám hộ hợp pháp, trên máy tính của con mình hoặc trẻ mình giám hộ.
- Việc cài đặt cần quyền Administrator trên máy đó và mã ghép đôi do phụ huynh tạo. Đây là điểm ghi nhận sự đồng ý (Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 và Nghị định 356/2025/NĐ-CP).
- Trẻ phải được biết: biểu tượng luôn hiển thị, có màn hình "Ứng dụng ghi nhận gì về em?".
- **Cấm** dùng để theo dõi người lớn (vợ, chồng, người yêu, nhân viên, bạn bè) hoặc theo dõi bất kỳ ai mà họ không biết.

## 2. Tài sản và ranh giới tin cậy

Tài sản: dữ liệu sử dụng của trẻ, chính sách của phụ huynh, tài khoản phụ huynh, token thiết bị, nhật ký kiểm toán.

Ranh giới tin cậy: (a) tài khoản trẻ và agent chạy quyền SYSTEM trên cùng máy; (b) mạng LAN giữa agent và server; (c) trình duyệt và dashboard; (d) dashboard và server.

## 3. Bảng STRIDE

| # | Loại | Mối đe dọa | Biện pháp đã có | Rủi ro còn lại |
|---|------|------------|-----------------|----------------|
| 1 | Spoofing | Dò mật khẩu phụ huynh | Argon2id, tối thiểu 10 ký tự, khóa 15 phút sau 5 lần sai, giới hạn theo IP | Khóa tạm lưu trong bộ nhớ, mất khi khởi động lại dashboard; chưa có TOTP; kẻ xấu có thể cố ý làm khóa tài khoản |
| 2 | Spoofing | Server giả trong LAN để gửi lệnh cho agent | TLS 1.2+, agent ghim chứng chỉ, chính sách ký HMAC bằng khóa riêng từng thiết bị | Người có quyền admin trên máy trẻ thay được chứng chỉ |
| 3 | Tampering | **Chính trẻ là người tấn công**: sửa mã, cấu hình, token của agent | Cài trong Program Files, ACL chỉ SYSTEM/Administrators được ghi, thư mục `data` không cho tài khoản thường đọc, cảnh báo khi tài khoản trẻ là admin | Nếu trẻ là admin hoặc khởi động từ USB thì vượt được; Python cài trong thư mục người dùng thì sửa được |
| 4 | Denial of service | **Chính trẻ là người tấn công**: tắt agent, tắt biểu tượng, đổi DNS | Chạy dạng service SYSTEM, tự khởi động lại khi lỗi, mở lại tray, đặt lại DNS | VPN, DoH chưa bị chặn hết, Safe Mode, truy cập bằng địa chỉ IP. Nếu trẻ liên tục làm biểu tượng không hiện được, agent sẽ tự dừng (đánh đổi để không có chế độ ẩn) và dashboard cảnh báo |
| 5 | Tampering | **Chính trẻ là người tấn công**: chỉnh đồng hồ hoặc múi giờ để có thêm giờ | Giờ tính từ mốc server cộng đồng hồ đơn điệu; múi giờ lấy theo server; không lùi qua mốc đã lưu; ghi sự kiện `clock_tamper_detected` | Máy tắt rồi bật lại khi **không có mạng** và đồng hồ bị chỉnh tới thì không phân biệt được với việc máy tắt lâu; trẻ cần quyền admin mới chỉnh được đồng hồ |
| 6 | Repudiation | Phụ huynh hoặc admin chối đã đổi luật | Nhật ký kiểm toán ghi ai, lúc nào, IP, giá trị cũ và mới; trigger chặn sửa và xóa; trẻ xem được | Người truy cập được file database có thể xóa cả file |
| 7 | Information disclosure | Nghe lén trên mạng LAN | HTTPS cho agent, dashboard; cookie Secure, HttpOnly, SameSite | Chứng chỉ tự ký khiến người dùng quen bấm bỏ qua cảnh báo |
| 8 | Information disclosure | Lấy cắp file database hoặc file tài khoản | AES-256-GCM cho trường nhạy cảm, khóa từ biến môi trường hoặc DPAPI; token chỉ lưu mã băm | Email phụ huynh, thời gian, loại sự kiện còn dạng rõ; kẻ chạy được mã bằng đúng tài khoản Windows của server thì giải mã được |
| 9 | Information disclosure | Phụ huynh khác xem hoặc sửa dữ liệu trẻ không thuộc mình (IDOR) | Kiểm tra quyền sở hữu ở truy vấn; liên kết phụ huynh phải được phụ huynh chính đồng ý; chỉ phụ huynh chính được xóa dữ liệu, gỡ máy | Phụ huynh đã liên kết vẫn sửa được chính sách |
| 10 | Elevation of privilege | Dùng tài khoản admin của hệ thống để xem dữ liệu trẻ | Admin là kho tài khoản riêng, chỉ khóa/mở tài khoản, không có quyền vào trang dữ liệu trẻ | Người quản lý máy chủ vẫn có khóa mã hóa |
| 11 | Elevation of privilege | Trang web độc gọi dịch vụ cục bộ của agent | Chỉ nghe trên 127.0.0.1, kiểm tra Origin | Phần mềm chạy sẵn trên máy trẻ vẫn gọi được, kể cả giả tín hiệu biểu tượng |
| 12 | Information disclosure | **Sản phẩm bị lạm dụng để theo dõi người lớn (stalkerware)** | Không có chế độ ẩn: không hiện được biểu tượng thì agent tự dừng; không thu nội dung gõ, ảnh màn hình, tiêu đề cửa sổ, URL đầy đủ; người bị giám sát xem được dữ liệu và nhật ký; xóa sau 90 ngày | Người biết lập trình có thể sửa mã để bỏ các biện pháp này |
| 13 | Denial of service | Gửi dồn dập yêu cầu tới server | Giới hạn tần suất cho đăng nhập, đăng ký, ghép đôi, làm mới token | Heartbeat, sự kiện chưa giới hạn tần suất |

## 4. Checklist ASVS rút gọn

| Mục (nhóm ASVS) | Trạng thái |
|---|---|
| Lưu mật khẩu bằng hàm băm chậm (Authentication) | Đạt (Argon2id) |
| Chống dò mật khẩu (Authentication) | Đạt, trạng thái khóa chưa lưu bền |
| Xác thực đa yếu tố (Authentication) | Chưa |
| Phiên hết hạn, đăng xuất hủy phía máy chủ (Session) | Đạt |
| Cookie HttpOnly, Secure, SameSite; chống CSRF (Session) | Đạt |
| Kiểm soát truy cập phía máy chủ, chống IDOR (Access control) | Đạt |
| Mã hóa dữ liệu lưu trữ, khóa không nằm trong mã (Cryptography) | Đạt cho trường nhạy cảm |
| TLS 1.2 trở lên (Communication) | Đạt |
| Nhật ký thay đổi, không sửa được qua ứng dụng (Logging) | Đạt |
| Giới hạn tần suất mọi API (API) | Một phần |

## 5. Khi vận hành

- Sao lưu `server/.data_key` cùng database. File này bọc bằng DPAPI nên chỉ mở được bằng đúng tài khoản Windows đã tạo; muốn chuyển máy hãy dùng biến môi trường `OGK_DATA_KEY` ngay từ đầu.
- Mất khóa là mất dữ liệu đã mã hóa.
