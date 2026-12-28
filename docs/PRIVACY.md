# Quyền riêng tư

Nguyên tắc: chỉ thu siêu dữ liệu sử dụng. Không thu URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím, ảnh màn hình; không gửi dữ liệu cho bên thứ ba.

"Phụ huynh" gồm phụ huynh chính và phụ huynh được phụ huynh chính đồng ý liên kết. "Trẻ" xem qua màn hình "Góc của em" và biểu tượng khay. Admin không xem được dữ liệu của trẻ. Người quản lý máy chủ (giữ khóa mã hóa) về kỹ thuật vẫn đọc được database.

## 1. Bảng dữ liệu

| Dữ liệu (trường) | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| Email, mật khẩu đã băm của phụ huynh | Đăng nhập, phân quyền | Đến khi xóa tài khoản thủ công | Email: phụ huynh đó, phụ huynh liên kết, admin. Mật khẩu: không ai |
| Phiên đăng nhập | Giữ đăng nhập | 12 giờ hoặc đến khi đăng xuất | Không hiển thị |
| Tên người dùng nội bộ của phụ huynh (lấy từ phần trước @ của email) | Định danh bản ghi phụ huynh | Đến khi xóa thủ công | Không hiển thị |
| Liên kết phụ huynh: email người xin liên kết, hồ sơ trẻ, trạng thái | Để hai phụ huynh cùng quản lý, có sự đồng ý của phụ huynh chính | Đến khi xóa thủ công (gỡ quyền chỉ đổi trạng thái) | Phụ huynh chính, phụ huynh được liên kết |
| Tài khoản admin: email, mật khẩu đã băm | Khóa, mở tài khoản phụ huynh | Đến khi xóa thủ công | Admin đó. Mật khẩu: không ai |
| Vân tay thiết bị (mã băm của MachineGuid Windows, không gửi giá trị gốc) | Từ chối token bị chép sang máy khác | Đến khi xóa thủ công | Không hiển thị |
| Tên hồ sơ của trẻ | Phân biệt các con | Đến khi xóa thủ công | Phụ huynh, trẻ |
| Tên máy, ID thiết bị, hệ điều hành, phiên bản agent | Nhận ra đúng máy, kiểm tra tương thích | Đến khi xóa thủ công (gỡ thiết bị chỉ thu hồi token) | Phụ huynh, trẻ |
| Trạng thái kết nối, lần liên lạc cuối, thời gian đã dùng | Áp hạn mức, hiển thị máy đang bật | Bị ghi đè mỗi nhịp tim | Phụ huynh, trẻ |
| Tài khoản Windows có quyền admin hay không (có/không) | Cảnh báo agent có thể bị tắt | Bị ghi đè mỗi nhịp tim | Phụ huynh |
| Sự kiện: thời điểm (ts), mã thiết bị, mã trẻ, loại, đối tượng (tên ứng dụng đang ở cửa sổ trước hoặc tên miền cấp hai), thời lượng, phiên bản chính sách | Báo cáo cho phụ huynh và trẻ | 90 ngày, tự xóa | Phụ huynh, trẻ |
| Cảnh báo chỉnh đồng hồ, chính sách bị sửa (ghi trong nhật ký kiểm toán) | Phát hiện can thiệp | Không tự xóa | Phụ huynh, trẻ |
| Yêu cầu của trẻ: loại, đối tượng, lý do, quyết định, ghi chú | Trẻ có tiếng nói (NT3) | 90 ngày, tự xóa | Phụ huynh, trẻ |
| Chính sách: hạn mức, lịch, danh sách chặn, lý do | Áp quy tắc và giải thích cho trẻ (NT4) | Đến khi phụ huynh thay đổi | Phụ huynh, trẻ |
| Nhật ký kiểm toán: ai, lúc nào, địa chỉ IP, giá trị cũ và mới | Minh bạch hai chiều, chống chối bỏ (NT5) | Không tự xóa (chỉ ghi thêm) | Phụ huynh, trẻ |
| Mã ghép đôi | Ghép máy, ghi nhận sự đồng ý | Hết hiệu lực sau 10 phút, bản ghi còn trong database | Phụ huynh tạo mã |
| Mã băm token, khóa ký chính sách | Xác thực thiết bị | Đến khi xóa thủ công | Không ai |

Để hiện lý do khi trang bị chặn mà máy chưa cài tiện ích, agent nghe tại `127.0.0.1` cổng 80 và 443, chỉ đọc tên miền của kết nối rồi đóng ngay, không đọc nội dung.

## 2. Dữ liệu nằm trên máy của trẻ

| Tệp | Nội dung | Ai đọc được |
|---|---|---|
| `data\config.json` | Token, chính sách, số phút đã dùng, sự kiện chờ gửi | SYSTEM, Administrators |
| Mã băm SHA-256 của tệp chương trình bị chặn (trong `data\config.json`) | Nhận ra ứng dụng bị đổi tên | SYSTEM, Administrators |
| `agent.log` | Trạng thái kết nối, ứng dụng bị chặn kèm lý do, cảnh báo | Mọi tài khoản trên máy; đổi tệp khi quá 5 MB, không tự xóa theo ngày |
| `%LOCALAPPDATA%\OGK\tray.log` | Lỗi của biểu tượng khay | Tài khoản đang dùng |

## 3. Quyền xóa

Nút "Xóa toàn bộ dữ liệu của con tôi" xóa sự kiện và yêu cầu trên máy chủ, đồng thời ra lệnh cho agent xóa sự kiện chờ gửi và lịch sử cũ. Số phút đã dùng hôm nay được giữ lại để hạn mức không bị đặt lại. Nhật ký kiểm toán **không** bị xóa, và có thể còn chứa nội dung yêu cầu của trẻ. `agent.log` cũng không bị xóa.

## 4. Bản dành cho em

Chào em! Máy tính này có một chương trình giúp em và ba mẹ cùng quản lý thời gian dùng máy.

**Chương trình ghi lại:**
- Em mở ứng dụng nào và vào trang web nào (chỉ tên chính, ví dụ youtube.com).
- Em dùng máy bao lâu.
- Lúc nào có ứng dụng hoặc trang web bị chặn.
- Những lần em xin thêm giờ hoặc xin mở chặn.

**Chương trình không bao giờ:**
- Đọc tin nhắn, email hay bài vở của em.
- Ghi lại những gì em gõ.
- Chụp màn hình hay bật camera.

**Em có quyền:**
- Xem những gì đã được ghi, ở mục "Góc của em".
- Xem ba mẹ đã đổi quy tắc nào.
- Hỏi ba mẹ vì sao một trang bị chặn, hoặc bấm xin mở.

**Lưu bao lâu:** những gì em dùng và những lần em xin phép được tự xóa sau 90 ngày. Danh sách ba mẹ đã đổi quy tắc thì được giữ lại.

**Ai xem được:** em và ba mẹ (người được ba mẹ đồng ý cho cùng quản lý). Người khác không xem được trên chương trình, trừ người giữ máy chủ về mặt kỹ thuật.

Biểu tượng nhỏ ở góc màn hình cho em biết chương trình đang chạy.
