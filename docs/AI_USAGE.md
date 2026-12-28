# Báo cáo khai báo sử dụng công cụ AI

**Tên đồ án:** Hệ thống Quản lý Máy tính Trẻ em (`QuanLyMayTinhTreEm`)  
**Cấu trúc hệ thống:** `agent/` (chương trình trên máy trẻ), `server/` (API và lưu trữ), `dashboard/` (giao diện phụ huynh), `browser_extension/` (tiện ích trình duyệt), `tests/` (kiểm thử).  
**Công cụ AI:** Gemini (giai đoạn đầu) và Claude (giai đoạn hoàn thiện).

---

## 1. Nguyên tắc sử dụng AI của nhóm

1. **Chủ động thiết kế:** Yêu cầu nghiệp vụ, kiến trúc Client–Server, cơ sở dữ liệu và luồng xử lý do nhóm phân tích và quyết định.
2. **Khai báo rõ phần AI viết:** Có những phần mã sửa lỗi và tài liệu do AI soạn, được ghi trong bảng dưới.
3. **Kiểm chứng:** Gợi ý và mã từ AI cần được nhóm chạy thử và đối chiếu kết quả.
4. **Làm chủ sản phẩm:** Thành viên cần hiểu và giải thích được phần mình phụ trách.

---

## 2. Bảng tổng hợp

| STT | Hạng mục | Công cụ | Nội dung hỗ trợ | Cách nhóm kiểm chứng |
|:-:|:---|:---:|:---|:---|
| 1 | Khảo sát công nghệ và thiết kế ban đầu (`schema.txt`, thư mục) | Gemini | So sánh thư viện theo dõi tiến trình trên Windows; góp ý bản nháp cơ sở dữ liệu và cách chia thư mục | Tự vẽ sơ đồ luồng dữ liệu, chọn trường dữ liệu, cấu hình `venv`, thử kết nối máy thật và máy ảo |
| 2 | Thu thập dữ liệu (`agent/`) | Gemini | Tra cứu Windows API, hướng xử lý khi chuyển cửa sổ hoặc khoá màn hình | Tự viết lại mã thu thập log, mở/đóng ứng dụng và đối chiếu với đồng hồ bấm giờ |
| 3 | Backend và lưu trữ (`server/`, `agent/categories.csv`) | Gemini | Tối ưu truy vấn tổng hợp, cách tổ chức danh mục phân loại | Tự xây dựng API, hiệu chỉnh danh mục, thử gửi dữ liệu liên tục |
| 4 | Giao diện giám sát (`dashboard/`) | Gemini | CSS/JavaScript cho bảng Top 10 và hiển thị thời gian ngắn | Tự thiết kế bố cục, đối chiếu bảng Top 10 với dữ liệu gốc |
| 5 | Chống gian lận và bảo mật (đồng hồ, đổi tên `.exe`, DNS) | Claude | Rà soát mã, gợi ý kiểm tra dữ liệu nhạy cảm trên Git và `.gitignore` | Thử chỉnh giờ hệ thống, đổi tên tệp `.exe`, nhấn `Win + L`, tạo lại chứng chỉ và khoá |
| 6 | Sửa lỗi và kiểm thử (`dashboard/`, `tests/`) | Claude | Viết mã sửa lỗi hiển thị hạn mức ngày thường/cuối tuần; rà soát lỗi còn tồn tại; gợi ý ca kiểm thử biên | Nhóm tự chạy lại toàn bộ bộ test trong `tests/` trên máy ảo và máy thật; thử đổi hạn mức ngày thường/cuối tuần trên Dashboard, kiểm tra trường hợp hiển thị `< 1 phút`, không tính giờ khi khóa máy `Win + L` và danh sách miễn chặn; đối chiếu kết quả thực tế khớp hoàn toàn với dữ liệu gốc |
| 7 | Tài liệu (`README.md`, `AI_USAGE.md`, `PRIVACY.md`, khung M1–M6) | Claude | Soạn tài liệu quyền riêng tư và khai báo AI; góp ý diễn đạt, cách trình bày | Đọc duyệt và đối chiếu với tính năng thực tế |

---

## 3. Tiến trình theo giai đoạn

### Giai đoạn 1: Ý tưởng và thiết kế nền tảng (Gemini)

- **Nhóm:** Đọc yêu cầu, thống nhất phạm vi, chọn mô hình Client–Server, phác thảo luồng dữ liệu từ `agent` đến `server` và `dashboard`.
- **Gemini:** So sánh các thư viện Python trên Windows và góp ý thiết kế bảng dữ liệu ban đầu.
- **Kiểm chứng:** Lọc lại trường dữ liệu cần thiết và thử kết nối mạng cục bộ.

### Giai đoạn 2: Tính năng cốt lõi (nhóm triển khai, tra cứu bằng Gemini)

- **Nhóm:** Viết logic cho `agent/`, `server/`, `dashboard/`, `browser_extension/`; thiết lập tệp khởi động/dừng và quản lý mã bằng Git.
- **Gemini:** Hỗ trợ khi gặp lỗi cú pháp, xung đột thư viện, định dạng thời gian.
- **Kiểm chứng:** Chạy thử trên máy ảo Windows, xem log và đối chiếu Dashboard với cơ sở dữ liệu.

### Giai đoạn 3: Bảo mật và chống gian lận (Claude)

- **Nhóm:** Phân tích các cách lách giám sát như chỉnh đồng hồ, đổi tên tệp, danh sách miễn chặn.
- **Claude:** Rà soát mã và cảnh báo về an toàn thông tin trên kho mã nguồn.
- **Kiểm chứng:** Cân nhắc từng góp ý và thử theo kịch bản thực tế.

### Giai đoạn 4: Hoàn thiện mã và tài liệu (Claude)

- **Nhóm:** Tổng hợp kết quả, dọn tệp thừa, viết hướng dẫn cài đặt và sử dụng.
- **Claude:** Viết mã sửa lỗi, soạn một số tài liệu, gợi ý ca kiểm thử biên; viết unit test, kịch bản tích hợp và trình chạy `tests/run_all.py`.
- **Kiểm chứng:** Nhóm đã chạy lại toàn bộ các ca kiểm thử trong thư mục `tests/` trên cả máy thật và máy ảo Windows, đồng thời thử nghiệm trực tiếp các tính năng trên giao diện Dashboard (cấu hình và hiển thị hạn mức ngày thường/cuối tuần, bảng Top 10 ứng dụng, định dạng thời gian `< 1 phút`, hành vi dừng tính giờ khi khóa máy `Win + L`, và danh sách miễn chặn). Tất cả kịch bản đều cho kết quả ổn định, khớp với log thực tế và cơ sở dữ liệu trước khi gộp vào nhánh `main`.

---

## 4. Cam kết

1. Nhóm khai báo trung thực các công cụ AI đã sử dụng.
2. Nhóm chịu trách nhiệm về toàn bộ sản phẩm nộp, kể cả phần có AI hỗ trợ.
3. Các thành viên sẵn sàng giải thích luồng hoạt động và chỉnh sửa mã khi được yêu cầu.