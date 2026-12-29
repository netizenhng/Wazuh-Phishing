# Dữ liệu thực nghiệm

> Các tệp mẫu và danh sách chặn có tên miền và URL thực. Không mở URL hoặc gửi yêu cầu đến các đích này.

- `samples.csv` gồm 26 URL chọn từ bộ dữ liệu gốc và 4 URL tổng hợp. Cột `record` đánh số bản ghi gốc từ 1, bỏ qua tiêu đề.
- `scenarios.csv` mô tả 98 ca. Dùng nhãn hành vi để đánh giá chuỗi sự kiện và giữ riêng các ca kiểm tra chức năng.
- `users.csv` ánh xạ người dùng lab, địa chỉ email và tài khoản proxy. Mật khẩu được lưu riêng trên VM1.

## Tái tạo dữ liệu khi cần

Các CSV dẫn xuất đã có sẵn. Để tạo lại, lấy tệp `dataset_phishing.csv` từ [Mendeley Data v3 của Hannousse và Yahiouche](https://data.mendeley.com/datasets/c2gw7fy2j4/3) theo [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Dự án chọn mẫu, quy đổi nhãn, bổ sung mẫu tổng hợp và tạo kịch bản.

Trên Linux có Python 3.10+ và libpsl.so.5, đặt tệp gốc tại `data/dataset_phishing.csv`. Giữ nguyên nội dung và ký tự xuống dòng. Script kiểm tra SHA-256 sau trước khi xử lý.

```text
21093e2902e5441c86a6daf95e86e7c332046e477fdf109a579d7bd81e586d6c
```

Từ thư mục gốc của một bản sao làm việc, chạy

```bash
python3 data/prepare.py
```

Script ghi lại mẫu, kịch bản, hai danh sách chặn trên VM2 và đồng bộ các CSV cần thiết sang thư mục VM1 và VM2. Sao lưu thay đổi cục bộ trước khi chạy.
