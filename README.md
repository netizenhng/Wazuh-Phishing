# Wazuh Phishing v3.3

Dự án kiểm tra khả năng phát hiện hành vi truy cập liên kết đáng ngờ sau khi nhận email. Hệ thống ghép sự kiện Maildir và Squid theo người dùng rồi chuyển kết quả cho Wazuh.

> **An toàn lab** — Dữ liệu có URL phishing thực. Không mở liên kết mẫu. Chỉ chạy thử nghiệm có lưu lượng trong mạng cô lập, với tài khoản thử nghiệm.

## Chạy mô phỏng

Trên máy Linux có toàn bộ dự án, dùng Bash, Python 3.10 trở lên và libpsl.so.5 (gói libpsl5 trên Ubuntu). Từ thư mục gốc chạy

```bash
bash simulate.sh
```

Script chạy [kiểm thử](tests.py), mô phỏng 98 ca với SQLite trong bộ nhớ riêng cho từng ca, đối chiếu và tính chỉ số. Không cần ba VM, mật khẩu hoặc bộ CSV gốc. Đường dẫn in cuối cùng là thư mục `results/run-*` chứa `events.jsonl`, `progress.txt`, `check.csv` và `metrics.csv`.

## Luồng xử lý

| Máy | Địa chỉ trong lab | Vai trò |
|---|---|---|
| [VM1 Kali](vm1-kali/) | 192.168.2.10 và .50 | Tạo thư SMTP và yêu cầu proxy |
| [VM2 Ubuntu](vm2-service/) | 192.168.2.110 | Giám sát Maildir và Squid, lưu trạng thái SQLite, chuyển JSON qua Wazuh Agent |
| [VM3 Wazuh](vm3-wazuh/) | 192.168.2.100 | Áp dụng [9 luật](vm3-wazuh/mail_proxy_rules.xml), đối chiếu và đánh giá |

VM2 kiểm tra danh sách chặn trước, sau đó xét H01 (địa chỉ IP), H02 (ít nhất hai dấu gạch ngang), H03 (dịch vụ rút gọn) và H04 (ít nhất ba cấp tên miền phụ theo libpsl).

Một [sự kiện tương quan](docs/correlation.json) yêu cầu [email](docs/email.json) đáng ngờ và [truy cập proxy](docs/proxy.json) được phép của cùng `user_id`. Truy cập phải diễn ra sau email và cách tối đa 600 giây. GET so khớp mã băm URL đã chuẩn hóa. CONNECT chỉ so khớp tên máy và cổng nên không phân biệt đường dẫn trên cùng máy chủ.

## Thực nghiệm trên ba VM

Phần này dành cho người đã có lab Wazuh. Các script triển khai thành phần của dự án trên dịch vụ có sẵn. Nếu chỉ muốn kiểm tra kết quả từ bản tải về, dùng phần mô phỏng ở trên.

### Chuẩn bị

Sao lưu cấu hình và chép thư mục tương ứng vào `~/v33/` trên mỗi máy. Dùng đúng địa chỉ trong bảng vì VM1 kiểm tra địa chỉ dịch vụ, cổng và miền thư. Chuẩn bị các gói cần thiết trước khi cô lập mạng.

- **VM3** — Wazuh Manager 4.14.x đang chạy. Cần Indexer và Dashboard nếu muốn xem cảnh báo trên giao diện.
- **VM2** — Ubuntu với Python 3.10+, libpsl5, Postfix, Squid, apache2-utils và Wazuh Agent đã đăng ký với VM3. Cấu hình Postfix nhận thư nội bộ trên cổng 25 cho `victim1@act.vn` và `test@act.vn`. Mỗi hộp thư cần có `new`, `cur`, `tmp` dưới `/var/vmail/act.vn/<tên người dùng>/`. Tạo hai tài khoản Squid tương ứng bằng htpasswd trong `/etc/squid/passwords`, cho phép dịch vụ proxy đọc tệp. Kiểm tra ánh xạ trong [users.csv](vm2-service/users.csv).
- **VM1** — Kali với Bash, Python 3.10+ và cả hai IP nguồn trong bảng.

Trước khi phát lưu lượng, đặt VMnet8 ở chế độ Host-only, mỗi VM chỉ có một adapter. Tắt ICS và chuyển tiếp mạng. Giữ Sink và `never_direct`. Đồng bộ giờ UTC. Trên từng VM, kiểm tra cả `ip -4 route show table all default` và `ip -6 route show table all default`. Dừng nếu có tuyến mặc định. Kiểm tra lại sau khi khởi động lại.

### Triển khai lần đầu

**VM3** — Nếu chưa có bộ luật, chạy lệnh dưới đây. Nếu đã có `/var/ossec/etc/rules/mail_proxy_rules32.xml`, so sánh với bản trong dự án trước khi thay đổi để tránh trùng ID.

```bash
cd ~/v33/vm3-wazuh
sudo bash install.sh
```

**VM2** — Thêm [khối localfile](vm2-service/ossec-agent.xml) đúng một lần bên trong `ossec_config` của `/var/ossec/etc/ossec.conf`. Khởi động lại Agent và xác nhận trạng thái Active trên VM3. Chỉ cài khi cả hai tài khoản đều báo OK. Script sẽ thay cấu hình Squid và cài các dịch vụ systemd.

```bash
cd ~/v33/vm2-service
sudo systemctl restart wazuh-agent
sudo python3 check_users.py && sudo bash install.sh
```

**VM1** — Chỉ lưu mật khẩu trên máy này. Tạo tệp từ mẫu nếu chưa có, giữ dòng tiêu đề và nhập hai dòng cho `victim1` và `test` với mật khẩu Squid tương ứng. Không đưa tệp vào Git hoặc bản nén.

```bash
cd ~/v33/vm1-kali
test -e credentials.csv || install -m 600 credentials.csv.example credentials.csv
chmod 600 credentials.csv
nano credentials.csv
```

### Chạy kịch bản

Chờ VM2 báo `Monitoring`. Chạy thử KB3A-28 và KB3A-30 theo [KB3](Manual/KB3.md) trước khi chạy đầy đủ. Mỗi lần chỉ chạy một lượt và tuân thủ thời gian chờ trong [KB1 — email](Manual/KB1.md), [KB2 — proxy](Manual/KB2.md) và [KB3 — tương quan](Manual/KB3.md).

Lần đầu, detector bỏ qua thư cũ và bắt đầu ở cuối nhật ký Squid. Các lần sau, detector đọc tiếp từ SQLite. Khi dịch vụ gián đoạn, kiểm tra log đã xoay vòng và các `event_id` trùng. Rà soát các ca có trạng thái `review` trước khi tính điểm.


