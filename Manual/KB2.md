# KB2 — Phát hiện truy cập qua Squid Proxy

## 1. Mục tiêu

Tạo 30 yêu cầu từ 192.168.2.50 tới Squid tại 192.168.2.110:3128. Kiểm tra tài khoản Proxy, IP nguồn, phương thức GET hoặc CONNECT và cảnh báo. Mỗi ca chỉ truy cập Proxy. Số sự kiện email và tương quan kỳ vọng đều bằng 0.

GET cho phép đối chiếu URL đầy đủ. CONNECT chỉ cung cấp hostname và cổng. U04 và U26 cùng hostname nhưng khác đường dẫn nên có thể cùng khớp blacklist hostname.

## 2. Hướng dẫn

### Bước 1: Kiểm tra mạng và thời gian

**Windows — VMware Workstation.** Mở ba VM đã triển khai v3.3. Trong Virtual Network Editor, kiểm tra VMnet8 là Host-only, subnet 192.168.2.0/24, adapter host 192.168.2.1. Tắt chia sẻ Internet trên VMnet8. Mỗi VM chỉ kết nối một adapter lab. Giữ Host-only sau lượt chạy.

**VM1, VM2 và VM3 — chạy riêng trên từng máy bằng Bash.** Nếu dùng Zsh trên Kali, nhập `bash` trước. Giữ các terminal mở để dùng lại biến.

```bash
hostname
date -u
ip -br addr
ip -4 route show table all default
ip -6 route show table all default
df -h /
free -h
```

Kiểm tra đồng hồ cùng giờ UTC, đủ dung lượng và đúng IP. Kali có .10 và .50, Ubuntu Service có .110, Ubuntu AD có .100. Hai lệnh kiểm tra default route phải trả về rỗng. Nếu gateway cũ 192.168.2.2 xuất hiện sau khi khởi động lại, chạy trên **VM bị ảnh hưởng** sau khi xác nhận đúng gateway đó.

```bash
ip -4 route show > "$HOME/routes-before-$(date +%Y%m%d-%H%M%S).txt"
sudo ip -4 route del default via 192.168.2.2
ip -4 route show table all default
ip -6 route show table all default
```

Dừng nếu còn tuyến mặc định, thiếu IP hoặc có kết nối ngoài lab. Tránh mở URL mẫu trong trình duyệt.

### Bước 2: Xác nhận VM2 tự giám sát

**VM2 — Ubuntu Service** sau khi triển khai theo README.

```bash
cd ~/v33/vm2-service
sudo python3 check_users.py
systemctl is-active postfix dovecot squid sink mail-proxy wazuh-agent
sudo journalctl -u mail-proxy -n 8 --no-pager
sudo ss -lntp | grep -E ':(25|3128|38080) '
sudo grep -E '^(cache_peer |never_direct |http_port )' /etc/squid/squid.conf
sudo grep '^status=' /var/ossec/var/run/wazuh-agentd.state
sudo postqueue -p
```

Cần Monitoring, Agent connected, hai tài khoản OK, hàng đợi trống và act.vn chuyển phát nội bộ. Kiểm tra Squid .110:3128, parent 127.0.0.1:38080 và never_direct allow all. Trong terminal riêng của VM2 theo dõi bằng lệnh sau.

```bash
sudo tcpdump -nni any 'tcp port 25 or tcp port 3128 or tcp port 38080 or port 53'
```

### Bước 3: Kiểm tra VM3 và chuẩn bị VM1

**VM3 — Ubuntu AD** xác nhận Agent 001 Active, đủ dịch vụ và cấu hình hợp lệ.

```bash
systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
sudo /var/ossec/bin/wazuh-analysisd -t
sudo filebeat test output
```

**VM1 — Kali** mở Bash và giữ cửa sổ trong suốt lượt chạy.

```bash
cd ~/v33/vm1-kali
python3 -m py_compile run.py
ip -br -4 addr
```

Kiểm tra hai pilot theo Manual/KB3.md trước lượt đánh giá đầy đủ.
### Bước 4: Thực hiện trên VM1

Chờ 610 giây sau sự kiện cuối của lượt trước để tách cửa sổ. Ghi thời gian và bắt đầu quay màn hình. Chạy lệnh dưới đây. Kali in đường dẫn nhật ký trong results/ và mã từng ca.

```bash
date -Is
python3 run.py --live --scenario KB2
echo $?
date -Is
```

Yêu cầu mã thoát 0. Kiểm tra 30 proxy allowed từ .50, 0 email và 0 correlation. Mô phỏng dự kiến 3 lần 100110, 4 lần 100111 và 14 lần 100112.

### Bước 5: Kiểm tra cảnh báo

**VM2** kiểm tra thời gian, địa chỉ nguồn và chuyển phát nội bộ.

```bash
sudo postqueue -p
sudo tail -n 10 /var/log/squid/access.log | awk '{print $1,$3,$4,$6,$8,$9}'
sudo tail -n 1 /var/log/mail-proxy.json | python3 -c 'import json,sys; e=json.load(sys.stdin); print(e["event_id"],e["event_type"],e["user_id"],e.get("url_hostname"))'
```

**Windows — Edge** mở Wazuh Threat Hunting → Events. Đặt khoảng giờ chính xác của lượt chạy, lọc agent.id:"001" AND rule.groups:"mail_proxy_phishing". Chụp tổng số hits, rule.id, data.event_id, data.user_id, data.url_hostname, data.event_type và các ID liên kết khi có. Nếu 407 kiểm tra tài khoản tại Kali, 503 kiểm tra Sink và parent. Dừng nếu phát sinh kết nối ngoài lab.

### Bước 6: Đối chiếu ngoại tuyến trên VM3

**VM1** chép qua USB riêng các tệp JSONL của lượt chính vào thư mục trống actions trên VM3. **VM2** chờ log ổn định rồi trích sự kiện từ thời điểm bắt đầu lượt chính đến sau khi kết thúc. Đặt mốc UTC+7 theo thực tế và dùng tên tệp mới.

```bash
read -r -p 'Bat dau ISO 8601 gom mui gio: ' start
read -r -p 'Ket thuc ISO 8601 gom mui gio: ' stop
umask 077
sudo python3 - "$start" "$stop" <<'PY' > detector-KB2.jsonl
import datetime,json,sys
dt=datetime.datetime.fromisoformat
a,b=map(dt,sys.argv[1:])
with open('/var/log/mail-proxy.json') as log:
    for line in log:
        if a<=dt(json.loads(line)['event_time'])<=b:
            print(line,end='')
PY
```

**VM3** tạo thư mục mới bằng các lệnh đầu, dùng USB chép tệp VM2 vào RUN và các tệp Kali vào RUN/actions. Kiểm tra danh sách chỉ gồm lượt chính. Chạy phần tiếp theo trong cùng terminal sau khi chép.

```bash
cd ~/v33/vm3-wazuh
RUN=$(mktemp -d "$PWD/KB2-XXXXXX")
mkdir "$RUN/actions"
echo "$RUN"
```

```bash
cd "$RUN" || exit 1
ls actions
cat actions/*.jsonl > actions.jsonl
wc -l actions.jsonl
sudo python3 ../verify.py actions.jsonl check.csv /var/ossec/logs/alerts/alerts.json detector-KB2.jsonl
sudo chown "$(id -u):$(id -g)" check.csv
awk -F, 'NR>1 && $8!="ok" {print $2,$8}' check.csv
python3 ../evaluate.py check.csv > metrics.csv
```

Yêu cầu 30 mã ca khác nhau và tất cả verification bằng ok. Nếu review, kiểm tra đồng hồ, log xoay vòng, ca thiếu hoặc ghép chéo rồi dùng tên CSV mới khi đối chiếu lại. Chỉ tính điểm với dữ liệu đủ ca. Chép RUN qua USB vào thư mục mới dưới AnhTN/KB2 trên Windows, kèm video, ảnh, ghi chú thời gian và kết quả thực đo. Giữ VMnet8 Host-only.
