# KB3 — Tương quan email và truy cập Proxy

## 1. Mục tiêu

Kiểm tra 30 ca KB3A gửi thư rồi truy cập và 8 ca KB3-B kiểm tra điều kiện đặc biệt. VM2 ghép email đáng ngờ với lượt truy cập được phép của cùng user_id khi 0 < Δt ≤ 600 giây. HTTP dùng URL chuẩn hóa, HTTPS CONNECT dùng hostname và cổng. Mỗi ca có trạng thái SQLite riêng.

SMTP dùng 192.168.2.10 tới cổng 25. Proxy dùng 192.168.2.50 tới cổng 3128. Cả hai kết nối đều đến VM2 tại 192.168.2.110.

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

Trước bộ đầy đủ, chạy từng pilot trên VM1 sau khi đã cô lập. Lưu hai nhật ký pilot riêng. Xác nhận .50 tới Squid, parent loopback, trạng thái 200 và cảnh báo 100101, 100112 cùng 100122 cho GET hoặc 100123 cho CONNECT trên VM3.

```bash
python3 run.py --live --scenario KB3A-28
python3 run.py --live --scenario KB3A-30
```

### Bước 4: Thực hiện trên VM1

Chờ 610 giây sau sự kiện cuối của lượt trước để tách cửa sổ. Ghi thời gian và bắt đầu quay màn hình. Chạy lệnh dưới đây. Kali in đường dẫn nhật ký trong results/ và mã từng ca.

```bash
date -Is
python3 run.py --live --scenario KB3A --last 25
echo $?
date -Is
```

Yêu cầu mã thoát 0. Chờ trên 600 giây tính từ email cuối của nhóm vừa chạy. U04 và U26 cùng host, cổng và user. Sau đó chạy trên VM1

```bash
python3 run.py --live --scenario KB3A --first 26
```

Để tách các ca đặc biệt, chờ 610 giây từ sự kiện cuối trước mỗi lệnh dưới đây. Nhập từng lệnh riêng trên VM1. Duy trì detector suốt thời gian chờ.

```bash
python3 run.py --live --scenario KB3-B01
python3 run.py --live --scenario KB3-B02
python3 run.py --live --scenario KB3-B03
python3 run.py --live --scenario KB3-B04
python3 run.py --live --scenario KB3-B05
python3 run.py --live --scenario KB3-B06
python3 run.py --live --scenario KB3-B07
python3 run.py --live --scenario KB3-B08
```

B01 chỉ email, B02 chỉ Proxy, B03 khác người, B04 khác host, B05 truy cập trước email. B06 và B07 tự chờ 590 và 610 giây bên trong ca, tương ứng kỳ vọng có và không có tương quan. B08 kiểm tra CONNECT cùng hostname khác đường dẫn, có thể ghép nhầm. Mốc mô phỏng 37 email, 37 proxy, 22 tương quan. Đối chiếu thực tế theo từng ID và thời gian.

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
sudo python3 - "$start" "$stop" <<'PY' > detector-KB3.jsonl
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
RUN=$(mktemp -d "$PWD/KB3-XXXXXX")
mkdir "$RUN/actions"
echo "$RUN"
```

```bash
cd "$RUN" || exit 1
ls actions
cat actions/*.jsonl > actions.jsonl
wc -l actions.jsonl
sudo python3 ../verify.py actions.jsonl check.csv /var/ossec/logs/alerts/alerts.json detector-KB3.jsonl
sudo chown "$(id -u):$(id -g)" check.csv
awk -F, 'NR>1 && $8!="ok" {print $2,$8}' check.csv
python3 ../evaluate.py check.csv > metrics.csv
```

Yêu cầu 38 mã ca khác nhau và tất cả verification bằng ok. Nếu review, kiểm tra đồng hồ, log xoay vòng, ca thiếu hoặc ghép chéo rồi dùng tên CSV mới khi đối chiếu lại. Chỉ tính điểm với dữ liệu đủ ca. Chép RUN qua USB vào thư mục mới dưới AnhTN/KB3 trên Windows, kèm video, ảnh, ghi chú thời gian và kết quả thực đo. Giữ VMnet8 Host-only.
