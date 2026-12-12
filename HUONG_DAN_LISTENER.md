# Hướng dẫn dùng `listener.py` (Listener v0)

`listener.py` nhận **syslog UDP** từ thiết bị Cisco, phân tích, lưu vào **SQLite** và tự **mở sự cố** khi vượt ngưỡng. Chỉ dùng thư viện chuẩn của Python nên chạy được cả khi lab không có Internet. Đây mới là bước đầu của Orchestrator: chưa có Dashboard, chưa có nút duyệt, sự cố chỉ được in ra màn hình và lưu vào cơ sở dữ liệu.

---

## 1. Chuẩn bị (trên Management Server `192.168.40.10`)

Đặt file vào thư mục làm việc, ví dụ `~/orch`:

```bash
mkdir -p ~/orch && cd ~/orch
nano listener.py        # dán nội dung file, Ctrl+O, Enter, Ctrl+X để lưu
```

Nếu dùng terminal của PNET, bạn cũng có thể dán bằng `cat > listener.py <<'PYEOF'` rồi dán nội dung và kết thúc bằng một dòng `PYEOF`. Kiểm tra thụt lề không bị lệch sau khi dán.

**Kiểm tra bản cài** (không cần mạng, không cần thiết bị):

```bash
python3 listener.py --selftest
```

Kết quả đúng là một dòng `SELFTEST OK: 12 su kien, 3 su co`. Nếu báo lỗi `SyntaxError` hoặc `IndentationError` thì file dán bị hỏng, dán lại.

---

## 2. Điều kiện trên thiết bị Cisco

Listener chỉ thấy được những gì thiết bị gửi tới. Trên mỗi thiết bị cần có (bạn đã cấu hình phần lớn):

```
logging host 192.168.40.10
logging trap informational
logging source-interface <Vlan40 | Ethernet0/1 trên Edge | Vlan30 trên DMZ Switch>
service timestamps log datetime msec
login on-failure log
```

- Các ACL cần có từ khóa **`log`** ở dòng `deny` thì mới sinh log (`USERS_IN`, `DMZ_IN`, `QUAR_IN`... đã có).
- **`login on-failure log`** cần cho luật `brute_force`. Thiếu dòng này thì thiết bị không phát `%SEC_LOGIN-4-LOGIN_FAILED`.
- Mức log của ACL là `informational`, nên `logging trap informational` (mặc định) là đủ.

---

## 3. Chạy

### Chạy thử không cần quyền root (cổng 5514)

```bash
python3 listener.py --port 5514
```

Dùng cổng này khi muốn thử bằng tin nhắn giả (mục 4). Thiết bị Cisco gửi tới **cổng 514**, nên muốn nhận log thật phải chạy cổng 514.

### Chạy thật (cổng 514 cần `sudo`)

```bash
cd ~/orch
sudo ~/orch-venv/bin/python listener.py --port 514
```

Dòng đầu phải là `[listener] nghe UDP 0.0.0.0:514, luu vao orchestrator.db`. Mỗi tin nhận được hiện một dòng; khi có sự cố mới sẽ in thêm dòng `>>> SU CO MOI: ...`. Dừng bằng `Ctrl+C`.

Chạy nền để không chiếm terminal:

```bash
sudo -v
sudo nohup ~/orch-venv/bin/python listener.py --port 514 > listener.out 2>&1 &
tail -f listener.out          # xem log; Ctrl+C chỉ dừng tail, không dừng listener
sudo pkill -f listener.py     # dừng listener
```

### Tùy chọn dòng lệnh

| Tùy chọn | Mặc định | Ý nghĩa |
|---|---|---|
| `--port` | 514 | Cổng UDP |
| `--host` | 0.0.0.0 | Địa chỉ lắng nghe |
| `--db` | `orchestrator.db` | File SQLite (tạo trong thư mục đang đứng) |
| `--selftest` | tắt | Chạy bộ kiểm tra rồi thoát |

**Lưu ý:** chạy bằng `sudo` thì file `.db` thuộc về root. Sau này đọc bằng `sudo sqlite3 ...`, hoặc dừng listener rồi `sudo chown $USER orchestrator.db`.

---

## 4. Thử bằng tin nhắn giả

Khi listener đang chạy ở cổng 514 (đổi `514` thành `5514` nếu bạn chạy cổng thử):

```bash
python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i, port in enumerate((22, 23, 80, 443, 3389)):
    m = (f"<189>{i}: *Nov 19 10:00:00: %SEC-6-IPACCESSLOGP: list USERS_IN denied tcp "
         f"192.168.10.17({50000+i}) -> 192.168.40.10({port}), 1 packet")
    s.sendto(m.encode(), ("127.0.0.1", 514))
EOF
```

Phải thấy năm dòng log và một dòng `>>> SU CO MOI: #1 scan_or_lateral high 192.168.10.17`.

---

## 5. Ba luật có sẵn

| Luật | Điều kiện | Mức |
|---|---|---|
| `scan_or_lateral` | Từ **5 luồng (đích, cổng) khác nhau** bị ACL chặn từ cùng một IP nguồn trong 60 giây | high |
| `dmz_initiated` | Máy chủ DMZ (`192.168.30.10`) chạm dòng `deny` của ACL `DMZ_IN` | high |
| `brute_force` | Từ 5 lần `LOGIN_FAILED` từ cùng một nguồn trong 60 giây | medium |

Trong 300 giây, cùng một luật và cùng một nguồn **không mở sự cố trùng**.

**Ngưỡng nằm ở đầu file**, sửa trực tiếp:

| Hằng số | Mặc định | Ý nghĩa |
|---|---|---|
| `SCAN_WINDOW`, `SCAN_FLOWS` | 60 giây, 5 | Cửa sổ và số luồng của luật quét |
| `LOGIN_WINDOW`, `LOGIN_FAILS` | 60 giây, 5 | Cửa sổ và số lần đăng nhập sai |
| `DEDUP_SECONDS` | 300 | Chặn sự cố trùng |
| `DMZ_HOSTS` | `{"192.168.30.10"}` | Máy chủ DMZ được theo dõi |

---

## 6. Thử bằng sự kiện thật

### Luật `scan_or_lateral`

ACL Cisco chỉ ghi log **lần đầu của mỗi luồng** rồi gộp lại sau 5 phút. Vì vậy ping nhiều lần cùng một đích **chỉ sinh một dòng log**. Muốn đủ năm luồng khác nhau, từ một VPC ở VLAN 10 ping **năm đích khác nhau** nằm trong các dải bị chặn:

```
ping 192.168.40.1
ping 192.168.40.10
ping 192.168.50.1
ping 192.168.88.1
ping 192.168.88.10
```

(Không dùng đích ở VLAN 20 vì ICMP tới VLAN 20 đang được phép.) Nếu muốn thử dễ hơn, tạm đổi `SCAN_FLOWS = 3`.

### Luật `dmz_initiated`

Trên Web/Mail Server (`192.168.30.10`) chạy `ping -c 1 192.168.10.11`. Gói bị `DMZ_IN` chặn, Edge gửi log (nguồn `10.0.0.1`), và listener mở sự cố `dmz_initiated`.

### Luật `brute_force`

Từ Management Server chạy `ssh admin@192.168.40.1` và nhập sai mật khẩu năm lần. Cần `login on-failure log` trên thiết bị. Lưu ý luật này hiện **coi cả Management Server là nguồn đáng ngờ**, sẽ cần loại trừ các tài sản được bảo vệ ở bản sau.

---

## 7. Xem dữ liệu

```bash
sudo sqlite3 -header -column orchestrator.db "select id, datetime(ts,'unixepoch','localtime') t, device, acl, action, proto, src, dst, dport from events order by id desc limit 10;"

sudo sqlite3 -header -column orchestrator.db "select id, datetime(created,'unixepoch','localtime') t, rule, src, level, status, details from incidents order by id desc;"
```

Bảng `events` lưu mọi log đã nhận (kèm cột `raw` là nguyên văn); bảng `incidents` lưu sự cố, trạng thái mặc định là `PENDING_APPROVAL`.

---

## 8. Xử lý sự cố

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| `PermissionError` khi bind cổng 514 | Cổng dưới 1024 cần root | Dùng `sudo ~/orch-venv/bin/python ...` hoặc đổi `--port 5514` để thử |
| `Address already in use` | Tiến trình khác giữ cổng 514 (listener cũ, hoặc rsyslog bật nhận UDP) | `sudo ss -ulpn \| grep 514`, rồi dừng tiến trình đó |
| Không thấy tin nào từ thiết bị | `logging host` thiếu hoặc sai; ACL chặn | Trên thiết bị: `show logging`; trên Management: `sudo timeout 60 tcpdump -ni ens3 udp port 514` |
| Có tin nhưng không có sự cố | Chưa đủ ngưỡng, hoặc ACL chỉ log lần đầu mỗi luồng | Xem mục 6; tạm hạ `SCAN_FLOWS` |
| `events` có dòng nhưng cột `src` rỗng | Định dạng log khác mẫu nhận dạng | Xem `select raw from events order by id desc limit 5;` rồi gửi mình dòng `raw` |
| Thời gian sự kiện lệch | Listener dùng **giờ của Management Server** | Chỉnh đồng hồ; về lâu dài dùng `chrony` |

---

## 9. Giới hạn của bản v0

- Chỉ có luật theo ngưỡng; chưa có AI Agent, chưa có Dashboard và nút duyệt.
- Sự cố chỉ ghi vào SQLite, chưa gọi Executor.
- Chưa phân biệt máy đang **cách ly** (máy trong VLAN 88 vẫn sinh `deny` ở `QUAR_IN`, sẽ mở sự cố trùng).
- Chưa loại trừ tài sản được bảo vệ khỏi luật `brute_force`.
- Chưa đọc cảnh báo của Suricata (cần chuyển `eve.json` về Orchestrator, làm sau khi có SPAN cho IDS).

Bước tiếp theo trong lộ trình: Dashboard Flask hiển thị sự cố, có nút Approve/Reject, nối với `executor.py`.
