# Trạng thái SPAN / Suricata / Open vSwitch

**Cập nhật:** 23/11/2026  
**Phạm vi:** Thay SPAN trên Core IOL bằng một node Ubuntu chạy Open vSwitch (OVS), dùng IDS Suricata hiện có.

> Quy ước: **ĐÃ XÁC NHẬN** = có ảnh hoặc lệnh của người dùng; **ĐANG LÀM** = cấu hình đã bắt đầu nhưng chưa xác minh hoàn tất; **CHƯA XÁC NHẬN** = chưa có bằng chứng cuối cùng.

## Tóm tắt

- **Suricata đang chạy** trên IDS; cấu hình `af-packet` đổi sang `ens5`, cấu hình đã qua `suricata -T`, dịch vụ ở trạng thái `active (running)`.
- **SPAN trên Core IOL chưa mirror được ICMP một cách đáng tin cậy.** `tcpdump` trên IDS từng thấy ARP, OSPF và syslog, nhưng không thấy ICMP dù người dùng tạo ping từ VPC6. Cổng SPAN `Et1/1` có output error/collision counter rất cao.
- **Đã cài OVS trên node Ubuntu mới** (`openvswitch-switch` active, OVS 2.17.12), nhưng **chưa tạo OVS bridge/mirror**.
- Node Ubuntu mới hiện có `ens3` quản trị `192.168.40.20/24`; `ens4` và `ens5` chưa có carrier. Kế hoạch hiện tại cần thêm card mạng thứ tư để có ba cổng dữ liệu và một cổng quản trị.
- Alert ICMP thử nghiệm chưa xuất hiện trong EVE. Chưa đánh dấu detection end-to-end là hoàn tất.

## 1. ĐÃ XÁC NHẬN

### Core IOL và SPAN cũ

- Core là Cisco IOL L2 IOS 15.2 (`I86BI_LINUXL2-ADVENTERPRISEK9-M`). CLI nhận lệnh `monitor session`, `source` và `destination`.
- `show monitor session 1` đã từng xác nhận source VLAN 10, destination `Et1/1`; sau đó thử source interface `Et0/3 rx`, destination `Et1/1` để cô lập traffic nhánh Dist13.
- `show interfaces trunk` xác nhận VLAN 10 active và forwarding trên các trunk `Et0/2` và `Et0/3`.
- `Et1/1` hiện lên `up, line protocol is down (monitoring)` khi được dùng làm destination SPAN.
- IDS `tcpdump` trên `ens5` đã thấy ARP từ VPC6 `192.168.10.16`, OSPF và syslog. Các lần bắt gói không thấy ICMP; người dùng cho biết đã ping nhiều lần khi capture chạy.
- `Et1/1` từng hiển thị khoảng 9.4 triệu output packets cùng khoảng 6.3 triệu output errors/collisions. Chưa xác định bộ đếm là hành vi ảo của IOL hay dấu hiệu mirror bị lỗi.
- Ping VPC6 tới `192.168.10.1` và `8.8.8.8` đã thành công ở các phép thử riêng; điều đó xác nhận forwarding mạng bình thường, không xác nhận đường SPAN.

### IDS / Suricata

- IDS Linux dùng IP quản trị `192.168.40.11/24` trên `br0`.
- Card mirror dự kiến là `ens5`; IDS đang giữ `ens3`/`ens4` cho quản trị/bridge theo cấu hình trước đó.
- `/etc/suricata/suricata.yaml` có `HOME_NET` bao phủ `[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]`.
- EVE JSON đang bật, tên file `eve.json`.
- Khối `af-packet` đã đổi từ `eth0` sang `ens5`; không sửa khối `netmap` (`interface: eth2`).
- `sudo suricata -T -c /etc/suricata/suricata.yaml` báo cấu hình nạp thành công; `suricata.service` là `active (running)`, log báo AF_PACKET capture threads chạy và khoảng 53.391 signature được nạp.
- `kernel_packets` trong EVE đã tăng khi có traffic chung. Chỉ số này chưa chứng minh ICMP của VPC6 đến IDS.
- File luật thử `/etc/suricata/rules/local-test.rules` đã được tạo:

  ```text
  alert icmp any any -> $HOME_NET any (msg:"LOCAL TEST ICMP Echo Request"; itype:8; sid:1000001; rev:1;)
  ```

- `rule-files` trong YAML liệt kê `suricata.rules` và `local-test.rules`; `suricata -T` qua được. Chưa thấy alert `LOCAL TEST ICMP Echo Request` trong `eve.json`.

### Node Ubuntu / OVS mới

- Node mới có hostname `mirrorserver`.
- `ens3` đã được gán IP tĩnh `192.168.40.20/24`; `ip route` đã từng hiển thị `default via 192.168.40.1 dev ens3`.
- `ens3` được báo `UP, LOWER_UP`; `ens4` và `ens5` báo `DOWN` khi chụp trạng thái mới nhất.
- Open vSwitch đã được cài: `ovs-vsctl show` báo OVS 2.17.12; `systemctl is-active openvswitch-switch` trả `active`.
- `ovs-vsctl show` chỉ xác nhận service/phiên bản; chưa có bằng chứng bridge hoặc mirror port đã được tạo.

### ACL quản trị tạm thời

Trên Core, `MGMT_IN` ban đầu chặn DNS của `192.168.40.20`. Các permit tạm sau đã được thêm trước dòng deny số 60:

```text
11 permit udp host 192.168.40.20 host 8.8.8.8 eq domain
12 permit udp host 192.168.40.20 host 1.1.1.1 eq domain
13 permit tcp host 192.168.40.20 host 8.8.8.8 eq domain
14 permit tcp host 192.168.40.20 host 1.1.1.1 eq domain
15 permit tcp host 192.168.40.20 any eq www
16 permit tcp host 192.168.40.20 any eq 443
```

Các permit này cấp DNS tới hai resolver và HTTP/HTTPS cho đúng node `.40.20`; dự kiến gỡ sau khi cài gói cần thiết nếu node không cần Internet lâu dài. Chưa thấy bằng chứng counter các dòng này tăng.

## 2. ĐANG LÀM / CHƯA XÁC NHẬN

### Mạng quản trị của node OVS

- Netplan đã từng áp dụng IP `192.168.40.20/24` và default route qua `192.168.40.1`.
- Một lần thử ping báo `Destination Host Unreachable`; lần sau báo `Network is unreachable`. Chưa có lần ping gateway thành công được gửi lại sau khi xác nhận OVS service.
- Vì vậy IP/route đã được cấu hình nhưng đường quản trị VLAN 40 chưa được xác nhận hoạt động ổn định.
- Các lệnh cần lấy trước bước bridge:

  ```bash
  ip -br link
  ip -br addr
  ip route
  sudo ovs-vsctl show
  sudo systemctl is-active openvswitch-switch
  ping -c 3 192.168.40.1
  ```

### Topology OVS dự kiến

Node cần **4 card Ethernet tổng cộng**:

| Card | Vai trò | IP |
|---|---|---|
| Quản trị (hiện là `ens3`, xác nhận lại sau khi thêm card) | Kết nối VLAN 40 | `192.168.40.20/24`, gateway `192.168.40.1` |
| Data 1 | Core `Et0/3` phía Dist13 | Không đặt IP |
| Data 2 | Dist13 uplink `Et0/0` | Không đặt IP |
| Mirror destination | IDS `ens5` | Không đặt IP |

Tên interface Linux sau khi thêm card phải xác nhận lại; không mặc định cổng mirror là `ens6` nếu chưa kiểm tra. 

Việc chèn OVS vào nhánh cần đưa traffic đi qua nó:

```text
Core Et0/3 ── OVS data 1
OVS data 2 ── Dist13 Et0/0
OVS mirror port ── IDS ens5
```

- Phải bỏ dây trực tiếp Core `Et0/3` ↔ Dist13 `Et0/0` khi chuyển traffic qua OVS, nếu không có thể tạo vòng lặp L2.
- IDS quản trị tiếp tục giữ link VLAN 40 riêng.
- Cáp Core `Et1/1` → IDS `ens5` và SPAN session cũ phải được dọn tại thời điểm chuyển mirror sang OVS; một NIC IDS không được nối đồng thời tới hai nguồn.
- Chưa cấu hình OVS bridge để tránh đưa nhầm `ens3` quản trị vào bridge dữ liệu hoặc làm rớt kết nối quản trị.

## 3. Bước tiếp theo

1. Kiểm tra lại `ip -br link`, `ip -br addr`, `ip route`, rồi ping `192.168.40.1` từ `mirrorserver`. Nếu chưa ping được, xác minh cổng Core của `ens3` thực sự access VLAN 40 và ACL counters.
2. Tắt node trong PNETLab, tăng Ethernet lên **4**, rồi nối data ports theo sơ đồ dự kiến. Xác nhận mỗi data port có carrier (`LOWER_UP`) và map đúng cáp bằng MAC/interface.
3. Trước khi gỡ link Core–Dist13 trực tiếp, chuẩn bị bridge OVS và kiểm tra cấu hình trên console; sau đó chuyển dây vào OVS và kiểm tra VLAN 10/40/88 còn đi xuyên qua.
4. Cấu hình mirror của OVS ra cổng riêng nối IDS `ens5`; kiểm tra bằng `tcpdump` thấy ICMP Echo Request/Reply từ VPC6 khi đang ping.
5. Khi tcpdump thấy ICMP, theo dõi `eve.json` và xác nhận test signature `LOCAL TEST ICMP Echo Request` xuất hiện.
6. Gỡ test rule sau khi xác nhận; gỡ ACL permit tạm sequence 11–16 khi không còn cần Internet.
7. Chỉ `write memory` trên Core cho cấu hình cuối sau khi kiểm chứng đường mạng và mirror.

## 4. Lưu ý cho người tiếp tục

- Ubuntu **archive mirror** trong installer là kho tải gói; không liên quan đến SPAN traffic. Bỏ qua mục đó không làm SPAN hỏng.
- Thông báo `fd0`/`blk_update_request` trong PNET từng được ghi nhận là nhiễu vô hại; cảnh báo `ovsdb-server not running` trước khi cài/chạy OVS không xác nhận mirror đang hoạt động.
- `MGMT_IN` chỉ tác động lưu lượng quản trị đi vào Core; nó không giải thích vì sao tcpdump trên IDS không thấy ICMP được mirror.
- Nếu tiếp tục thấy ARP/syslog nhưng không có ICMP sau khi OVS mirror đã cấu hình, xác minh gói đi qua đúng bridge data ports, rồi kiểm tra lại output port và mirror selection trong `ovs-vsctl show`.
- Người dùng đã nói Listener và Executor chạy được; điều đó chưa được kiểm tra lại trong lần xử lý SPAN này.
