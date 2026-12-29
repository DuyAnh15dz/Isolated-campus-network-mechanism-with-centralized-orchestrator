# Hướng dẫn SPAN và Suricata trong PNET

Tài liệu này ghi lại quy trình cấu hình, kiểm tra SPAN và cấu hình Suricata cho lab Isolation Defense Network. Các bước dưới đây phản ánh topology và những lệnh đã chạy trong lab; phần cuối ghi rõ điểm nào đã xác nhận và điểm nào vẫn cần khắc phục.

## 1. Mục tiêu và luồng gói tin

SPAN sao chép các frame từ cổng hoặc VLAN được giám sát sang một cổng đích. IDS nhận bản sao đó để Suricata phân tích. Cổng SPAN đích không được dùng như cổng mạng quản trị.

```text
VPC / VLAN được giám sát
          |
       Access/Dist
          |
        Core IOL ----- cổng SPAN destination ----- ens5 (IDS / Suricata)
          |
          +---- ens4 (IDS management, qua VLAN 40)

Management Server ---------------- ens3 (IDS management/bridge)
```

### Kết nối vật lý dự kiến

| PNET interface IDS | Linux interface dự kiến | Kết nối | Mục đích |
|---|---|---|---|
| e0 | ens3 | Management Server | Mạng quản trị/bridge theo cấu hình hiện tại |
| e1 | ens4 | Core `Ethernet1/2` (access VLAN 40) | Quản trị IDS |
| e2 | ens5 | Core `Ethernet1/1` (SPAN destination) | Nhận bản sao traffic, không gán IPv4 |

Tên interface Linux phải xác nhận bằng `ip -br link`; không suy ra chỉ từ thứ tự cổng nếu lab đã thay đổi dây. Core `Ethernet1/1` được dùng làm SPAN destination; `Ethernet1/2` là cổng IDS quản trị VLAN 40. Giữ nguyên đường quản trị khi thêm dây SPAN.

> Lưu ý: PNET có thể yêu cầu dừng node trước khi đổi dây. Sau khi nối dây, kiểm tra `ens5` có `LOWER_UP`/`UP` và không phải thành viên của `br0`.

## 2. Kiểm tra trước khi cấu hình

### Trên IDS (Ubuntu)

```bash
ip -br link
ip -br addr
bridge link
```

Mong đợi `br0` giữ IP quản trị `192.168.40.11/24`; `ens5` là card bắt gói riêng, không cần IP. Có thể xuất hiện IPv6 link-local trên `ens5`, điều đó bình thường.

Nếu interface DOWN sau khi nối dây:

```bash
sudo ip link set ens5 up
ip -br link show ens5
```

Nếu chưa có `LOWER_UP`, xác minh đầu dây trong PNET và trạng thái Core/IDS.

### Trên Core IOL

Xác nhận IOS và cổng:

```text
enable
show version
show ip interface brief
show interfaces status
show interfaces trunk
```

Trong lab, Core dùng Cisco IOL L2 IOS 15.2. `monitor session ?` trả về dải session `1–66`; trợ giúp `monitor session 1 ?` có `source` và `destination`.

Topology Core đã thấy:

- `Et0/0` → Edge (routed)
- `Et0/1` → Dist15
- `Et0/2` → Dist14
- `Et0/3` → Dist13
- `Et1/0` → Quarantine Switch
- `Et1/1` → SPAN destination
- `Et1/2` → IDS management, VLAN 40

Luôn kiểm tra lại `show interfaces status` và PNET trước khi thay đổi cổng.

## 3. Cấu hình SPAN trên Core

### Phiên bản theo source VLAN (đang dùng để thử VLAN 10)

Phiên đầu tiên đã thử source-interface `Et0/0–3,Et1/0`; sau đó đổi sang source VLAN 10 để cô lập kiểm tra traffic VLAN USERS. Không thể dùng source interface và source VLAN cùng lúc trong một SPAN session. Xóa session cũ trước khi đổi loại nguồn.

```text
configure terminal
no monitor session 1
monitor session 1 source vlan 10 both
monitor session 1 destination interface Ethernet1/1
end
show monitor session 1
```

Kết quả xác nhận hiện tại:

```text
Type                 : Local Session
Source VLANs         : 10 (Both)
Destination Ports    : Et1/1
Encapsulation        : Native
```

Kiểm tra thêm:

```text
show interfaces trunk
show interfaces Ethernet1/1
```

VLAN 10 phải active/forwarding trên trunk liên quan. `Ethernet1/1 is up, line protocol is down (monitoring)` là trạng thái thường thấy ở cổng SPAN destination; cổng này không dùng để chuyển traffic người dùng.

Sau khi phiên SPAN đúng và kiểm tra ổn định, lưu cấu hình:

```text
write memory
```

### Chọn nhiều VLAN sau khi VLAN 10 đã kiểm tra được

Có thể thêm các VLAN cần giám sát vào cùng loại nguồn VLAN nếu IOS hỗ trợ. Kiểm tra cú pháp trước:

```text
configure terminal
monitor session 1 source vlan ?
```

Chỉ dùng source VLAN trong session này; không thêm `source interface` vào cùng session. Core có thể thấy các VLAN được cấu hình/đi qua Core, nhưng không đảm bảo thấy mọi traffic DMZ vì DMZ switch nối với Edge, không nối trực tiếp vào Core.

### Giới hạn quan sát

- Core SPAN không thấy traffic switched nội bộ trong cùng Access switch nếu traffic không đi qua Core.
- DMZ nằm sau Edge; cần thiết kế capture riêng trên DMZ Switch/thiết bị phù hợp nếu phải giám sát DMZ.
- Cổng SPAN có thể nhận bản sao ở tốc độ cao; kiểm tra counter nếu thấy drop.

## 4. Kiểm tra SPAN từng lớp

### 4.1. Xác nhận cấu hình trên Core

```text
show monitor session 1
show interfaces trunk
show interfaces Ethernet1/1
```

Đảm bảo source VLAN/port và destination đúng. Trong lần kiểm tra gần đây, `show monitor session 1` xác nhận source VLAN 10, destination `Et1/1`; trunk `Et0/2` và `Et0/3` báo VLAN 10 allowed, active, forwarding.

### 4.2. Xác nhận gói đến card SPAN

Trên IDS:

```bash
sudo tcpdump -ni ens5 -nn -e
```

Để lệnh tiếp tục chạy, tạo traffic từ VPC6, rồi quay lại IDS và dừng bằng `Ctrl+C`.

VPCS dùng lệnh ping đơn giản:

```text
ping 192.168.10.1
ping 8.8.8.8
```

Không dùng `ping -c 20 ...` hoặc `ping -t ...`: các flag này là cú pháp Linux, VPCS coi `-c`/`-t` là hostname và báo `Cannot resolve`.

Nếu muốn lọc ICMP, dùng:

```bash
sudo tcpdump -ni ens5 -nn -e 'icmp or (vlan and icmp)'
```

Bộ lọc có `vlan` để bắt cả frame 802.1Q nếu mirror giữ VLAN tag. Luôn khởi động tcpdump trước, rồi mới tạo ping trong lúc capture còn chạy.

**Gói mong đợi:** Echo Request từ VPC6 (`192.168.10.16`) tới gateway (`192.168.10.1`) và Echo Reply. Nếu chỉ thấy ARP Request `who-has 192.168.10.1 tell 192.168.10.16`, chưa chứng minh ICMP đã tới IDS.

### 4.3. Trạng thái xác nhận tới nay

- `ens5` đã lên `UP` và từng nhận traffic mirror.
- `tcpdump` trên `ens5` thấy OSPF Hello và ARP; từng thấy ARP Request của VPC6 hỏi `192.168.10.1`.
- Core session hiện được xác nhận là source VLAN 10 → destination Et1/1.
- VPC6 đã ping gateway `192.168.10.1` thành công ở một lần thử.
- **Chưa xác nhận được Echo Request/Reply ICMP trên `ens5` trong lúc ping**, và chưa thấy alert thử nghiệm trong `eve.json`. Do đó capture SPAN→IDS cho ICMP và detection end-to-end vẫn chưa hoàn tất.
- `show interfaces Ethernet1/1` từng báo counter output errors/collisions rất cao. Chưa xác định đây là counter artifact của IOL hay mirror congestion; cần theo dõi sau khi có capture ICMP ổn định.

### 4.4. Nếu chỉ thấy ARP, không thấy ICMP

1. Bắt gói không lọc trên `ens5` trong lúc ping. Không dựa vào ảnh ping cũ; ping phải chạy khi tcpdump còn mở.
2. Xác nhận `VPC6` IP/gateway bằng `show ip` và ping ngay trong lần bắt đó.
3. Trên Core xác nhận session vẫn tồn tại bằng `show monitor session 1`; xác nhận VLAN 10 forwarding trên trunk.
4. Kiểm tra `Ethernet1/1` vẫn là destination monitoring và dây PNET nối tới IDS `e2`/Linux `ens5`.
5. Nếu ping thành công đồng thời nhưng không có ICMP trên capture, chưa sửa luật Suricata. Kiểm tra giới hạn/mirror của IOL hoặc thử điểm capture trên Dist13/Access16 hay một thiết bị hỗ trợ SPAN ổn định hơn.

## 5. Cấu hình Suricata

### 5.1. HOME_NET và EVE

Trong `/etc/suricata/suricata.yaml`, lab hiện có:

- `HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"` — bao phủ các subnet lab.
- EVE log đang bật (`enabled: yes`) và ghi `eve.json`.

Kiểm tra nhanh:

```bash
sudo grep -n -A8 -B3 'HOME_NET:' /etc/suricata/suricata.yaml
sudo grep -n -A20 'eve-log:' /etc/suricata/suricata.yaml
```

### 5.2. AF_PACKET

Linux card SPAN trong lab là `ens5`. Trong YAML, phần `af-packet` ban đầu dùng `eth0`; đã sửa thành `ens5`. Không sửa phần `netmap` (trong YAML có `interface: eth2`) để làm capture Linux.

```yaml
af-packet:
  - interface: ens5
```

Giữ các tùy chọn hiện có như `threads`, `cluster-id`, `cluster-type` và `defrag`.

Kiểm tra vị trí capture:

```bash
sudo grep -n -A20 '^af-packet:' /etc/suricata/suricata.yaml
```

### 5.3. Test cấu hình và dịch vụ

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata
sudo systemctl status suricata --no-pager
sudo tail -f /var/log/suricata/suricata.log
```

Đã xác nhận trước đó:

- `suricata -T`: `Configuration provided was successfully loaded`.
- `suricata.service`: `active (running)`.
- Log: `All AF_PACKET capture threads are running`.
- Ruleset đã nạp 53.391 signatures.
- EVE ghi `eve.json` và `kernel_packets` tăng khi có traffic. Việc `kernel_packets` tăng chỉ xác nhận Suricata nhận một số packet; chưa chứng minh ICMP của VPC6 tới card hoặc rule cụ thể phát alert.

Xem alert:

```bash
sudo tail -f /var/log/suricata/eve.json | jq -c 'select(.event_type=="alert") | {timestamp,src_ip,dest_ip,signature:.alert.signature,severity:.alert.severity}'
```

EVE chỉ hiện dòng khi có event alert; ping thông thường có thể không khớp luật nào.

## 6. Luật ICMP thử nghiệm tạm thời

### 6.1. Nội dung luật

File `/etc/suricata/rules/local-test.rules` được tạo với nội dung:

```text
alert icmp any any -> $HOME_NET any (msg:"LOCAL TEST ICMP Echo Request"; itype:8; sid:1000001; rev:1;)
```

Đây là luật **alert-only**, không chặn gói.

### 6.2. Nạp file luật

Trong `/etc/suricata/suricata.yaml`:

```yaml
rule-files:
  - suricata.rules
  - local-test.rules
```

Đường dẫn hiện tại:

```yaml
default-rule-path: /etc/suricata/rules
```

Kiểm tra:

```bash
sudo cat /etc/suricata/rules/local-test.rules
sudo grep -n -A5 '^rule-files:' /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml
```

Sau khi test cấu hình thành công:

```bash
sudo systemctl restart suricata
```

Mở `tail -f` trên `eve.json`, trong lúc đó ping từ VPC6 `192.168.10.16` tới `192.168.10.1`. Nếu ICMP tới `ens5` và luật được nạp, mong đợi signature `LOCAL TEST ICMP Echo Request`.

### 6.3. Trạng thái luật

- File luật tồn tại, YAML `rule-files` liệt kê `local-test.rules`, và `suricata -T` báo cấu hình nạp thành công.
- Chưa quan sát được alert. Trước khi kết luận luật lỗi, phải xác nhận ICMP Echo Request xuất hiện trên `ens5` khi ping đang chạy.
- Nếu `suricata -T` thành công nhưng vẫn không có alert dù tcpdump thấy ICMP, xem output verbose để xác nhận rule được load:

```bash
sudo suricata -T -v -c /etc/suricata/suricata.yaml 2>&1 | tail -30
```

## 7. Dọn luật thử sau khi hoàn tất

Khi đã xác nhận alert hoạt động:

1. Xóa dòng `- local-test.rules` khỏi `rule-files`.
2. Xóa file thử:

   ```bash
   sudo rm /etc/suricata/rules/local-test.rules
   ```

3. Kiểm tra và restart:

   ```bash
   sudo suricata -T -c /etc/suricata/suricata.yaml
   sudo systemctl restart suricata
   ```

Nếu muốn giữ luật demo, đặt tên rõ là test rule và ghi vào báo cáo; đừng nhầm nó với rule phát hiện tấn công thực tế.

## 8. Lỗi/nhầm lẫn đã gặp

- `grep -nE 'HOME_NET|af-packet:|interface:|eve-log|enabled:'` cho quá nhiều dòng vì `enabled:` xuất hiện khắp YAML. Dùng `grep -A/-B` hoặc `sed` để xem đúng block.
- `interface: eth2` ở khoảng dòng 1666 nằm trong block `netmap`, không phải `af-packet`. Đừng đổi dòng Netmap để cấu hình card Linux.
- `af-packet` ban đầu là `eth0`; card IDS thực tế dùng tên `ens5`.
- `tcpdump: ens5: That device is not up`: bật bằng `sudo ip link set ens5 up`, rồi xác nhận link PNET.
- `tcpdump` thấy ARP/OSPF nhưng chưa thấy ICMP: capture gói ở đúng thời điểm ping; kiểm tra nguồn SPAN, VLAN/trunk và `ens5` trước khi chỉnh Suricata rules.
- `VPCS` không hiểu `ping -c` hay `ping -t`; dùng `ping <địa-chỉ>` bình thường và lặp lại nếu cần traffic lâu hơn.
- `show monitor` không có tham số báo incomplete; dùng `show monitor session 1`.
- `monitor session 1 destination end` không phải lệnh kết thúc mode; gõ `end` riêng ở prompt config.
- Cổng SPAN destination có `line protocol is down (monitoring)` là dấu hiệu cổng đang ở vai trò monitor; không cấu hình IP/trunk/access cho cổng đó.

## 9. Checklist hoàn tất SPAN → Suricata

- [ ] IDS quản trị còn truy cập được qua `br0`/VLAN 40.
- [ ] IDS `ens5` nối riêng với Core `Et1/1`, link up, không có IPv4 và không nằm trong `br0`.
- [ ] `show monitor session 1` cho đúng VLAN/port source và destination `Et1/1`.
- [ ] `show interfaces trunk` xác nhận VLAN nguồn active/forwarding.
- [ ] `tcpdump` trên `ens5` thấy ICMP Echo Request/Reply trong lúc ping đang chạy.
- [ ] `suricata.yaml` dùng `af-packet` interface `ens5`; `HOME_NET` bao phủ mạng lab; EVE alert output bật.
- [ ] `suricata -T` thành công, service active, capture stats tăng.
- [ ] Luật thử tạo alert và alert xuất hiện trong `eve.json`.
- [ ] Bỏ luật thử hoặc ghi rõ đó là luật demo.
- [ ] `write memory` trên Core sau khi cấu hình SPAN cuối cùng đã được xác nhận.

**Trạng thái tại thời điểm viết:** Core SPAN source VLAN 10 → Et1/1 đã hiển thị đúng; Linux `ens5` up; Suricata chạy và có capture threads; tcpdump thấy ARP/OSPF. Echo ICMP trên ens5 và alert luật thử vẫn chưa được xác nhận. Vì thế chưa đánh dấu toàn bộ SPAN/Suricata detection là hoàn tất.
