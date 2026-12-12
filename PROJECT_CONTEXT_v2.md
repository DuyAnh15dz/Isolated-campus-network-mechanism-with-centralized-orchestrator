# PROJECT CONTEXT v2 — Isolation Defense Network (CSN 301)

> Phiên bản cập nhật tới ngày **04/11/2026**. File này giúp bất kỳ AI nào nắm bối cảnh và tiếp tục hỗ trợ mà không cần hỏi lại từ đầu.
> Quy ước: **[ĐÃ XÁC NHẬN]** = người dùng đã chạy và gửi kết quả hoặc tự khẳng định. **[ĐỀ XUẤT]** = AI đã thiết kế nhưng chưa có bằng chứng đã áp dụng. **[CHƯA RÕ]** = thiếu thông tin, cần hỏi lại.
> Các mục mang nhãn **(MỚI)** là phần thêm so với bản v1.

---

## 0. Hướng dẫn cho AI đọc file này

- Người dùng viết **tiếng Việt**, hãy trả lời bằng tiếng Việt.
- Là sinh viên làm đồ án nhóm 3 người, dựng lab trên **PNETLab**. Họ dán ảnh chụp terminal để debug, nên hãy yêu cầu **kết quả lệnh cụ thể** thay vì đoán.
- Router/switch là **Cisco IOL** (cổng `Ethernet0/0`, `Ethernet1/0`). IOL **mất cấu hình chưa lưu** khi node stop/restart, luôn nhắc `write memory`.
- Server là **Ubuntu Server 22.04** chạy QEMU trong PNET, card mạng là virtio, tên **`ens3`, `ens4`, `ens5`** (không phải `eth0`).
- Trong PNET, link chỉ lên khi **cả hai node đầu cuối đã start**.
- Đừng bấm **Wipe** node nếu không muốn xóa đĩa. Dùng **Stop**.
- Dây thực tế của người dùng **có chỗ khác sơ đồ gốc** (mục 3). Luôn xác nhận bằng `show interfaces trunk` trước khi kết luận về `allowed vlan`.
- **Sai sót AI từng mắc, hãy tránh lặp lại:** (1) kết luận Dist15 cấu hình nhầm do dựa theo sơ đồ gốc; (2) gợi ý test `ping 8.8.8.8 source e0/1` trên Edge, địa chỉ nguồn `10.0.0.1` không nằm trong ACL NAT nên chắc chắn thất bại, gây hiểu nhầm; (3) viết ACL mà quên cho ICMP tới chính gateway (mục 9).

---

## 1. Đề tài (từ proposal)

**Tên:** Design of Internal Network with Isolation Defense Mechanism and Centralized Orchestrator
**Môn:** CSN 301, Eastern International University. **Giảng viên hướng dẫn:** Dr. Phan Van Vinh.

**Bốn pha Isolation Defense:**
1. Phát hiện: VLAN segmentation, DMZ, IDS/IPS (Suricata/Snort).
2. Cô lập: VACL (cô lập máy trong cùng VLAN) + firewall hai lớp.
3. Quét và diệt malware qua **Quarantine VLAN**.
4. Khôi phục dữ liệu từ bản backup sạch trước thời điểm nhiễm.

**Hai lớp firewall:** (1) lọc Internet → DMZ; (2) chặn mọi kết nối **do DMZ khởi tạo** vào mạng nội bộ.

**Orchestrator** (Docker/Ubuntu VM, Python) ở Management Zone: Listener (Syslog UDP 514 + REST API), AI Agent (OpenAI/Gemini + rule-based, có human-in-the-loop), Executor (Paramiko/Netmiko SSH vào thiết bị Cisco để đẩy VACL/ACL/quarantine), Dashboard (Flask).

**Kiến trúc:** 3 tầng Core–Distribution–Access, có DMZ, Quarantine VLAN, Management Zone. Giao thức: VLAN, inter-VLAN routing, VACL, ACL, NAT/PAT, OSPF.

---

## 2. Kế hoạch VLAN và IP (đã chốt)

> **Quyết định của người dùng:** gộp VLAN 40 và VLAN 99 làm một. Giữ **VLAN 40 (MANAGEMENT)**, bỏ hẳn VLAN 99.

| VLAN | Tên | Subnet | Gateway | Nằm ở |
|---|---|---|---|---|
| 10 | USERS | 192.168.10.0/24 | .10.1 | SVI trên Core |
| 20 | SERVERS | 192.168.20.0/24 | .20.1 | SVI trên Core |
| 30 | DMZ | 192.168.30.0/24 | .30.1 | **Edge Router e0/2** (không phải Core) |
| 40 | MANAGEMENT | 192.168.40.0/24 | .40.1 | SVI trên Core (Orchestrator + quản trị switch) |
| 50 | SECURITY | 192.168.50.0/24 | .50.1 | SVI trên Core, chưa có cổng nào nên luôn down (bình thường) |
| 88 | QUARANTINE | 192.168.88.0/24 | .88.1 | SVI trên Core |

**Link routed:** Core e0/0 `10.0.0.2/30` ↔ Edge e0/1 `10.0.0.1/30` (OSPF area 0). Edge e0/0 `10.255.0.2/30` ↔ ISP e0/1 `10.255.0.1/30`.

**IP thiết bị quản trị (VLAN 40):** Core `.40.1`; Management Server `.40.10`; IDS (`br0`) `.40.11`; Dist13/14/15 = `.40.13/.14/.15`; Access16/17/18 = `.40.16/.17/.18`; Quarantine Switch `.40.88`. DMZ Switch quản trị qua VLAN 30: `192.168.30.2`.

**IP máy đầu cuối (kế hoạch):**

| Máy | IP | Gateway |
|---|---|---|
| VPC, VPC6, VPC7 | 192.168.10.11, .12, .13 /24 | 192.168.10.1 |
| Internal/Backup Server | 192.168.20.10/24 | 192.168.20.1 |
| Web/Mail/DNS Server | 192.168.30.10/24 | 192.168.30.1 |
| Management Server | 192.168.40.10/24 | 192.168.40.1 |
| IDS | 192.168.40.11/24 (trên `br0`) | 192.168.40.1 |
| Quarantine Server | 192.168.88.10/24 | 192.168.88.1 |

---

## 3. Sơ đồ vật lý (PNET)

Thiết bị: Outside Network (cloud) → ISP → Edge → Core L3, kèm DMZ Switch, Dist13/14/15, Access16/17/18, Quarantine Switch, IDS (Suricata), Management Server, các VPC và server.

| Cổng Core | Nối tới | `allowed vlan` quan sát được |
|---|---|---|
| e0/0 | Edge e0/1 (routed, `no switchport`) | – |
| e0/1 | Dist Switch15 | **20,40** [ĐÃ XÁC NHẬN] |
| e0/2 | Dist Switch14 | 10,40 [ĐÃ XÁC NHẬN] |
| e0/3 | Dist Switch13 | 10,40 [ĐÃ XÁC NHẬN] |
| e1/0 | Quarantine Switch e0/1 | 40,88 [ĐÃ XÁC NHẬN] |
| e1/2 | IDS (Management Server nằm sau IDS) | access VLAN 40 |

Edge: e0/0 → ISP, e0/1 → Core, e0/2 → DMZ Switch e0/0 (gateway DMZ). DMZ Switch e0/1 → Web/Mail/DNS server.

**Chỗ dây thực tế khác sơ đồ gốc:**
- Sơ đồ gốc: Dist15 → Access17 → VPC7; Dist14 → Access18 → Internal Server.
- **Dây thực tế:** Dist15 → **Access18 → Internal/Backup Server (VLAN 20)**.
- Nhánh dưới Dist14 (Access17/VPC7, VLAN 10) **[CHƯA RÕ]**; trunk Core e0/2 đang mang 10,40.
- Quy tắc: `allowed vlan` trên mỗi trunk phải khớp VLAN của cả nhánh bên dưới.

---

## 4. Cấu hình nền của thiết bị mạng

### Core Switch (`CoreSwitch`)

```
ip routing
vtp mode transparent
vlan 10/20/40/50/88   (USERS/SERVERS/MANAGEMENT/SECURITY/QUARANTINE)
interface Vlan10 192.168.10.1/24 | Vlan20 .20.1 | Vlan40 .40.1 | Vlan50 .50.1 | Vlan88 .88.1 (no shutdown)
interface Ethernet0/0  no switchport; ip address 10.0.0.2 255.255.255.252
interface Ethernet0/1  trunk dot1q, allowed vlan 20,40   (Dist15)
interface Ethernet0/2  trunk dot1q, allowed vlan 10,40   (Dist14)
interface Ethernet0/3  trunk dot1q, allowed vlan 10,40   (Dist13)
interface Ethernet1/0  trunk dot1q, allowed vlan 40,88   (Quarantine Switch)
interface Ethernet1/2  access vlan 40, portfast          (IDS)
router ospf 1
 router-id 2.2.2.2
 passive-interface default
 no passive-interface Ethernet0/0
 network 10.0.0.0 0.0.0.3 area 0
 network 192.168.0.0 0.0.255.255 area 0
```

### Edge Router (`Edge_Router`)

```
interface Ethernet0/0  ip address 10.255.0.2 255.255.255.252; ip nat outside
interface Ethernet0/1  ip address 10.0.0.1 255.255.255.252; ip nat inside
interface Ethernet0/2  ip address 192.168.30.1 255.255.255.0; ip nat inside
ip route 0.0.0.0 0.0.0.0 10.255.0.1
ip access-list standard NAT_INSIDE / permit 192.168.0.0 0.0.255.255
ip nat inside source list NAT_INSIDE interface Ethernet0/0 overload
router ospf 1
 router-id 1.1.1.1
 passive-interface default
 no passive-interface Ethernet0/1
 network 10.0.0.0 0.0.0.3 area 0
 network 192.168.30.0 0.0.0.255 area 0
 default-information originate
```

### ISP Router (`ISP_ROUTER`)

```
interface Ethernet0/1  ip address 10.255.0.1 255.255.255.252; ip nat inside
interface Ethernet0/0  ip address dhcp; ip nat outside      ! (MỚI) hiện để DHCP nhưng KHÔNG có lease, xem mục 7
access-list 10 permit 10.255.0.0 0.0.0.3
ip nat inside source list 10 interface Ethernet0/0 overload
```
Default route tĩnh `via 10.0.137.1` đã được gỡ khi thử DHCP. Cấu hình ISP ban đầu do một AI khác hướng dẫn, người dùng đối chiếu.

### Switch L2 (mẫu)

```
hostname Dist13
vtp mode transparent
vlan 10 / name USERS ; vlan 40 / name MANAGEMENT
interface Ethernet0/0 (lên Core)     trunk dot1q, allowed vlan 10,40
interface Ethernet0/1 (xuống Access) trunk dot1q, allowed vlan 10,40
interface Vlan40 / ip address 192.168.40.13 255.255.255.0 / no shutdown
ip default-gateway 192.168.40.1
```

| Switch | VLAN dữ liệu | `allowed vlan` | IP Vlan40 |
|---|---|---|---|
| Dist13, Access16 | 10 | 10,40 | .13, .16 |
| Dist14, Access17 | 10 (chưa rõ nhánh) | 10,40 | .14, .17 |
| Dist15, Access18 | 20 | 20,40 | .15, .18 |
| Quarantine Switch | 88 | 88,40 | .88 |
| DMZ Switch | 30 | access VLAN 30 | SVI Vlan30 192.168.30.2 |

Cổng người dùng/server trên Access: `switchport mode access`, `access vlan <10|20>`, `spanning-tree portfast`.

---

## 5. (MỚI) Tình trạng server và IDS

| Node | Ubuntu đã cài | IP | Ghi chú |
|---|---|---|---|
| IDS (Suricata) | Đã cài [ĐÃ XÁC NHẬN] | `br0` 192.168.40.11/24 đã cấu hình [ĐÃ XÁC NHẬN], chưa kiểm tra ping | Suricata **chưa cài** |
| Management Server | Đã cài | [CHƯA RÕ] | Orchestrator chưa viết |
| Internal/Backup Server | Đã cài | [CHƯA RÕ] | |
| Quarantine Server | Đã cài | [CHƯA RÕ] (đã điền form IP trong trình cài đặt, chưa xác nhận kết quả) | ClamAV chưa cài |
| Web/Mail/DNS Server | **Chưa cài** | Chưa | Cần cài tiếp |

**IDS:** image `linux-ubuntu-22.04-idsai`, 1 CPU, 1024 MB RAM, Ethernet = 3, VNC console, Qemu options `-boot order=cd`. Khuyến nghị tăng lên 2 CPU, từ 2048 MB RAM. Card: `ens3` nối Management Server (IDS e0), `ens4` nối Core e1/2 (IDS e1), `ens5` bỏ trống.

**Netplan của IDS (bridge):**

```yaml
network:
  version: 2
  ethernets:
    ens3: {}
    ens4: {}
  bridges:
    br0:
      interfaces: [ens3, ens4]
      addresses: [192.168.40.11/24]
      routes:
        - to: 0.0.0.0/0
          via: 192.168.40.1
      parameters:
        stp: false
```
Người dùng chỉ có file `50-cloud-init.yaml` trong `/etc/netplan/`, nên đã tạo `/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg` với nội dung `network: {config: disabled}` để cloud-init không ghi đè. Cảnh báo `fd0 I/O error` và `ovsdb-server.service is not running` khi `netplan apply` là **vô hại**.

**Mẫu netplan cho server một card** (đổi IP và gateway theo VLAN):

```yaml
network:
  version: 2
  ethernets:
    ens3:
      addresses: [192.168.88.10/24]
      routes:
        - to: 0.0.0.0/0
          via: 192.168.88.1
```

**Bài học khi cài Ubuntu trong PNET:**
- Trình cài đặt chạy lâu vì **không có Internet** (thử mirror và tải cập nhật). Nên chọn **Continue without network** ở bước Network, đặt IP bằng netplan sau khi cài. Nếu kẹt ở phần cập nhật, chọn **Cancel update and reboot**.
- Ở màn hình SSH: tích *Install OpenSSH server*, chọn **No** cho import key, **giữ bật** đăng nhập bằng mật khẩu (Executor cần).
- Hostname **không dùng dấu gạch dưới**, dùng gạch ngang (ví dụ `quarantine-srv`). Ô *Name servers* chỉ nhận IP (người dùng từng gõ nhầm tên máy vào ô này).
- Phải chờ tới nút **Reboot Now** mới reboot. Nếu reboot sớm, đĩa chưa bootable và node rơi lại menu GRUB của ISO.
- Với `-boot order=cd`, ổ cứng được ưu tiên trước CD, nên thường **không cần gỡ ISO**. ISO là file `cdrom.iso` trong thư mục image của PNET VM, dùng chung cho mọi node cùng image, đừng đổi tên khi còn node cần cài.
- Có thể lưu bản đã cài thành image gốc bằng `qemu-img commit` (theo kiểu EVE-NG, chưa chắc khớp bản PNET của người dùng), lệnh không hoàn tác được.

---

## 6. Tình trạng đã kiểm tra [ĐÃ XÁC NHẬN]

- Edge: default route `S* via 10.255.0.1`; route connected; OSPF `O 192.168.10.0/24 via 10.0.0.2` (lúc đó chưa đủ VLAN); neighbor `2.2.2.2` ở trạng thái **FULL/DR**.
- Edge `ping 10.255.0.1` (ISP) 5/5. Bảng NAT trên Edge có bản dịch ICMP `10.255.0.2 ↔ 192.168.10.1`, chứng minh **NAT trên Edge chạy đúng**. Static PAT cho DMZ (25, 53/udp, 80, 443) đã nạp.
- Core có default route OSPF `0.0.0.0/0 via 10.0.0.1` từ router-id `1.1.1.1`.
- Sau khi sửa trunk Core e0/1 thành `20,40`, người dùng báo **mọi ping từ thiết bị mạng thành công**.
- VLAN 10: người dùng đã áp VACL trên **Access16** (Access17 [CHƯA RÕ]) và báo các ping từ VPC đúng như kỳ vọng, trừ `8.8.8.8` timeout.
- Người dùng đã áp ACL trên **Edge và Core** mà **không dùng `reload in 10`** trước. Kết quả kiểm tra sau khi áp (OSPF còn FULL không, `show ip access-lists`) **[CHƯA RÕ]**. Người dùng từng gõ tên ACL `OUTSIDE-IN` (gạch nối) trong khi cấu hình đề xuất là `OUTSIDE_IN` (gạch dưới); cần đối chiếu bằng `show ip access-lists`.

---

## 7. (MỚI) Vấn đề Internet, người dùng quyết định bỏ qua

**Hiện tượng:** VPC/Core/Edge/ISP đều không ping được `8.8.8.8`. ISP không ping được `10.0.137.1` (0/20), `show arp` trên ISP không có MAC của `10.0.137.1`.

**Đã thử:**
- Đám mây `Cloud_nat` (loại mạng đã đúng): ISP e0/0 chuyển sang `ip address dhcp` nhưng `show dhcp lease` báo `Purging`, không có OFFER. Một **VPC thêm vào cùng đám mây** cũng báo *can't find dhcp server*.
- Đổi sang **Management (Cloud0)**: VPC vẫn không nhận được IP từ DHCP.

**Kết luận của AI:** lỗi nằm ở lớp ảo hóa (card mạng của máy ảo PNET chặn MAC lạ, hoặc dịch vụ NAT/DHCP không chạy), không nằm ở cấu hình router/switch. Gợi ý chưa thử: VMware chuyển card sang NAT, VirtualBox bật Promiscuous Mode, hoặc Wi-Fi bridged không cho nhiều MAC.

**Quyết định:** bỏ qua, tiếp tục không có Internet. Test thay thế: `ping 10.255.0.1` (ISP) từ VPC để kiểm tra NAT Edge và ACL `OUTSIDE_IN`; `telnet 10.255.0.2 80` từ ISP để kiểm tra static PAT khi Web Server chạy.

**Hệ quả cần lường trước:** không có Internet nghĩa là **`apt install` không chạy** trong lab. Suricata, Docker, Python và thư viện (Paramiko/Netmiko/Flask), ClamAV đều cần cài. Phương án: tải gói `.deb` sẵn ở máy có Internet rồi chuyển vào node, hoặc cấp tạm Internet cho node khi cài (ví dụ nối một node vào mạng có DHCP thật), hoặc quay lại sửa lỗi Internet. Orchestrator gọi API AI cũng cần Internet (hoặc dùng rule-based). **Cần người dùng chọn phương án.**

---

## 8. Các lỗi đã gặp và cách xử lý

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Vlan20 down/down trên Core | Trunk Core e0/1 `allowed vlan 10,40` trong khi nhánh Dist15 mang VLAN 20 | Đổi thành `20,40` |
| Core không ping được `.40.17`, `.40.18` | Access17/18 thiếu VLAN 40 hoặc trunk thiếu 40 | Kiểm tra `show vlan brief`, `show interfaces trunk`, SVI Vlan40, `ip default-gateway` |
| Ping `source Vlan20` thất bại | Vlan20 down nên Edge không có đường về | Sửa trunk, kiểm tra route trên Edge |
| Ping `10.0.0.2` "thất bại" dù OSPF FULL | Ping từ máy không có đường tới dải `/30` | Ping gateway thay vì dải `/30` |
| ISP có 3 default route | Cấu hình trùng lặp | Giữ đúng một route |
| VPC ping `8.8.8.8` timeout | Lỗi ảo hóa ở mục 7 | Bỏ qua, dùng `ping 10.255.0.1` |
| Node Ubuntu luôn rơi về menu cài đặt | Lần cài trước chưa xong, đĩa chưa bootable | Cài lại, đợi **Reboot Now** |
| Trình cài đặt báo lỗi ở ô Name servers | Nhập tên máy vào ô chỉ nhận IP | Điền `8.8.8.8` hoặc để trống |

---

## 9. Thiết kế rule bảo mật

**Giới hạn:** ACL Cisco là stateless. Dùng `established` cho TCP và rule theo cổng nguồn cho DNS/ICMP. Firewall thật (ASAv/pfSense) mới stateful.

### Ma trận chính sách [ĐỀ XUẤT]

| Từ ↓ / Đến → | USERS 10 | SERVERS 20 | DMZ 30 | MGMT 40 | QUAR 88 | Internet |
|---|---|---|---|---|---|---|
| **USERS 10** | Chặn (VACL) | ICMP, TCP 80/443 | Web/Mail/DNS | Chỉ syslog | Chặn | Cho phép |
| **SERVERS 20** | Chỉ trả lời | – | Chặn | Trả lời, syslog | Chặn | Chặn |
| **DMZ 30** | Chỉ trả lời | Chỉ trả lời | – | Chỉ trả lời | Chặn | Cho phép |
| **MGMT 40** | Cho phép | Cho phép | Cho phép | – | Cho phép | Cho phép |
| **QUAR 88** | Chặn | Chặn | Chặn | Chỉ tới Orchestrator | – | Chỉ Quarantine Server |
| **Internet** | Chặn | Chặn | Chỉ 80/443/25/53 | Chặn | Chặn | – |

Dịch vụ USERS→SERVERS (80/443) là **giả định tạm**.

### Edge: lớp firewall 1 và 2 [ĐỀ XUẤT, người dùng báo đã áp, chưa xác nhận chi tiết]

```
! Lớp 1 (e0/0 in) — đích là IP ngoài 10.255.0.2 vì ACL chạy trước NAT
ip nat inside source static tcp 192.168.30.10 80  interface Ethernet0/0 80
ip nat inside source static tcp 192.168.30.10 443 interface Ethernet0/0 443
ip nat inside source static tcp 192.168.30.10 25  interface Ethernet0/0 25
ip nat inside source static udp 192.168.30.10 53  interface Ethernet0/0 53
ip access-list extended OUTSIDE_IN
 permit tcp any host 10.255.0.2 eq 80 / 443 / 25
 permit udp any host 10.255.0.2 eq 53
 permit tcp any any established
 permit udp any eq 53 any
 permit icmp any any echo-reply / unreachable / time-exceeded
 deny ip any any log
! Lớp 2 (e0/2 in) — DMZ chỉ được TRẢ LỜI
ip access-list extended DMZ_IN
 permit tcp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 established
 permit icmp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 echo-reply
 permit udp host 192.168.30.10 eq 53 192.168.0.0 0.0.255.255
 deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 log
 deny ip 192.168.30.0 0.0.0.255 10.0.0.0 0.0.0.3 log
 permit ip 192.168.30.0 0.0.0.255 any
! Nội bộ → DMZ (e0/1 in)
ip access-list extended INTERNAL_IN
 permit ospf any any                      ! BẮT BUỘC, thiếu là rớt OSPF neighbor
 permit tcp host 192.168.40.10 192.168.30.0 0.0.0.255 eq 22
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 80 / 443 / 25 / 110 / 143 / 53
 permit udp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 53
 permit icmp 192.168.0.0 0.0.255.255 192.168.30.0 0.0.0.255 echo     ! TẠM THỜI để test
 deny ip any 192.168.30.0 0.0.0.255 log
 permit ip any any
```

**Ngoại lệ syslog DMZ [ĐỀ XUẤT, chưa rõ đã thêm chưa]:** chèn lên đầu `DMZ_IN` bằng `5 permit udp host 192.168.30.2 host 192.168.40.10 eq 514`, và trên DMZ Switch cần `logging host 192.168.40.10`, `logging source-interface Vlan30`. Phải nêu rõ ngoại lệ này trong báo cáo.

### Core: ACL trên SVI [ĐỀ XUẤT, người dùng báo đã áp, chưa xác nhận chi tiết]

`USERS_IN` (Vlan10), `SERVERS_IN` (Vlan20), `MGMT_IN` (Vlan40), `QUAR_IN` (Vlan88), đều `ip access-group <tên> in`. Nguyên tắc: USERS được tới SERVERS (ICMP, 80, 443), DMZ, Internet, chặn MGMT/SECURITY/QUARANTINE; SERVERS chỉ trả lời và syslog; MGMT: `permit ip host 192.168.40.10 any`, host khác chỉ trả lời; QUARANTINE chỉ tới Orchestrator (và Quarantine Server `.88.10` ra Internet cổng 80/443/53 để cập nhật AV). **Không** áp ACL lên Core e0/0.

### (MỚI) Lỗi thiết kế đã phát hiện: ACL chặn ICMP tới chính gateway

ACL chiều vào trên SVI cũng lọc gói tới chính IP gateway. Các ACL bên dưới **chưa có dòng cho phép ICMP tới gateway**, nên máy trong VLAN đó ping gateway sẽ thất bại dù cấu hình đúng. Cần chèn lên đầu mỗi ACL:

```
! Core
ip access-list extended QUAR_IN
 5 permit icmp 192.168.88.0 0.0.0.255 host 192.168.88.1
ip access-list extended SERVERS_IN
 5 permit icmp 192.168.20.0 0.0.0.255 host 192.168.20.1
ip access-list extended MGMT_IN
 5 permit icmp 192.168.40.0 0.0.0.255 host 192.168.40.1
! Edge
ip access-list extended DMZ_IN
 5 permit icmp 192.168.30.0 0.0.0.255 host 192.168.30.1
```

(`USERS_IN` không bị lỗi này vì dòng cuối `permit ip 192.168.10.0 ... any` đã bao gồm gateway.) Các dòng này **[ĐỀ XUẤT]**, chưa có xác nhận người dùng đã thêm.

### VACL: cô lập máy trong cùng VLAN 10

Áp trên mọi switch có máy VLAN 10 (Access16, Access17):

```
ip access-list extended INTRA_VLAN10
 deny ip any host 192.168.10.1
 deny ip host 192.168.10.1 any
 permit ip 192.168.10.0 0.0.0.255 192.168.10.0 0.0.0.255    ! "permit" = khớp để drop
vlan access-map VLAN10_ISOLATION 10
 match ip address INTRA_VLAN10
 action drop
vlan access-map VLAN10_ISOLATION 20
 action forward
vlan filter VLAN10_ISOLATION vlan-list 10
```
Gỡ khẩn cấp: `no vlan filter VLAN10_ISOLATION vlan-list 10`. Sau khi áp, VPC ping VPC6 **không thông, đúng thiết kế**. Bản VACL cho VLAN 88 là tùy chọn, làm sau.

### Rule động cho Executor (template Netmiko) [ĐỀ XUẤT]

Inventory VLAN 10: VPC `.10.11` ở Access16 e0/1; VPC6 `.10.12` ở Access16 e0/2; VPC7 `.10.13` ở Access17 e0/1.

```
! Trên switch nơi máy cắm (ví dụ Access16)
ip access-list extended ISOLATE_192_168_10_11
 permit ip host 192.168.10.11 any
 permit ip any host 192.168.10.11
vlan access-map VLAN10_ISOLATION 5
 match ip address ISOLATE_192_168_10_11
 action drop
interface Ethernet0/1
 switchport access vlan 88
! Trên Core
ip access-list extended USERS_IN
 5 deny ip host 192.168.10.11 any log
```
Rollback: đưa cổng về VLAN 10, `no vlan access-map VLAN10_ISOLATION 5`, `no ip access-list extended ISOLATE_...`, `no 5` trong `USERS_IN`.

> **Điều kiện bắt buộc, [CHƯA LÀM]:** để chuyển cổng sang VLAN 88, phải tạo VLAN 88 và thêm `88` vào `allowed vlan` trên toàn đường Access → Dist → Core cho nhánh người dùng (Core e0/3, e0/2; Dist13/14; Access16/17). Hiện các trunk này chỉ mang `10,40`.

### Quản trị cho Executor và Listener [ĐỀ XUẤT, chưa cấu hình]

Áp trên mọi thiết bị mạng:

```
ip domain-name lab.local
username orchestrator privilege 15 secret <mật khẩu>
crypto key generate rsa modulus 2048
ip ssh version 2
ip access-list standard MGMT_SSH / permit host 192.168.40.10
line vty 0 4
 login local
 transport input ssh
 access-class MGMT_SSH in
service timestamps log datetime msec
logging host 192.168.40.10
logging trap informational
```

### Cách áp ACL an toàn

`write memory` rồi `reload in 10` trước khi áp, test xong `reload cancel`. Gỡ ACL khỏi cổng: `no ip access-group <tên> in`. Test bằng **VPC** (ping do chính router sinh ra không đi qua ACL chiều vào của SVI).

---

## 10. Việc còn lại

1. **Kiểm tra tác động của ACL đã áp** trên Edge và Core: `show ip ospf neighbor` (phải FULL), `show ip access-lists` (đối chiếu tên ACL), ping từ VPC. Rồi chèn các dòng cho phép ICMP tới gateway (mục 9) và `write memory`.
2. **Xác nhận IP và ping** cho Management Server, Internal/Backup Server, Quarantine Server (netplan, `ip -br addr`, ping gateway).
3. **Cài Ubuntu cho Web/Mail/DNS Server**, đặt IP `192.168.30.10/24`.
4. **Xác nhận bridge IDS** bằng `ip -br addr`, `bridge link`, ping `192.168.40.10` từ IDS.
5. Mở VLAN 88 trên các trunk nhánh người dùng; áp VACL trên Access17 nếu chưa; xác nhận nhánh dưới Dist14.
6. Cấu hình SSH và syslog trên mọi thiết bị (mục 9).
7. **Quyết định phương án cài gói khi không có Internet** (mục 7), rồi cài Suricata, Docker/Python, ClamAV.
8. **Quyết định cách IDS lấy lưu lượng:** hiện Core e1/2 vừa là đường quản trị cho Management Server vừa là cổng IDS; Suricata chỉ thấy lưu lượng VLAN 40 nếu không có SPAN/mirror. Cần giải pháp (SPAN trên Core, cổng riêng, hoặc `ens5` làm cổng giám sát).
9. Quyết định các điểm còn mở: dịch vụ thật USERS→SERVERS, ngoại lệ syslog DMZ, vị trí IDS (VLAN 40 hay 50), có thay Edge bằng ASAv/pfSense hay không.
10. Viết Orchestrator (Listener, Executor Netmiko dùng template động, Dashboard Flask, AI Agent), quy trình Quarantine và khôi phục backup (rsync/cron).
11. `write memory` trên **mọi** thiết bị Cisco và Save lab trong PNET.
