# PROJECT CONTEXT v3 — Isolation Defense Network (CSN 301)

> Phiên bản cập nhật tới ngày **08/11/2026**. File này giúp bất kỳ AI nào nắm bối cảnh và tiếp tục hỗ trợ mà không cần hỏi lại từ đầu.
> Quy ước: **[ĐÃ XÁC NHẬN]** = người dùng đã chạy và gửi kết quả (ảnh/lệnh) hoặc tự khẳng định. **[ĐỀ XUẤT]** = AI đã thiết kế nhưng chưa có bằng chứng đã áp dụng. **[CHƯA RÕ]** = thiếu thông tin, cần hỏi lại. **(MỚI)** = thêm so với v2.

---

## TL;DR — đang ở đâu

- Nền mạng Layer 2/3 **chạy tốt**: VLAN, trunk, inter-VLAN routing, OSPF, NAT, DMZ.
- **Hai lớp firewall trên Edge đã áp** và có số `matches` (đã xác nhận bằng ảnh). ACL trên Core và VACL VLAN 10 (Access16) người dùng báo đã áp.
- **Cả 5 server đã cài Ubuntu và đặt IP** (mục 5). Management Server ping được hầu hết các máy.
- **CHƯA làm:** SSH và syslog trên thiết bị Cisco (người dùng nhấn mạnh chưa làm), VLAN 88 trên trunk nhánh người dùng, Suricata, Orchestrator, quyết định cổng Quarantine → Management (tạm hoãn).
- **Chưa có Internet** trong lab (đã quyết định bỏ qua); đây sẽ là điểm nghẽn khi cài gói (mục 7).

---

## 0. Hướng dẫn cho AI đọc file này

- Người dùng viết **tiếng Việt**, hãy trả lời bằng tiếng Việt.
- Là sinh viên làm đồ án nhóm 3 người, dựng lab trên **PNETLab** (truy cập qua một địa chỉ `trycloudflare.com`, nên PNET có thể chạy ở máy từ xa, **[CHƯA RÕ]** nó chạy ở đâu). Người dùng dán ảnh chụp terminal để debug, nên hãy yêu cầu **kết quả lệnh cụ thể** thay vì đoán.
- Router/switch là **Cisco IOL** (cổng `Ethernet0/0`...). IOL **mất cấu hình chưa lưu** khi node stop/restart, luôn nhắc `write memory`.
- **Trên IOL, `ip routing` bật mặc định và không hiện trong `show running-config`.** Vì vậy `ip default-gateway` trên switch bị bỏ qua, phải dùng `ip route 0.0.0.0 0.0.0.0 <gateway>`.
- Server là **Ubuntu Server 22.04** chạy QEMU trong PNET, card virtio tên **`ens3`, `ens4`...** (không phải `eth0`).
- Trong PNET, link chỉ lên khi **cả hai node đầu cuối đã start**. Đừng bấm **Wipe** node (xóa đĩa), dùng **Stop**.
- Dây thực tế của người dùng **có chỗ khác sơ đồ gốc** (mục 3).
- **Sai sót AI từng mắc, hãy tránh lặp lại:**
  1. Kết luận Dist15 cấu hình nhầm do dựa theo sơ đồ gốc (dây thực tế khác).
  2. Gợi ý test `ping 8.8.8.8 source e0/1` trên Edge: nguồn `10.0.0.1` không nằm trong ACL NAT nên chắc chắn thất bại, gây hiểu nhầm.
  3. Viết ACL quên cho ICMP tới chính gateway và quên gói trả lời về Orchestrator (mục 9).
  4. **(MỚI)** Khẳng định `show running-config | include ip routing` rỗng nghĩa là routing tắt. Sai: trên IOL routing bật mặc định.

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
| 50 | SECURITY | 192.168.50.0/24 | .50.1 | SVI trên Core, chưa có cổng nên luôn down (bình thường) |
| 88 | QUARANTINE | 192.168.88.0/24 | .88.1 | SVI trên Core |

**Link routed:** Core e0/0 `10.0.0.2/30` ↔ Edge e0/1 `10.0.0.1/30` (OSPF area 0). Edge e0/0 `10.255.0.2/30` ↔ ISP e0/1 `10.255.0.1/30`.

**IP quản trị (VLAN 40):** Core `.40.1`; Management Server `.40.10`; IDS (`br0`) `.40.11`; Dist13/14/15 = `.40.13/.14/.15`; Access16/17/18 = `.40.16/.17/.18`; Quarantine Switch `.40.88`. DMZ Switch quản trị qua VLAN 30: `192.168.30.2`.

**Máy đầu cuối:** VPC `192.168.10.11`, VPC6 `.12`, VPC7 `.13` (gateway `.10.1`); Internal/Backup `192.168.20.10`; Web/Mail/DNS `192.168.30.10`; Management `192.168.40.10`; IDS `192.168.40.11`; Quarantine Server `192.168.88.10`.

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

**Chỗ dây thực tế khác sơ đồ gốc:** sơ đồ gốc là Dist15 → Access17 → VPC7 và Dist14 → Access18 → Internal Server; **dây thực tế** là Dist15 → **Access18 → Internal/Backup Server (VLAN 20)**. Nhánh dưới Dist14 (Access17/VPC7, VLAN 10) **[CHƯA RÕ]**. Quy tắc: `allowed vlan` mỗi trunk phải khớp VLAN của cả nhánh bên dưới.

---

## 4. Cấu hình nền của thiết bị mạng

Hostname trên máy: `CoreSwitch`, `Edge_Router`, `ISP_ROUTER`, `DMZ_Switch`.

### Core Switch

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

### Edge Router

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

### ISP Router

```
interface Ethernet0/1  ip address 10.255.0.1 255.255.255.252; ip nat inside
interface Ethernet0/0  ip address dhcp; ip nat outside      ! không có lease, xem mục 7
access-list 10 permit 10.255.0.0 0.0.0.3
ip nat inside source list 10 interface Ethernet0/0 overload
```

### Switch L2

```
hostname Dist13
vtp mode transparent
vlan 10 / name USERS ; vlan 40 / name MANAGEMENT
interface Ethernet0/0 (lên Core)     trunk dot1q, allowed vlan 10,40
interface Ethernet0/1 (xuống Access) trunk dot1q, allowed vlan 10,40
interface Vlan40 / ip address 192.168.40.13 255.255.255.0 / no shutdown
ip route 0.0.0.0 0.0.0.0 192.168.40.1       ! (MỚI) thay cho ip default-gateway
```

| Switch | VLAN dữ liệu | `allowed vlan` | IP Vlan40 |
|---|---|---|---|
| Dist13, Access16 | 10 | 10,40 | .13, .16 |
| Dist14, Access17 | 10 (chưa rõ nhánh) | 10,40 | .14, .17 |
| Dist15, Access18 | 20 | 20,40 | .15, .18 |
| Quarantine Switch | 88 | 88,40 | .88 |
| DMZ Switch | 30 | access VLAN 30 | SVI Vlan30 `192.168.30.2`, default route `via 192.168.30.1` |

**(MỚI) Default route trên switch [ĐÃ XÁC NHẬN người dùng đã thêm cho tất cả switch].** Phát hiện từ DMZ Switch: `show ip route` hiện `Gateway of last resort is not set` dù có `ip default-gateway`, nên Management ping được Web Server `.30.10` nhưng không ping được DMZ Switch `.30.2` (switch không biết đường trả lời ra ngoài subnet). Sau khi thêm `ip route 0.0.0.0 0.0.0.0 <gateway>` thì xử lý được. Bằng chứng: ARP trên DMZ Switch có gateway `.30.1` và Web Server `.30.10`; `INTERNAL_IN` dòng 100 tăng matches (gói đã tới), `DMZ_IN` dòng 30 (echo-reply) không tăng.

---

## 5. (MỚI) Tình trạng server và IDS

| Node | hostname | Ubuntu | IP | Kiểm tra |
|---|---|---|---|---|
| IDS (Suricata) | `ids` | Đã cài | `br0` 192.168.40.11/24 | `br0` UP, `ens3` và `ens4` UP, `ens5` DOWN; Management ping được IDS [ĐÃ XÁC NHẬN]. Suricata **chưa cài** |
| Management Server | `managementserver` | Đã cài | 192.168.40.10/24 | Ping gateway OK [ĐÃ XÁC NHẬN]. Orchestrator chưa viết |
| Internal/Backup | `itserver` | Đã cài | 192.168.20.10/24 | Ping gateway OK [ĐÃ XÁC NHẬN] |
| Web/Mail/DNS | `serviceserver` | Đã cài (4 card ens3 đến ens6) | 192.168.30.10/24 | Ping gateway OK [ĐÃ XÁC NHẬN]. Dịch vụ web/mail/DNS **chưa cài** |
| Quarantine Server | `quarantineserver` | Đã cài | 192.168.88.10/24 | Ping gateway OK sau vài lần thử đầu báo `Host Unreachable` [ĐÃ XÁC NHẬN]. ClamAV chưa cài |

Tài khoản đăng nhập là tài khoản người dùng tạo lúc cài đặt (mật khẩu không ghi vào file).

**Kết quả ping từ Management Server [ĐÃ XÁC NHẬN]:** thông tới IDS `.40.11`, Dist13 `.40.13`, Access18 `.40.18`, Quarantine Switch `.40.88`, Internal `.20.10`, Web `.30.10`, Quarantine Server `.88.10`. Hai ping từng thất bại: DMZ Switch `.30.2` (đã xử lý bằng default route) và VPC `.10.11` (do `USERS_IN` thiếu gói trả lời, mục 9; người dùng báo ping VPC đã OK sau đó). Chưa thấy kết quả test cho `.40.14`, `.40.16`, `.40.17`.

**Netplan mẫu cho server một card** (người dùng chỉ có `/etc/netplan/50-cloud-init.yaml`, đã tắt cloud-init network bằng `/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg` với nội dung `network: {config: disabled}`):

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

**Netplan IDS (bridge):**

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

`ens3` nối Management Server (IDS e0), `ens4` nối Core e1/2 (IDS e1), `ens5` bỏ trống. IDS: image `linux-ubuntu-22.04-idsai`, 1 CPU, 1024 MB RAM, 3 NIC, Qemu options `-boot order=cd` (ổ cứng trước CD). Khuyến nghị tăng lên 2 CPU, từ 2048 MB RAM. Cảnh báo `fd0 I/O error` và `ovsdb-server not running` khi `netplan apply` là **vô hại**.

**Bài học khi cài Ubuntu trong PNET:**
- Trình cài đặt chạy lâu vì không có Internet; nên chọn **Continue without network**, đặt IP bằng netplan sau. Nếu kẹt ở phần cập nhật, chọn **Cancel update and reboot**.
- Màn hình SSH: tích *Install OpenSSH server*, **No** cho import key, **giữ bật** đăng nhập bằng mật khẩu.
- Hostname không dùng dấu gạch dưới; ô *Name servers* chỉ nhận IP.
- Phải chờ nút **Reboot Now** mới reboot; reboot sớm thì đĩa chưa bootable và node rơi lại menu GRUB của ISO.
- `cdrom.iso` trong thư mục image trên PNET VM dùng chung cho mọi node cùng image; đừng đổi tên khi còn node cần cài.

---

## 6. Tình trạng đã kiểm tra [ĐÃ XÁC NHẬN]

- Edge: default route `S* via 10.255.0.1`; OSPF neighbor `2.2.2.2` FULL/DR; dòng `permit ospf any any` trong `INTERNAL_IN` có hàng trăm matches (OSPF ổn định sau khi áp ACL).
- Edge `ping 10.255.0.1` (ISP) 5/5; bảng NAT có bản dịch ICMP `10.255.0.2 ↔ 192.168.10.1` (NAT Edge chạy đúng); static PAT DMZ (25, 53/udp, 80, 443) đã nạp.
- Core có default route OSPF `0.0.0.0/0 via 10.0.0.1`. Sau khi sửa trunk Core e0/1 thành `20,40`, mọi ping từ thiết bị mạng thành công.
- VACL VLAN 10 đã áp trên **Access16** (Access17 [CHƯA RÕ]); VPC test đúng kỳ vọng, riêng `8.8.8.8` timeout.
- **ACL Edge đã áp** (ảnh `show ip access-lists`, mục 9). ACL Core: người dùng báo đã áp, ping gateway của các server thành công nên có vẻ các dòng ICMP-gateway đã được thêm, **[CHƯA RÕ]** chi tiết từng dòng.
- Người dùng đã áp ACL mà không dùng `reload in 10` trước (đã nhắc cách gỡ: `no ip access-group <tên> in`).

---

## 7. Vấn đề Internet, người dùng quyết định bỏ qua

**Hiện tượng:** không ai ping được `8.8.8.8`. ISP không ping được `10.0.137.1` (0/20), `show arp` trên ISP không có MAC của `10.0.137.1`.

**Đã thử:** đám mây `Cloud_nat` (ISP e0/0 `ip address dhcp` không có lease, `Purging`; một VPC thêm vào cùng đám mây cũng *can't find dhcp server*), rồi đám mây **Management (Cloud0)** (VPC vẫn không nhận IP).

**Kết luận AI:** lỗi ở lớp ảo hóa (card mạng máy ảo PNET chặn MAC lạ, hoặc dịch vụ NAT/DHCP không chạy), không ở cấu hình router/switch. Gợi ý chưa thử: VMware chuyển card sang NAT, VirtualBox bật Promiscuous Mode, Wi-Fi bridged không cho nhiều MAC. Vì PNET truy cập qua `trycloudflare.com`, có thể nó chạy trên máy từ xa; **AI đã hỏi PNET chạy ở đâu (máy người dùng, VMware/VirtualBox, hay máy chủ/cloud), chưa có câu trả lời.**

**Quyết định:** bỏ qua. Test thay thế: `ping 10.255.0.1` (ISP) từ VPC để kiểm tra NAT Edge và `OUTSIDE_IN`; `telnet 10.255.0.2 80` từ ISP khi Web Server chạy.

**Hệ quả:** `apt install` và `pip install` **không chạy** trong lab. Cần cài Suricata, Docker/Python/Paramiko/Netmiko/Flask, ClamAV, dịch vụ web/mail/DNS. Phương án: tải gói `.deb`/wheel sẵn ở máy có Internet rồi chuyển vào node (cần một đường chuyển file vào lab), cấp tạm Internet cho node, hoặc sửa lỗi ảo hóa. **Cần người dùng chọn.**

---

## 8. Các lỗi đã gặp và cách xử lý

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Vlan20 down/down trên Core | Trunk Core e0/1 `allowed vlan 10,40` trong khi nhánh Dist15 mang VLAN 20 | Đổi thành `20,40` |
| Core không ping được `.40.17`, `.40.18` | Access17/18 thiếu VLAN 40 hoặc trunk thiếu 40 | Kiểm tra `show vlan brief`, `show interfaces trunk`, SVI, route |
| Ping `source Vlan20` thất bại | Vlan20 down nên Edge không có đường về | Sửa trunk, kiểm tra route trên Edge |
| Ping `10.0.0.2` "thất bại" dù OSPF FULL | Ping từ máy không có đường tới dải `/30` | Ping gateway thay vì dải `/30` |
| ISP có 3 default route | Cấu hình trùng lặp | Giữ một route |
| VPC ping `8.8.8.8` timeout | Lỗi ảo hóa (mục 7) | Bỏ qua, dùng `ping 10.255.0.1` |
| Node Ubuntu rơi về menu cài đặt | Lần cài trước chưa xong | Cài lại, đợi **Reboot Now** |
| **(MỚI)** Ping DMZ Switch `.30.2` thất bại, ping Web `.30.10` thông | IOL bật `ip routing` mặc định nên `ip default-gateway` bị bỏ qua | `ip route 0.0.0.0 0.0.0.0 <gateway>` |
| **(MỚI)** Quarantine ping gateway báo `Destination Host Unreachable` rồi tự hết | Lớp 2/ACL chưa ổn định lúc đầu | Chờ và thử lại; xem ARP bằng `ip neigh` |

---

## 9. Thiết kế rule bảo mật

**Giới hạn:** ACL Cisco là stateless; dùng `established` cho TCP, rule theo cổng nguồn cho DNS/ICMP. Firewall thật (ASAv/pfSense) mới stateful.

### Ma trận chính sách [ĐỀ XUẤT]

| Từ ↓ / Đến → | USERS 10 | SERVERS 20 | DMZ 30 | MGMT 40 | QUAR 88 | Internet |
|---|---|---|---|---|---|---|
| **USERS 10** | Chặn (VACL) | ICMP, TCP 80/443 | Web/Mail/DNS | Chỉ syslog | Chặn | Cho phép |
| **SERVERS 20** | Chỉ trả lời | – | Chặn | Trả lời, syslog | Chặn | Chặn |
| **DMZ 30** | Chỉ trả lời | Chỉ trả lời | – | Chỉ trả lời (+ngoại lệ syslog) | Chặn | Cho phép |
| **MGMT 40** | Cho phép | Cho phép | Cho phép | – | Cho phép | Cho phép |
| **QUAR 88** | Chặn | Chặn | Chặn | Chỉ tới Orchestrator | – | Chỉ Quarantine Server |
| **Internet** | Chặn | Chặn | Chỉ 80/443/25/53 | Chặn | Chặn | – |

Dịch vụ USERS→SERVERS (80/443) là **giả định tạm**.

### (MỚI) ACL trên Edge, đã áp [ĐÃ XÁC NHẬN qua ảnh `show ip access-lists`]

```
ip access-list extended INTERNAL_IN          (áp e0/1, chiều in)
 10 permit ospf any any                       ! bắt buộc, thiếu là rớt OSPF
 20 permit tcp host 192.168.40.10 192.168.30.0 0.0.0.255 eq 22
 30 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq www
 40 ... eq 443 | 50 ... eq smtp | 60 ... eq pop3 | 70 ... eq 143
 80 permit udp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq domain
 90 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq domain
 100 permit icmp 192.168.0.0 0.0.255.255 192.168.30.0 0.0.0.255 echo     ! TẠM THỜI để test
 110 deny ip any 192.168.30.0 0.0.0.255 log
 120 permit ip any any

ip access-list extended DMZ_IN               (áp e0/2, chiều in)
 5   permit icmp 192.168.30.0 0.0.0.255 host 192.168.30.1
 10  permit udp host 192.168.30.2 host 192.168.40.10 eq syslog             ! ngoại lệ syslog
 20  permit tcp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 established
 30  permit icmp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 echo-reply
 40  permit udp host 192.168.30.10 eq domain 192.168.0.0 0.0.255.255
 50  deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 log            ! lớp firewall 2
 60  deny ip 192.168.30.0 0.0.0.255 10.0.0.0 0.0.0.3 log
 70  permit ip 192.168.30.0 0.0.0.255 any
```

`OUTSIDE_IN` (lớp 1, e0/0 in; đích là IP ngoài `10.255.0.2` vì ACL chạy trước NAT) cùng bốn dòng static PAT cho DMZ: **[CHƯA RÕ]** trạng thái hiện tại (người dùng từng gõ tên `OUTSIDE-IN` gạch nối, cần đối chiếu bằng `show ip access-lists`). Nội dung đề xuất: cho vào TCP 80/443/25 và UDP 53 tới `10.255.0.2`, cho gói trả lời (`tcp established`, `udp eq 53`, ICMP echo-reply/unreachable/time-exceeded), `deny ip any any log`.

**Ngoại lệ syslog DMZ:** dòng 10 của `DMZ_IN` mở đúng một nguồn (`192.168.30.2`), một đích (`192.168.40.10`), một cổng (UDP 514). Phải nêu rõ ngoại lệ này trong báo cáo (đi ngược mục tiêu "chặn mọi kết nối DMZ khởi tạo"). Phía DMZ Switch cần `logging host 192.168.40.10` và `logging source-interface Vlan30` (**chưa làm**).

### Core: ACL trên SVI [ĐỀ XUẤT, người dùng báo đã áp]

`USERS_IN` (Vlan10), `SERVERS_IN` (Vlan20), `MGMT_IN` (Vlan40), `QUAR_IN` (Vlan88), đều `ip access-group <tên> in`. Nguyên tắc: USERS được tới SERVERS (ICMP, 80, 443), DMZ, Internet, chặn MGMT/SECURITY/QUARANTINE; SERVERS chỉ trả lời và syslog; MGMT: `permit ip host 192.168.40.10 any`, host khác chỉ trả lời; QUARANTINE chỉ tới Orchestrator (và Quarantine Server `.88.10` ra Internet cổng 80/443/53 để cập nhật AV). **Không** áp ACL lên Core e0/0.

**Các dòng cần chèn để tránh lỗi đã gặp** (ACL chiều vào trên SVI cũng lọc gói tới chính gateway và gói trả lời về Orchestrator):

```
ip access-list extended USERS_IN
 3 permit icmp 192.168.10.0 0.0.0.255 host 192.168.40.10 echo-reply
 4 permit tcp 192.168.10.0 0.0.0.255 host 192.168.40.10 established
ip access-list extended SERVERS_IN
 5 permit icmp 192.168.20.0 0.0.0.255 host 192.168.20.1
ip access-list extended MGMT_IN
 5 permit icmp 192.168.40.0 0.0.0.255 host 192.168.40.1
ip access-list extended QUAR_IN
 5 permit icmp 192.168.88.0 0.0.0.255 host 192.168.88.1
```

Trạng thái từng dòng **[CHƯA RÕ]** (ping gateway của server và Management→VPC đã thành công sau đó nên có vẻ đã thêm).

### (MỚI) Cổng Quarantine Server → Management: người dùng tạm hoãn

Phân tích AI đã đưa, để dùng khi quay lại: ưu tiên mô hình **pull** (Orchestrator SSH sang Quarantine Server, TCP 22; không cần sửa ACL) và syslog UDP 514 (đã có trong `QUAR_IN`). Nếu cần Quarantine Server đẩy kết quả qua REST: chỉ mở **một cổng cho đúng một máy nguồn**, ví dụ `8 permit tcp host 192.168.88.10 host 192.168.40.10 eq 5000` trong `QUAR_IN` (cổng 5000 chỉ là ví dụ). Không mở cho cả `/24` vì VLAN 88 còn chứa máy nhiễm.

### VACL: cô lập máy trong cùng VLAN 10

Áp trên mọi switch có máy VLAN 10 (Access16 [ĐÃ ÁP], Access17 [CHƯA RÕ]):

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
Gỡ khẩn cấp: `no vlan filter VLAN10_ISOLATION vlan-list 10`. Sau khi áp, VPC ping VPC6 **không thông, đúng thiết kế**.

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

> **Điều kiện bắt buộc, [CHƯA LÀM]:** để chuyển cổng sang VLAN 88, phải tạo VLAN 88 và thêm `88` vào `allowed vlan` (`switchport trunk allowed vlan add 88`) trên toàn đường Access → Dist → Core cho nhánh người dùng (Core e0/3 và e0/2; Dist13/14; Access16/17).

### Quản trị cho Executor và Listener [ĐỀ XUẤT, **CHƯA CẤU HÌNH**]

Dự kiến áp trên mọi thiết bị mạng (Core, Edge, Dist, Access, Quarantine Switch, DMZ Switch):

```
ip domain-name lab.local
username orchestrator privilege 15 secret <mật khẩu>
crypto key generate rsa modulus 2048
ip ssh version 2
ip access-list standard MGMT_SSH / permit host 192.168.40.10
line vty 0 15
 login local
 transport input ssh
 access-class MGMT_SSH in
service timestamps log datetime msec
logging host 192.168.40.10
logging trap informational
logging source-interface <Vlan40 | Ethernet0/1 trên Edge | Vlan30 trên DMZ Switch>
```
Lưu ý khi test: IOL đời cũ có thể bị OpenSSH của Ubuntu 22.04 từ chối (`no matching key exchange method found`); khi đó thêm `-o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa`. Paramiko/Netmiko có thể gặp lỗi tương tự.

### Cách áp ACL an toàn

`write memory` rồi `reload in 10` trước khi áp, test xong `reload cancel`. Gỡ ACL khỏi cổng: `no ip access-group <tên> in`. Test bằng **VPC** (ping do chính router sinh ra không đi qua ACL chiều vào của SVI).

---

## 10. Việc còn lại (theo thứ tự đề xuất)

1. **Kiểm tra nhanh rồi lưu:** từ Management ping `.30.2`, `.10.11`, `.40.14`, `.40.16`, `.40.17`; `write memory` trên **mọi** thiết bị Cisco; đối chiếu `show ip access-lists` trên Core và `OUTSIDE_IN` trên Edge.
2. **SSH và syslog trên thiết bị Cisco** (mục 9, **người dùng nói chưa làm**). Kiểm tra SSH từ Management, kiểm tra syslog bằng `tcpdump -ni ens3 udp port 514` hoặc `nc -u -l 514`.
3. **Mở VLAN 88** trên trunk nhánh người dùng; áp VACL trên Access17 nếu chưa; xác nhận nhánh dưới Dist14.
4. **Quyết định cách cài gói khi không có Internet** (mục 7), kèm trả lời PNET đang chạy ở đâu; rồi cài Suricata, Docker/Python, ClamAV, dịch vụ web/mail/DNS.
5. **Quyết định cách IDS lấy lưu lượng:** Core e1/2 vừa là đường quản trị của Management Server vừa là cổng IDS nên Suricata chỉ thấy lưu lượng VLAN 40 nếu không có SPAN/mirror. Cần giải pháp (SPAN trên Core, cổng riêng, hoặc `ens5` làm cổng giám sát).
6. Cổng Quarantine Server → Management (tạm hoãn, xem mục 9).
7. Quyết định các điểm còn mở: dịch vụ thật USERS→SERVERS, vị trí IDS (VLAN 40 hay 50), có thay Edge bằng ASAv/pfSense hay không.
8. Viết Orchestrator (Listener, Executor Netmiko dùng template động, Dashboard Flask, AI Agent), quy trình Quarantine và khôi phục backup (rsync/cron).
9. `write memory` trên **mọi** thiết bị Cisco và Save lab trong PNET.
