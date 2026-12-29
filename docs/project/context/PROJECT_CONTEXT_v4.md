# PROJECT CONTEXT v4 — Isolation Defense Network (CSN 301)

> Phiên bản cập nhật tới ngày **16/11/2026** (khoảng 16:30 giờ Việt Nam). File này giúp bất kỳ AI nào nắm bối cảnh và tiếp tục hỗ trợ mà không cần hỏi lại từ đầu.
> Quy ước: **[ĐÃ XÁC NHẬN]** = người dùng đã chạy và gửi kết quả (ảnh/lệnh) hoặc tự khẳng định. **[ĐỀ XUẤT]** = AI đã thiết kế nhưng chưa có bằng chứng đã áp dụng. **[CHƯA RÕ]** = thiếu thông tin, cần hỏi lại. **(MỚI)** = thêm so với v3.

---

## TL;DR — đang ở đâu

- Nền mạng Layer 2/3 **chạy tốt**: VLAN, trunk, inter-VLAN routing, OSPF, NAT, DMZ. Hai lớp firewall trên Edge đã áp (có `matches`). VACL VLAN 10 đã áp trên Access16.
- **(MỚI) SSH và syslog trên thiết bị Cisco đã cấu hình xong.** SSH từ Management vào Core thành công; syslog về Management đã xác nhận từ Core, Edge, Dist13, Access16.
- **(MỚI) Lab tạm có Internet qua wifi** (ISP `192.168.1.68`, gateway `192.168.1.1`). Management và Web/Mail đã `apt` được. Wifi chỉ là tạm thời, nên **ưu tiên cài gói cần tải dữ liệu**.
- **(MỚI) Phần mềm:** Management xong; Web/Mail/DNS xong (nginx chạy `200 OK`); IDS đã cài Suricata 6.0.4 nhưng **chưa có luật**; Quarantine **chưa cài ClamAV**; Internal [CHƯA RÕ].
- **CHƯA làm:** VLAN 88 trên trunk nhánh người dùng; cấu hình Suricata và quyết định SPAN; Orchestrator; quyết định cổng Quarantine → Management (hoãn).

---

## 0. Hướng dẫn cho AI đọc file này

- Người dùng viết **tiếng Việt**, hãy trả lời bằng tiếng Việt. Họ là sinh viên làm đồ án nhóm 3 người, dựng lab trên **PNETLab** (truy cập qua địa chỉ `trycloudflare.com`, **[CHƯA RÕ]** PNET chạy ở đâu). Họ dán ảnh chụp terminal để debug, nên hãy yêu cầu **kết quả lệnh cụ thể** thay vì đoán.
- **(MỚI) Quy tắc do người dùng đặt:** khi AI **sắp hết token/ngữ cảnh**, hãy xuất một **file markdown** tóm tắt trạng thái dự án rồi **dừng lại nghỉ** (chu kỳ nghỉ) cho tới khi người dùng tiếp tục. AI không đọc được bộ đếm token chính xác, nên hãy làm khi hội thoại đã rất dài hoặc khi người dùng nhắc.
- Router/switch là **Cisco IOL** (cổng `Ethernet0/0`...). IOL **mất cấu hình chưa lưu** khi node stop/restart, luôn nhắc `write memory`. Trên IOL, **`ip routing` bật mặc định và không hiện trong `show running-config`**, nên `ip default-gateway` trên switch bị bỏ qua; phải dùng `ip route 0.0.0.0 0.0.0.0 <gateway>`. Gõ nhầm lệnh trong exec mode làm IOS dò DNS và treo; nên đặt `no ip domain-lookup`.
- Server là **Ubuntu Server 22.04** chạy QEMU trong PNET, card virtio tên **`ens3`, `ens4`...** (không phải `eth0`). Thông báo `blk_update_request ... dev fd0` và `ovsdb-server not running` là **vô hại** (ổ đĩa mềm ảo).
- Trong PNET, link chỉ lên khi **cả hai node đầu cuối đã start**. Đừng bấm **Wipe** (xóa đĩa), dùng **Stop**.
- Dây thực tế của người dùng **khác sơ đồ gốc** (mục 3).
- **Sai sót AI từng mắc, hãy tránh lặp lại:**
  1. Kết luận Dist15 cấu hình nhầm do dựa theo sơ đồ gốc.
  2. Gợi ý test `ping 8.8.8.8 source e0/1` trên Edge (nguồn `10.0.0.1` không nằm trong ACL NAT).
  3. Viết ACL quên cho ICMP tới chính gateway và gói trả lời về Orchestrator.
  4. Khẳng định `show running-config | include ip routing` rỗng nghĩa là routing tắt (sai).
  5. **(MỚI)** Đưa lệnh `apt install` mà không dặn `apt update` trước; đánh giá thấp thời gian `unattended-upgrades` giữ khóa; đưa danh sách lệnh cài đặt mà chưa lường trước lỗi lệch đồng hồ.

---

## 1. Đề tài (từ proposal)

**Tên:** Design of Internal Network with Isolation Defense Mechanism and Centralized Orchestrator
**Môn:** CSN 301, Eastern International University. **Giảng viên hướng dẫn:** Dr. Phan Van Vinh.

**Bốn pha Isolation Defense:** (1) Phát hiện: VLAN segmentation, DMZ, IDS/IPS (Suricata/Snort); (2) Cô lập: VACL + firewall hai lớp; (3) Quét và diệt malware qua **Quarantine VLAN**; (4) Khôi phục dữ liệu từ bản backup sạch.

**Hai lớp firewall:** (1) lọc Internet → DMZ; (2) chặn mọi kết nối **do DMZ khởi tạo** vào mạng nội bộ.

**Orchestrator** (Docker/Ubuntu VM, Python) ở Management Zone: Listener (Syslog UDP 514 + REST API), AI Agent (OpenAI/Gemini + rule-based, có human-in-the-loop), Executor (Paramiko/Netmiko SSH đẩy VACL/ACL/quarantine), Dashboard (Flask).

**Kiến trúc:** 3 tầng Core–Distribution–Access, có DMZ, Quarantine VLAN, Management Zone. Giao thức: VLAN, inter-VLAN routing, VACL, ACL, NAT/PAT, OSPF.

---

## 2. Kế hoạch VLAN và IP (đã chốt)

> **Quyết định của người dùng:** gộp VLAN 40 và VLAN 99. Giữ **VLAN 40 (MANAGEMENT)**, bỏ VLAN 99.

| VLAN | Tên | Subnet | Gateway | Nằm ở |
|---|---|---|---|---|
| 10 | USERS | 192.168.10.0/24 | .10.1 | SVI trên Core |
| 20 | SERVERS | 192.168.20.0/24 | .20.1 | SVI trên Core |
| 30 | DMZ | 192.168.30.0/24 | .30.1 | **Edge Router e0/2** |
| 40 | MANAGEMENT | 192.168.40.0/24 | .40.1 | SVI trên Core (Orchestrator + quản trị switch) |
| 50 | SECURITY | 192.168.50.0/24 | .50.1 | SVI trên Core, chưa có cổng nên luôn down (bình thường) |
| 88 | QUARANTINE | 192.168.88.0/24 | .88.1 | SVI trên Core |

**Link routed:** Core e0/0 `10.0.0.2/30` ↔ Edge e0/1 `10.0.0.1/30` (OSPF area 0). Edge e0/0 `10.255.0.2/30` ↔ ISP e0/1 `10.255.0.1/30`. **(MỚI)** ISP e0/0 `192.168.1.68/24` (IP tĩnh, mạng wifi), gateway `192.168.1.1`; dải này không trùng dải lab.

**IP quản trị (VLAN 40):** Core `.40.1`; Management Server `.40.10`; IDS (`br0`) `.40.11`; Dist13/14/15 = `.40.13/.14/.15`; Access16/17/18 = `.40.16/.17/.18`; Quarantine Switch `.40.88`. DMZ Switch: `192.168.30.2`.

**Máy đầu cuối:** VPC `192.168.10.11`, VPC6 `.12`, VPC7 `.13`; Internal/Backup `192.168.20.10`; Web/Mail/DNS `192.168.30.10`; Management `192.168.40.10`; IDS `192.168.40.11`; Quarantine `192.168.88.10`.

---

## 3. Sơ đồ vật lý (PNET)

Outside Network (cloud) → ISP → Edge → Core L3, kèm DMZ Switch, Dist13/14/15, Access16/17/18, Quarantine Switch, IDS (Suricata), Management Server, các VPC và server.

| Cổng Core | Nối tới | `allowed vlan` |
|---|---|---|
| e0/0 | Edge e0/1 (routed, `no switchport`) | – |
| e0/1 | Dist Switch15 | **20,40** [ĐÃ XÁC NHẬN] |
| e0/2 | Dist Switch14 | 10,40 [ĐÃ XÁC NHẬN] |
| e0/3 | Dist Switch13 | 10,40 [ĐÃ XÁC NHẬN] |
| e1/0 | Quarantine Switch e0/1 | 40,88 [ĐÃ XÁC NHẬN] |
| e1/2 | IDS (Management Server nằm sau IDS) | access VLAN 40 |

Edge: e0/0 → ISP, e0/1 → Core, e0/2 → DMZ Switch e0/0. DMZ Switch e0/1 → Web/Mail/DNS server.

**Dây thực tế khác sơ đồ gốc:** Dist15 → **Access18 → Internal/Backup Server (VLAN 20)** (sơ đồ gốc là Dist14 → Access18). Nhánh dưới Dist14 (Access17/VPC7, VLAN 10) **[CHƯA RÕ]**. Quy tắc: `allowed vlan` mỗi trunk phải khớp VLAN của cả nhánh bên dưới.

---

## 4. Cấu hình nền của thiết bị mạng

Hostname: `CoreSwitch`, `Edge_Router`, `ISP_ROUTER`, `DMZ_Switch`.

**Core:** `ip routing`; VLAN 10/20/40/50/88; SVI `Vlan10 .10.1`, `Vlan20 .20.1`, `Vlan40 .40.1`, `Vlan50 .50.1`, `Vlan88 .88.1`; e0/0 `no switchport` `10.0.0.2/30`; trunk dot1q như bảng mục 3; e1/2 access VLAN 40; OSPF 1 (router-id 2.2.2.2, `passive-interface default`, `no passive-interface Ethernet0/0`, `network 10.0.0.0 0.0.0.3 area 0`, `network 192.168.0.0 0.0.255.255 area 0`).

**Edge:** e0/0 `10.255.0.2/30` (`ip nat outside`), e0/1 `10.0.0.1/30` và e0/2 `192.168.30.1/24` (`ip nat inside`); `ip route 0.0.0.0 0.0.0.0 10.255.0.1`; `ip nat inside source list NAT_INSIDE interface Ethernet0/0 overload` (ACL `permit 192.168.0.0 0.0.255.255`); OSPF 1 (router-id 1.1.1.1, chỉ e0/1 active, `default-information originate`).

**ISP:** e0/1 `10.255.0.1/30` (`ip nat inside`); e0/0 `192.168.1.68/24` (`ip nat outside`); `access-list 10 permit 10.255.0.0 0.0.0.3`; `ip nat inside source list 10 interface Ethernet0/0 overload`; **default route đúng: một dòng `ip route 0.0.0.0 0.0.0.0 192.168.1.1`**. Phát hiện **(MỚI)**: ISP từng có **4 default route** (`Ethernet0/0`, `10.0.137.1`, `192.168.1.1`, `dhcp`), hai trong số đó cùng hoạt động và chia tải, gây ping `8.8.8.8` chỉ thông 2/5 đến 3/5. Cần gỡ ba dòng thừa (`no ip route 0.0.0.0 0.0.0.0 Ethernet0/0`, `... 10.0.137.1`, `... dhcp`). **[CHƯA RÕ]** đã gỡ chưa, nhưng Management và Web đã ping được `google.com`.

**Switch L2** (mẫu Dist13): `vtp mode transparent`; VLAN 10 và 40; e0/0 (lên Core) và e0/1 (xuống Access) trunk dot1q `allowed vlan 10,40`; `interface Vlan40 192.168.40.13/24`; `ip route 0.0.0.0 0.0.0.0 192.168.40.1` (**người dùng đã thêm cho mọi switch**; DMZ Switch dùng `via 192.168.30.1`).

| Switch | VLAN dữ liệu | `allowed vlan` | IP Vlan40 |
|---|---|---|---|
| Dist13, Access16 | 10 | 10,40 | .13, .16 |
| Dist14, Access17 | 10 (chưa rõ nhánh) | 10,40 | .14, .17 |
| Dist15, Access18 | 20 | 20,40 | .15, .18 |
| Quarantine Switch | 88 | 88,40 | .88 |
| DMZ Switch | 30 | access VLAN 30 | SVI Vlan30 `192.168.30.2` |

Cổng người dùng/server trên Access: `switchport mode access`, `access vlan <10|20>`, `spanning-tree portfast`.

**IDS (netplan bridge):** `ens3` (nối Management Server) và `ens4` (nối Core e1/2) nằm trong `br0` `192.168.40.11/24`, default route `via 192.168.40.1`, `stp: false`; `ens5` bỏ trống. Image `linux-ubuntu-22.04-idsai`, 1 CPU, 1024 MB RAM (nên tăng lên 2 CPU, từ 2048 MB), Qemu options `-boot order=cd`.

**Netplan server một card:** `ens3` có `addresses: [<IP>/24]`, `routes: - to: 0.0.0.0/0 via <gateway>`, `nameservers: addresses: [8.8.8.8, 1.1.1.1]` (**(MỚI)** thêm DNS khi có Internet). Người dùng chỉ có `/etc/netplan/50-cloud-init.yaml` và đã tắt cloud-init network bằng `/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg` (`network: {config: disabled}`).

---

## 5. Quản trị và log (MỚI, đã cấu hình [ĐÃ XÁC NHẬN])

Người dùng báo **SSH và syslog đã cấu hình xong** trên các thiết bị Cisco, theo mẫu dưới (**[CHƯA RÕ]** chính xác từng thiết bị):

```
ip domain-name lab.local
username orchestrator privilege 15 secret <mật khẩu>
crypto key generate rsa modulus 2048
ip ssh version 2
ip access-list standard MGMT_SSH / permit host 192.168.40.10
line vty 0 15 / login local / transport input ssh / access-class MGMT_SSH in
service timestamps log datetime msec
logging host 192.168.40.10
logging trap informational
logging source-interface <Vlan40 | Ethernet0/1 trên Edge | Vlan30 trên DMZ Switch>
```

**Kết quả đã xác nhận:**
- SSH từ Management Server vào Core thành công (thoát bằng `exit`/`logout`).
- `tcpdump -ni ens3 udp port 514` trên Management thấy `SYSLOG local7.notice` từ `192.168.40.1` (Core), `10.0.0.1` (Edge, đi qua định tuyến), `192.168.40.13` (Dist13), `192.168.40.16` (Access16).
- **Chưa xác nhận:** DMZ Switch (cần `matches` tăng ở dòng 10 của `DMZ_IN`), Dist14/15, Access17/18, Quarantine Switch, SSH tới các thiết bị còn lại.
- Lưu ý: IOL đời cũ có thể bị OpenSSH Ubuntu 22.04 từ chối; khi đó thêm `-o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa`. Paramiko/Netmiko có thể gặp lỗi tương tự.
- Dùng `sudo timeout 60 tcpdump ...` hoặc `-c 20` để tcpdump tự dừng (người dùng từng bị kẹt terminal vì tcpdump chạy mãi).

---

## 6. Rule bảo mật

**Giới hạn:** ACL Cisco là stateless; dùng `established` cho TCP và rule theo cổng nguồn cho DNS/ICMP. Firewall thật (ASAv/pfSense) mới stateful.

### Ma trận chính sách [ĐỀ XUẤT]

| Từ ↓ / Đến → | USERS 10 | SERVERS 20 | DMZ 30 | MGMT 40 | QUAR 88 | Internet |
|---|---|---|---|---|---|---|
| **USERS 10** | Chặn (VACL) | ICMP, TCP 80/443 | Web/Mail/DNS | Chỉ syslog | Chặn | Cho phép |
| **SERVERS 20** | Chỉ trả lời | – | Chặn | Trả lời, syslog | Chặn | Chặn |
| **DMZ 30** | Chỉ trả lời | Chỉ trả lời | – | Chỉ trả lời (+ngoại lệ syslog) | Chặn | Cho phép |
| **MGMT 40** | Cho phép | Cho phép | Cho phép | – | Cho phép | Cho phép |
| **QUAR 88** | Chặn | Chặn | Chặn | Chỉ tới Orchestrator | – | Chỉ Quarantine Server |
| **Internet** | Chặn | Chặn | Chỉ 80/443/25/53 | Chặn | Chặn | – |

### ACL trên Edge, đã áp [ĐÃ XÁC NHẬN qua ảnh `show ip access-lists`]

```
ip access-list extended INTERNAL_IN          (e0/1, in)
 10 permit ospf any any                       ! bắt buộc
 20 permit tcp host 192.168.40.10 192.168.30.0 0.0.0.255 eq 22
 30-70 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq www/443/smtp/pop3/143
 80 permit udp ... eq domain | 90 permit tcp ... eq domain
 100 permit icmp 192.168.0.0 0.0.255.255 192.168.30.0 0.0.0.255 echo     ! TẠM THỜI để test
 110 deny ip any 192.168.30.0 0.0.0.255 log
 120 permit ip any any

ip access-list extended DMZ_IN               (e0/2, in)
 5   permit icmp 192.168.30.0 0.0.0.255 host 192.168.30.1
 10  permit udp host 192.168.30.2 host 192.168.40.10 eq syslog             ! ngoại lệ syslog
 20  permit tcp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 established
 30  permit icmp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 echo-reply
 40  permit udp host 192.168.30.10 eq domain 192.168.0.0 0.0.255.255
 50  deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 log            ! lớp firewall 2
 60  deny ip 192.168.30.0 0.0.0.255 10.0.0.0 0.0.0.3 log
 70  permit ip 192.168.30.0 0.0.0.255 any
```

`OUTSIDE_IN` (lớp 1, e0/0 in; đích là IP ngoài `10.255.0.2` vì ACL chạy trước NAT) và bốn dòng static PAT DMZ: **[CHƯA RÕ]** trạng thái. Nội dung đề xuất: cho vào TCP 80/443/25, UDP 53 tới `10.255.0.2`; cho gói trả lời (`tcp established`, `udp eq 53`, ICMP echo-reply/unreachable/time-exceeded); `deny ip any any log`. **Lưu ý:** ACL này **chặn UDP 123 (NTP)** trả về nếu thiếu dòng cho phép, một khả năng khiến NTP không đồng bộ.

Bằng chứng báo cáo: sau khi thêm default route trên DMZ Switch, Management ping `192.168.30.2` thông; DMZ Switch ping `192.168.40.10` **không thông** và dòng `50 deny` có `matches` tăng (lớp firewall 2 hoạt động).

### Core: ACL trên SVI [ĐỀ XUẤT, người dùng báo đã áp, **[CHƯA RÕ]** chi tiết]

`USERS_IN` (Vlan10), `SERVERS_IN` (Vlan20), `MGMT_IN` (Vlan40), `QUAR_IN` (Vlan88), đều `ip access-group <tên> in`. Nguyên tắc như ma trận trên. **Không** áp ACL lên Core e0/0. Các dòng cần chèn đầu ACL (đã gợi ý, trạng thái chưa rõ):

```
USERS_IN   3 permit icmp 192.168.10.0 0.0.0.255 host 192.168.40.10 echo-reply
USERS_IN   4 permit tcp  192.168.10.0 0.0.0.255 host 192.168.40.10 established
SERVERS_IN 5 permit icmp 192.168.20.0 0.0.0.255 host 192.168.20.1
MGMT_IN    5 permit icmp 192.168.40.0 0.0.0.255 host 192.168.40.1
QUAR_IN    5 permit icmp 192.168.88.0 0.0.0.255 host 192.168.88.1
```

**(MỚI) ACL tạm cho Internet** (để cài gói; **gỡ sau khi cài xong**): `MGMT_IN 4 permit ip host 192.168.40.11 any` (IDS), `SERVERS_IN 4 permit ip host 192.168.20.10 any` (Internal), `QUAR_IN 4 permit ip host 192.168.88.10 any` (Quarantine). Theo thiết kế, Quarantine Server luôn được ra TCP 80/443 và UDP 53 (để cập nhật antivirus): `QUAR_IN 6/7/8 permit tcp host 192.168.88.10 any eq 80 / eq 443`, `permit udp host 192.168.88.10 any eq 53`; **kiểm tra trước khi gỡ dòng tạm.** Khi gỡ: `no 4` trong từng ACL rồi `write memory`. Vì dòng này chưa rõ đã gỡ chưa, **phải kiểm tra lại.**

**Cổng Quarantine → Management:** người dùng tạm hoãn. Phân tích AI: ưu tiên **pull** (Orchestrator SSH sang Quarantine Server TCP 22, không cần sửa ACL) và syslog UDP 514 (đã có). Nếu cần Quarantine đẩy kết quả qua REST: chỉ mở **một cổng cho đúng một máy nguồn** (`8 permit tcp host 192.168.88.10 host 192.168.40.10 eq <cổng>`), không mở cho cả `/24` vì VLAN 88 còn chứa máy nhiễm.

### VACL: cô lập máy trong cùng VLAN 10 (đã áp trên Access16; Access17 [CHƯA RÕ])

```
ip access-list extended INTRA_VLAN10
 deny ip any host 192.168.10.1
 deny ip host 192.168.10.1 any
 permit ip 192.168.10.0 0.0.0.255 192.168.10.0 0.0.0.255    ! "permit" = khớp để drop
vlan access-map VLAN10_ISOLATION 10 / match ip address INTRA_VLAN10 / action drop
vlan access-map VLAN10_ISOLATION 20 / action forward
vlan filter VLAN10_ISOLATION vlan-list 10
```
Gỡ khẩn cấp: `no vlan filter VLAN10_ISOLATION vlan-list 10`. Sau khi áp, VPC ping VPC6 **không thông, đúng thiết kế**.

### Rule động cho Executor (template Netmiko) [ĐỀ XUẤT]

Inventory VLAN 10: VPC `.10.11` ở Access16 e0/1; VPC6 `.10.12` ở Access16 e0/2; VPC7 `.10.13` ở Access17 e0/1.

```
! Trên switch nơi máy cắm
ip access-list extended ISOLATE_192_168_10_11
 permit ip host 192.168.10.11 any
 permit ip any host 192.168.10.11
vlan access-map VLAN10_ISOLATION 5 / match ip address ISOLATE_192_168_10_11 / action drop
interface Ethernet0/1 / switchport access vlan 88
! Trên Core
ip access-list extended USERS_IN / 5 deny ip host 192.168.10.11 any log
```
Rollback: đưa cổng về VLAN 10, `no vlan access-map VLAN10_ISOLATION 5`, `no ip access-list extended ISOLATE_...`, `no 5` trong `USERS_IN`.

> **Điều kiện bắt buộc, [CHƯA LÀM]:** để chuyển cổng sang VLAN 88, phải tạo VLAN 88 và `switchport trunk allowed vlan add 88` trên toàn đường Access → Dist → Core cho nhánh người dùng (Core e0/3 và e0/2; Dist13/14; Access16/17). Cách test: chuyển tạm cổng của một VPC sang VLAN 88, đặt `ip 192.168.88.50/24 192.168.88.1`, ping `192.168.88.10`, rồi trả lại VLAN 10.

---

## 7. (MỚI) Tình trạng server và phần mềm

| Node | hostname | IP | Phần mềm | Trạng thái |
|---|---|---|---|---|
| Management | `managementserver` | 192.168.40.10 | venv `~/orch-venv` có netmiko 4.8.0, paramiko 5.1.0, flask, requests, **openai**; `docker.io` 29.1.3; `python3-pip python3-venv git tcpdump sqlite3 net-tools` | **Xong** [ĐÃ XÁC NHẬN]. Orchestrator chưa viết |
| Web/Mail/DNS | `serviceserver` | 192.168.30.10 | `nginx` 1.18 (curl `200 OK`), `postfix`, `dovecot-imapd`, `dovecot-pop3d`, `bind9` | Đã cài [ĐÃ XÁC NHẬN nginx]; cấu hình mail/DNS **chưa làm**. `needrestart` báo nên reboot để nạp kernel/thư viện mới (không gấp) |
| IDS | `ids` | 192.168.40.11 (`br0`) | `suricata` 6.0.4, `jq`, `tcpdump`, `ethtool` | Đã cài [ĐÃ XÁC NHẬN]. **`suricata -T` cảnh báo `SC_ERR_NO_RULES: No rule files match /etc/suricata/rules/suricata.rules`**, tức chưa có luật |
| Quarantine | `quarantineserver` | 192.168.88.10 | – | **ClamAV chưa cài** [ĐÃ XÁC NHẬN] |
| Internal/Backup | `itserver` | 192.168.20.10 | – | [CHƯA RÕ] `rsync rsnapshot` đã cài chưa |

Kết quả ping từ Management [ĐÃ XÁC NHẬN]: thông tới IDS, Dist13, Access18, Quarantine Switch, Internal, Web, Quarantine Server. Tài khoản đăng nhập là tài khoản tạo lúc cài (mật khẩu không ghi vào file).

**Việc IDS cần làm tiếp (Suricata chưa có luật):**
```
ls -l /var/lib/suricata/rules/ /etc/suricata/rules/
sudo suricata-update
```
`suricata-update` tải luật ET Open qua HTTPS, cần Internet cho IDS (ACL tạm ở mục 6). Trên Ubuntu 22.04, `suricata-update` mặc định ghi ra `/var/lib/suricata/rules/suricata.rules` trong khi `suricata.yaml` có thể trỏ `/etc/suricata/rules`; nếu luật đã tải mà cảnh báo vẫn còn, dùng `sudo suricata-update -o /etc/suricata/rules` hoặc sửa `default-rule-path` trong `suricata.yaml`. Sau đó `sudo suricata -T -c /etc/suricata/suricata.yaml` phải báo cấu hình hợp lệ. **[CHƯA RÕ]** `suricata-update` đã chạy chưa (kết quả bị `fd0` nhiễu che mất).

**Quarantine cần làm tiếp:**
```
sudo DEBIAN_FRONTEND=noninteractive apt -o Acquire::Retries=5 install -y clamav clamav-daemon
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
```
Thử bằng chuỗi EICAR: tạo file chứa `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*` rồi `clamscan <file>`, phải thấy `Eicar-Signature FOUND`. `rkhunter` là tùy chọn (`--no-install-recommends`).

**Internal:** `sudo apt install -y rsync rsnapshot` (khôi phục "trước thời điểm nhiễm" cần backup nhiều phiên bản).

---

## 8. (MỚI) Quy trình cài gói trên mỗi máy (đã rút ra từ các lỗi thực tế)

Làm **đúng thứ tự**, vì từng bước từng gây lỗi:

1. **Mở Internet tạm** trên Core nếu là IDS, Internal (mục 6). Thêm `nameservers` vào netplan, rồi `ping -c 3 google.com`.
2. **Kiểm tra giờ:** `date`, `timedatectl`. Nếu `Local time` lệch `RTC time`, dùng `sudo hwclock --hctosys`; nếu cả RTC sai, `sudo timedatectl set-ntp false` rồi `sudo timedatectl set-time "YYYY-MM-DD HH:MM:SS"` (UTC = giờ máy bạn trừ 7 tiếng). Lệch giờ gây `E: Release file ... is not valid yet`.
3. **Tắt tác vụ nền của apt:** `sudo systemctl stop apt-daily.service apt-daily-upgrade.service`; `sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer`; `ps aux | grep unattended-upgrade`. Chỉ được thấy `unattended-upgrade-shutdown --wait-for-signal` (tiến trình canh gác, **đừng kill**). Nếu thấy `--download-only` thì `sudo kill <PID>` (an toàn). Đổi giờ đột ngột làm `unattended-upgrades` tự chạy tải 262 gói và giữ khóa `dpkg`.
4. **`sudo apt update`** (không được còn dòng `E:`). Nếu bị khóa, chờ hoặc dùng `while sudo fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock >/dev/null 2>&1; do sleep 5; done; sudo apt update`. **Đừng xóa file khóa.** Không cần `apt upgrade`.
5. **Cài gói** với `-o Acquire::Retries=5`. Lỗi `404 Not Found` khi tải gói nghĩa là danh sách gói cũ (quên bước 4).
6. `pip install` dùng `--default-timeout=120 --retries 10` (từng gặp `ReadTimeoutError` trên `files.pythonhosted.org` khi đường mạng bị tải nền chiếm).
7. Cài xong: gỡ dòng ACL tạm trên Core, `write memory`, **Save lab**, không Wipe node.

**Nhiễu `fd0`:** để dọn màn hình, `sudo dmesg -n 1`, hoặc gỡ hẳn: `sudo rmmod floppy; echo "blacklist floppy" | sudo tee /etc/modprobe.d/blacklist-floppy.conf`.

### Đồng hồ trôi trong lab [vấn đề mở]

Đồng hồ các node không ổn định: Web server từng chậm **6 ngày** (RTC đúng, đồng hồ hệ thống sai), `timedatectl` báo `NTP service: active` nhưng `System clock synchronized: no` (UDP 123 có thể bị chặn bởi `OUTSIDE_IN` hoặc đường ra mạng chập chờn). Sau khi đặt tay lúc 08:05 UTC, tới khoảng 09:27 UTC đồng hồ Web server chỉ chạy được tới 08:48 (**chậm khoảng 40 phút**). Hệ quả: log Suricata, ClamAV, switch khó đối chiếu giữa các nguồn. Hướng đề xuất: cho Management Server làm máy chủ giờ của lab (`chrony`) và trỏ switch/server về nó (`ntp server 192.168.40.10`), mở UDP 123 trong ACL tương ứng. **[CHƯA LÀM]**

---

## 9. Vấn đề Internet (cập nhật)

Lỗi ban đầu: ISP không nhận DHCP từ `Cloud_nat` lẫn `Management (Cloud0)`; một VPC thêm vào cùng đám mây cũng *can't find dhcp server*. AI kết luận lỗi ở lớp ảo hóa (card mạng VM chặn MAC lạ hoặc NAT/DHCP không chạy). **(MỚI)** Khi có wifi, người dùng đặt ISP e0/0 `192.168.1.68/24` tĩnh, gateway `192.168.1.1`; lab ra Internet được nhưng ban đầu ping chập chờn (2/5 đến 3/5) do ISP có nhiều default route. Management và Web ping được `google.com` và `apt` chạy được. Wifi chỉ là **tạm thời**.

---

## 10. Việc còn lại (theo thứ tự đề xuất)

**Cần Internet, làm trước khi mất wifi:**
1. IDS: `sudo suricata-update` (và sửa đường dẫn luật nếu cần), kiểm tra `suricata -T`.
2. Quarantine: cài ClamAV, `freshclam`, thử EICAR.
3. Internal: `rsync rsnapshot` (nếu chưa).
4. Gỡ ACL tạm trên Core, `write memory`.

**Không cần Internet:**
5. `write memory` trên **mọi** thiết bị Cisco; thêm `no ip domain-lookup`.
6. Xác nhận syslog và SSH còn lại (Edge qua `DMZ_IN` dòng 10, Dist14/15, Access17/18, Quarantine Switch).
7. Mở VLAN 88 trên trunk nhánh người dùng; test; áp VACL Access17; xác nhận nhánh Dist14; đối chiếu ACL Core và `OUTSIDE_IN`.
8. Quyết định cách IDS thấy lưu lượng: Core e1/2 vừa là đường quản trị cho Management Server vừa là cổng IDS nên Suricata chỉ thấy lưu lượng VLAN 40. Hướng gọn: nối `ens5` của IDS vào một cổng Core còn trống và đặt làm đích SPAN (`monitor session`); cấu hình `HOME_NET`, `af-packet` trong `suricata.yaml`, và chuyển cảnh báo về Orchestrator qua syslog UDP 514.
9. Thêm một **node Ubuntu vào VLAN 10** để giả lập máy nhiễm (VPC của PNET chỉ ping được).
10. Viết **Orchestrator**: Listener (nhận syslog UDP 514, đọc cảnh báo Suricata, lọc `%SEC-6-IPACCESSLOGP`, ghi SQLite), AI Agent (rule-based trước, có bước người duyệt), Executor (Netmiko, template động ở mục 6, bảng ánh xạ IP → switch → cổng), Dashboard (Flask). Port 514 cần quyền root hoặc `setcap`.
11. Quy trình Quarantine (quét nhanh/sâu bằng ClamAV), backup và khôi phục (rsync/rsnapshot), cổng Quarantine → Management (hoãn).
12. Kịch bản thử trọn vòng (nhiễm → phát hiện → cô lập → quét → khôi phục), đo thời gian, thu bằng chứng (`show access-lists` có `matches`, ảnh log); xóa rule tạm (ICMP trong `INTERNAL_IN`, ACL Internet tạm).
13. Quyết định còn mở: dịch vụ thật USERS→SERVERS (hiện giả định 80/443), IDS ở VLAN 40 hay 50, có thay Edge bằng ASAv/pfSense hay không, nguồn giờ chung cho lab.
14. `write memory` toàn bộ, Save và export lab, cập nhật file này.
