# PROJECT CONTEXT — Isolation Defense Network (CSN 301)

> File này tóm tắt toàn bộ bối cảnh và những gì đã làm tới ngày **01/11/2026**, để bất kỳ AI nào đọc xong cũng tiếp tục hỗ trợ được mà không cần hỏi lại từ đầu.
> Quy ước: mục nào ghi **[ĐÃ XÁC NHẬN]** là người dùng đã chạy và gửi kết quả. Mục ghi **[ĐỀ XUẤT]** là AI đã thiết kế nhưng chưa có bằng chứng đã áp dụng.

---

## 0. Hướng dẫn cho AI đọc file này

- Người dùng viết **tiếng Việt**, hãy trả lời bằng tiếng Việt.
- Người dùng là sinh viên làm đồ án nhóm 3 người, dựng lab trên **PNETLab**. Họ dán cấu hình/ảnh chụp terminal để nhờ debug, nên hãy yêu cầu **kết quả lệnh `show` cụ thể** thay vì đoán.
- Thiết bị là **Cisco IOL** (tên cổng dạng `Ethernet0/0`, `Ethernet1/0`), không phải IOSv. Một số lệnh có thể khác (ví dụ `switchport trunk encapsulation dot1q` có thể báo lỗi trên image chỉ hỗ trợ dot1q, khi đó bỏ dòng đó).
- IOL **mất cấu hình chưa lưu** khi node bị stop/restart. Luôn nhắc `write memory`.
- Trong PNET, link chỉ lên khi **cả hai node đầu cuối đã được start**.
- Sơ đồ ban đầu và dây thực tế của người dùng **có chỗ khác nhau** (xem mục 3). Đừng giả định, hãy xác nhận bằng `show interfaces trunk` / `show cdp neighbors` nếu có.

---

## 1. Đề tài (từ proposal)

**Tên:** Design of Internal Network with Isolation Defense Mechanism and Centralized Orchestrator
**Môn:** CSN 301, Eastern International University. **Giảng viên hướng dẫn:** Dr. Phan Van Vinh.

**Bốn pha Isolation Defense:**
1. Phát hiện: VLAN segmentation, DMZ, IDS/IPS (Suricata/Snort).
2. Cô lập: VACL (cô lập máy trong cùng VLAN) + firewall hai lớp.
3. Quét và diệt malware qua **Quarantine VLAN**.
4. Khôi phục dữ liệu từ bản backup sạch trước thời điểm nhiễm.

**Hai lớp firewall theo proposal:**
- Lớp 1: lọc Internet → DMZ.
- Lớp 2: chặn mọi kết nối **do DMZ khởi tạo** vào mạng nội bộ.

**Orchestrator** (Docker/Ubuntu VM chạy Python) đặt ở Management Zone, gồm: Listener (Syslog UDP 514 + REST API), AI Agent (OpenAI/Gemini + rule-based, có human-in-the-loop), Executor (Paramiko/Netmiko SSH vào thiết bị Cisco để đẩy VACL/ACL/quarantine), Dashboard (Flask).

**Kiến trúc:** 3 tầng Core–Distribution–Access, có DMZ, Quarantine VLAN, Management Zone. Giao thức: VLAN, inter-VLAN routing, VACL, ACL, NAT/PAT, OSPF.

---

## 2. Kế hoạch VLAN và IP (đã chốt)

> **Quyết định của người dùng:** gộp VLAN 40 và VLAN 99 làm một. Giữ lại **VLAN 40 (MANAGEMENT)**, bỏ hẳn VLAN 99.

| VLAN | Tên | Subnet | Gateway | Nằm ở |
|---|---|---|---|---|
| 10 | USERS | 192.168.10.0/24 | 192.168.10.1 | SVI trên Core |
| 20 | SERVERS | 192.168.20.0/24 | 192.168.20.1 | SVI trên Core |
| 30 | DMZ | 192.168.30.0/24 | 192.168.30.1 | **Edge Router e0/2** (không phải Core) |
| 40 | MANAGEMENT | 192.168.40.0/24 | 192.168.40.1 | SVI trên Core (Orchestrator + quản trị switch) |
| 50 | SECURITY | 192.168.50.0/24 | 192.168.50.1 | SVI trên Core (chưa có cổng nào, SVI luôn down, bình thường) |
| 88 | QUARANTINE | 192.168.88.0/24 | 192.168.88.1 | SVI trên Core |

**Link routed:**
- Core e0/0 `10.0.0.2/30` ↔ Edge e0/1 `10.0.0.1/30` (chạy OSPF area 0).
- Edge e0/0 `10.255.0.2/30` ↔ ISP e0/1 `10.255.0.1/30`.
- ISP e0/0 `10.0.137.2/24` ra cloud PNET (gateway cloud `10.0.137.1`).

**IP thiết bị quản trị (VLAN 40):**

| Thiết bị | IP |
|---|---|
| Core SVI | 192.168.40.1 |
| Management Server (Orchestrator) | 192.168.40.10 |
| IDS (Suricata, bridge `br0`) | 192.168.40.11 |
| Dist13 / Dist14 / Dist15 | 192.168.40.13 / .14 / .15 |
| Access16 / Access17 / Access18 | 192.168.40.16 / .17 / .18 |
| Quarantine Switch | 192.168.40.88 |
| DMZ Switch | 192.168.30.2 (quản trị qua VLAN 30, vì Edge không có VLAN 40) |

**IP máy đầu cuối (đã quy hoạch, chưa cấu hình):**

| Máy | IP | Gateway |
|---|---|---|
| VPC, VPC6, VPC7 | 192.168.10.11, .12, .13 /24 | 192.168.10.1 |
| Internal/Backup Server | 192.168.20.10/24 | 192.168.20.1 |
| Web/Mail/DNS Server | 192.168.30.10/24 | 192.168.30.1 |
| Management Server | 192.168.40.10/24 | 192.168.40.1 |
| IDS | 192.168.40.11/24 | 192.168.40.1 |
| Quarantine Server | 192.168.88.10/24 | 192.168.88.1 |

---

## 3. Sơ đồ vật lý (PNET)

Thiết bị: Outside Network (cloud) → ISP Router → Edge Router → Core Switch L3, kèm DMZ Switch, Dist13/14/15, Access16/17/18, Quarantine Switch, IDS (Suricata), Management Server, các VPC và server.

**Cổng Core (theo sơ đồ gốc và kết quả `show interfaces trunk`):**

| Cổng Core | Nối tới | `allowed vlan` quan sát được |
|---|---|---|
| e0/0 | Edge e0/1 (routed, `no switchport`) | – |
| e0/1 | Dist Switch15 | **20,40** [ĐÃ XÁC NHẬN] |
| e0/2 | Dist Switch14 | 10,40 [ĐÃ XÁC NHẬN] |
| e0/3 | Dist Switch13 | 10,40 [ĐÃ XÁC NHẬN] |
| e1/0 | Quarantine Switch e0/1 | 40,88 [ĐÃ XÁC NHẬN] |
| e1/2 | IDS e1 (Management Server nằm sau IDS qua IDS e0) | access VLAN 40 |

**Edge:** e0/0 → ISP, e0/1 → Core, e0/2 → DMZ Switch e0/0 (gateway DMZ). DMZ Switch e0/1 → Web/Mail/DNS server.

**Chỗ dây thực tế khác sơ đồ gốc (đã gây nhầm lẫn một lần):**
- Sơ đồ gốc: Dist15 → Access17 → VPC7; Dist14 → Access18 → Internal Server.
- **Dây thực tế của người dùng:** Dist15 → **Access18 → Internal/Backup Server (VLAN 20)**, nên Dist15 mang VLAN 20,40.
- Nhánh dưới Dist14 (Access17/VPC7, VLAN 10) **chưa được xác nhận rõ**. Trunk Core e0/2 đang mang 10,40.
- Quy tắc để khỏi nhầm: `allowed vlan` trên mỗi trunk phải khớp VLAN của cả nhánh bên dưới.

---

## 4. Cấu hình nền (đã áp dụng, mạng cơ bản đã chạy)

### Core Switch (`CoreSwitch`)

```
ip routing
vtp mode transparent
vlan 10 / 20 / 40 / 50 / 88   (name USERS / SERVERS / MANAGEMENT / SECURITY / QUARANTINE)
interface Vlan10  192.168.10.1/24 | Vlan20 192.168.20.1/24 | Vlan40 192.168.40.1/24
interface Vlan50  192.168.50.1/24 | Vlan88 192.168.88.1/24     (đều no shutdown)
interface Ethernet0/0
 no switchport
 ip address 10.0.0.2 255.255.255.252
interface Ethernet0/1  trunk dot1q, allowed vlan 20,40   (Dist15)
interface Ethernet0/2  trunk dot1q, allowed vlan 10,40   (Dist14)
interface Ethernet0/3  trunk dot1q, allowed vlan 10,40   (Dist13)
interface Ethernet1/0  trunk dot1q, allowed vlan 40,88   (Quarantine Switch)
interface Ethernet1/2  access vlan 40, portfast          (IDS / Mgmt Server)
router ospf 1
 router-id 2.2.2.2
 passive-interface default
 no passive-interface Ethernet0/0
 network 10.0.0.0 0.0.0.3 area 0
 network 192.168.0.0 0.0.255.255 area 0
```

### Edge Router (`Edge_Router`)

```
interface Ethernet0/0   description to ISP;  ip address 10.255.0.2 255.255.255.252; ip nat outside
interface Ethernet0/1   ip address 10.0.0.1 255.255.255.252; ip nat inside
interface Ethernet0/2   ip address 192.168.30.1 255.255.255.0; ip nat inside
ip route 0.0.0.0 0.0.0.0 10.255.0.1
ip access-list standard NAT_INSIDE
 permit 192.168.0.0 0.0.255.255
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
interface Ethernet0/0  description TO_PNET_CLOUD; ip address 10.0.137.2 255.255.255.0; ip nat outside
interface Ethernet0/1  description TO_EDGE_ROUTER; ip address 10.255.0.1 255.255.255.252; ip nat inside
ip route 0.0.0.0 0.0.0.0 10.0.137.1          ! CHỈ giữ MỘT default route
access-list 10 permit 10.255.0.0 0.0.0.3
ip nat inside source list 10 interface Ethernet0/0 overload
```

Cấu hình ISP này do **một AI khác** hướng dẫn, người dùng dán lại và đối chiếu. NAT/ACL đúng. Phát hiện ban đầu có ba default route (`Ethernet0/0`, `10.0.137.1`, `dhcp`); hai dòng thừa cần xóa (`no ip route 0.0.0.0 0.0.0.0 Ethernet0/0` và `... dhcp`).

### Switch L2 (mẫu, đổi VLAN/IP theo bảng)

```
hostname Dist13
vtp mode transparent
vlan 10 / name USERS ;  vlan 40 / name MANAGEMENT
interface Ethernet0/0   (lên Core)      trunk dot1q, allowed vlan 10,40
interface Ethernet0/1   (xuống Access)  trunk dot1q, allowed vlan 10,40
interface Vlan40 / ip address 192.168.40.13 255.255.255.0 / no shutdown
ip default-gateway 192.168.40.1
```

| Switch | VLAN dữ liệu | `allowed vlan` | IP Vlan40 |
|---|---|---|---|
| Dist13, Access16 | 10 | 10,40 | .13, .16 |
| Dist14, Access17 | 10 (chưa xác nhận) | 10,40 | .14, .17 |
| Dist15, Access18 | 20 | 20,40 | .15, .18 |
| Quarantine Switch | 88 | 88,40 | .88 |
| DMZ Switch | 30 | access VLAN 30 | SVI Vlan30 192.168.30.2 |

Cổng người dùng/server trên Access switch: `switchport mode access`, `switchport access vlan <10|20>`, `spanning-tree portfast`.

### IDS (Linux) làm cầu nối

Management Server chỉ nối qua IDS, nên IDS phải bridge hai cổng:

```
sudo ip link add br0 type bridge
sudo ip link set eth0 master br0 ; sudo ip link set eth1 master br0
sudo ip link set eth0 up ; sudo ip link set eth1 up ; sudo ip link set br0 up
sudo ip addr add 192.168.40.11/24 dev br0
sudo ip route add default via 192.168.40.1
```

---

## 5. Tình trạng đã kiểm tra [ĐÃ XÁC NHẬN]

- Edge: `show ip route` có default route `S* via 10.255.0.1`, các mạng connected (10.0.0.0/30, 10.255.0.0/30, 192.168.30.0/24) và OSPF `O 192.168.10.0/24 via 10.0.0.2`.
- Edge: OSPF neighbor `2.2.2.2` ở trạng thái **FULL/DR** qua `Ethernet0/1`.
- Core: Vlan10, Vlan40, Vlan88 up/up; Vlan50 down (bình thường); Vlan20 từng down do `allowed vlan` của e0/1 sai (đã sửa thành 20,40).
- Người dùng báo **"tất cả lệnh ping đã thành công"** sau khi sửa (chạy từ thiết bị mạng: Core, Edge, switch). Chưa có xác nhận về ping từ VPC và server (**các server vẫn chưa cấu hình IP**).
- ISP ping `8.8.8.8` từng chỉ thành công 2/5. Nghi do nhiều default route hoặc đường vào cloud PNET. Chưa có xác nhận cuối.

---

## 6. Các lỗi đã gặp và cách xử lý (để tránh lặp lại)

| Hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| Vlan20 down/down trên Core | Trunk Core e0/1 vẫn `allowed vlan 10,40` trong khi nhánh dưới (Dist15) mang VLAN 20 | Đổi thành `20,40` |
| Core không ping được `.40.17`, `.40.18` | Access17/18 chưa cấu hình VLAN 40, hoặc trunk thiếu 40 | Kiểm tra `show vlan brief`, `show interfaces trunk`, SVI Vlan40, `ip default-gateway` |
| Ping `source Vlan20` thất bại | Vlan20 down nên Edge không có đường về `192.168.20.0/24` | Sửa trunk; kiểm tra `show ip route 192.168.20.0` trên Edge |
| Ping DMZ→VLAN 10/20 thất bại | DMZ Switch hoặc đường về chưa đủ | Test từng chặng: DMZ→`.30.1`, Edge→Core, Core→`.30.0/24` |
| Ping `10.0.0.2` "thất bại" dù OSPF FULL | Ping từ máy không có đường tới dải `/30` (ví dụ DMZ Switch) | Ping `192.168.30.1` thay vì dải `/30` |
| ISP 3 default route | Trùng lặp cấu hình | Giữ đúng một route `via 10.0.137.1` |

**Sai sót của AI cần lưu ý:** AI từng khẳng định Dist15 cấu hình "nhầm" vì dựa theo sơ đồ gốc, trong khi dây thực tế khác. Bài học: luôn hỏi/xác nhận nhánh nào nối vào switch nào trước khi kết luận về `allowed vlan`.

---

## 7. Thiết kế rule bảo mật [ĐỀ XUẤT, chưa xác nhận đã áp dụng]

**Giới hạn:** ACL Cisco là stateless. Dùng `established` cho TCP và rule theo cổng nguồn cho DNS/ICMP. Firewall thật (ASAv/pfSense) mới stateful; proposal có nêu trong bảng công cụ.

### Ma trận chính sách

| Từ ↓ / Đến → | USERS 10 | SERVERS 20 | DMZ 30 | MGMT 40 | QUAR 88 | Internet |
|---|---|---|---|---|---|---|
| **USERS 10** | Chặn (VACL) | ICMP, TCP 80/443 | Web/Mail/DNS | Chỉ syslog | Chặn | Cho phép |
| **SERVERS 20** | Chỉ trả lời | – | Chặn | Trả lời, syslog | Chặn | Chặn |
| **DMZ 30** | Chỉ trả lời | Chỉ trả lời | – | Chỉ trả lời | Chặn | Cho phép |
| **MGMT 40** | Cho phép | Cho phép | Cho phép | – | Cho phép | Cho phép (gọi API AI) |
| **QUAR 88** | Chặn | Chặn | Chặn | Chỉ tới Orchestrator | – | Chỉ Quarantine Server |
| **Internet** | Chặn | Chặn | Chỉ 80/443/25/53 | Chặn | Chặn | – |

Dịch vụ cụ thể USERS→SERVERS (80/443) là **giả định tạm**, nhóm cần sửa theo dịch vụ thật.

### Edge: lớp firewall 1 và 2

```
! Lớp 1 — Internet → DMZ (áp e0/0 in; đích là IP ngoài 10.255.0.2 vì ACL chạy trước NAT)
ip nat inside source static tcp 192.168.30.10 80  interface Ethernet0/0 80
ip nat inside source static tcp 192.168.30.10 443 interface Ethernet0/0 443
ip nat inside source static tcp 192.168.30.10 25  interface Ethernet0/0 25
ip nat inside source static udp 192.168.30.10 53  interface Ethernet0/0 53
ip access-list extended OUTSIDE_IN
 permit tcp any host 10.255.0.2 eq 80
 permit tcp any host 10.255.0.2 eq 443
 permit tcp any host 10.255.0.2 eq 25
 permit udp any host 10.255.0.2 eq 53
 permit tcp any any established
 permit udp any eq 53 any
 permit icmp any any echo-reply
 permit icmp any any unreachable
 permit icmp any any time-exceeded
 deny ip any any log
interface Ethernet0/0
 ip access-group OUTSIDE_IN in

! Lớp 2 — chặn DMZ khởi tạo vào nội bộ (áp e0/2 in)
ip access-list extended DMZ_IN
 permit tcp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 established
 permit icmp 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 echo-reply
 permit udp host 192.168.30.10 eq 53 192.168.0.0 0.0.255.255
 deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255 log
 deny ip 192.168.30.0 0.0.0.255 10.0.0.0 0.0.0.3 log
 permit ip 192.168.30.0 0.0.0.255 any
interface Ethernet0/2
 ip access-group DMZ_IN in

! Nội bộ → DMZ (áp e0/1 in)
ip access-list extended INTERNAL_IN
 permit ospf any any                       ! BẮT BUỘC, thiếu là rớt OSPF neighbor
 permit tcp host 192.168.40.10 192.168.30.0 0.0.0.255 eq 22
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 80
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 443
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 25
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 110
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 143
 permit udp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 53
 permit tcp 192.168.10.0 0.0.0.255 host 192.168.30.10 eq 53
 permit icmp 192.168.0.0 0.0.255.255 192.168.30.0 0.0.0.255 echo   ! TẠM THỜI để test
 deny ip any 192.168.30.0 0.0.0.255 log
 permit ip any any
interface Ethernet0/1
 ip access-group INTERNAL_IN in
```

**Điểm chờ nhóm quyết định:** Listener cần Syslog từ DMZ Switch, nhưng đó là DMZ khởi tạo vào nội bộ. Nếu cần ngoại lệ, thêm **trước** dòng `deny` trong `DMZ_IN`: `permit udp host 192.168.30.2 host 192.168.40.10 eq 514`, và nêu rõ trong báo cáo.

### Core: ACL trên SVI

`USERS_IN` (Vlan10), `SERVERS_IN` (Vlan20), `MGMT_IN` (Vlan40), `QUAR_IN` (Vlan88), tất cả `ip access-group <tên> in`. Nguyên tắc:
- USERS: được tới SERVERS (ICMP, 80, 443), DMZ (Edge lọc tiếp), Internet; bị chặn tới MGMT, SECURITY, QUARANTINE; được gửi syslog UDP 514 tới `192.168.40.10`.
- SERVERS: chỉ trả lời (`established`, `echo-reply`) và syslog; deny phần còn lại.
- MGMT: `permit ip host 192.168.40.10 any`; các host khác trong VLAN 40 chỉ trả lời; deny còn lại.
- QUARANTINE: chỉ tới Orchestrator (syslog, trả lời); riêng Quarantine Server `192.168.88.10` được ra Internet cổng 80/443/53 để cập nhật AV; deny còn lại.
- **Không** áp ACL lên Core e0/0 (link OSPF).

### VACL: cô lập máy trong cùng VLAN 10

Áp trên mọi switch có máy VLAN 10 (Access16, Access17, Dist nếu cần):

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

Sau khi áp, VPC ping VPC6 sẽ **không thông, đúng thiết kế**. Nếu IOL không có `vlan access-map`, cần thay bằng giải pháp khác (kiểm tra bằng `vlan ?`).

### Rule động cho Executor (template cho Netmiko)

Khi IDS báo `192.168.10.11` bị nhiễm:

```
ip access-list extended ISOLATE_192_168_10_11
 permit ip host 192.168.10.11 any
 permit ip any host 192.168.10.11
vlan access-map VLAN10_ISOLATION 5
 match ip address ISOLATE_192_168_10_11
 action drop
interface <cổng của máy>
 switchport access vlan 88
ip access-list extended USERS_IN
 5 deny ip host 192.168.10.11 any log
```

Rollback: đưa cổng về VLAN 10, `no vlan access-map VLAN10_ISOLATION 5`, `no ip access-list extended ISOLATE_...`, `no 5` trong `USERS_IN`.

> **Điều kiện bắt buộc:** để chuyển cổng sang VLAN 88, VLAN 88 phải có mặt trên toàn đường Access → Dist → Core. Hiện các trunk nhánh người dùng chỉ mang `10,40`, nên phải thêm `88` vào `allowed vlan` và tạo VLAN 88 trên các switch đó. Chưa làm.

### Quản trị cho Executor và Listener (mọi thiết bị)

```
ip domain-name lab.local
username orchestrator privilege 15 secret <mật khẩu>
crypto key generate rsa modulus 2048
ip ssh version 2
ip access-list standard MGMT_SSH
 permit host 192.168.40.10
line vty 0 4
 login local
 transport input ssh
 access-class MGMT_SSH in
service timestamps log datetime msec
logging host 192.168.40.10
logging trap informational
```

### Cách áp an toàn

`write memory` rồi `reload in 10` trước khi áp ACL, test xong `reload cancel`. Thứ tự: Edge lớp 1 → lớp 2 → `INTERNAL_IN` → ACL Core → VACL. Test bằng **VPC**, vì ping do chính router sinh ra không đi qua ACL chiều vào của SVI.

Kết quả mong đợi: VPC→`.10.1` thông; VPC→VPC6 **không**; VPC→`.20.1` thông; VPC→`.40.1`/`.88.1` **không**; VPC→`8.8.8.8` thông; DMZ Switch→`192.168.10.1` **không**.

---

## 8. Việc còn lại

1. Xác nhận nhánh dưới Dist14 (Access17/VPC7) và `allowed vlan` tương ứng.
2. Cấu hình IP cho VPC, các server, IDS (bridge) và Management Server; kiểm tra ping từ máy đầu cuối.
3. Xác nhận ISP chỉ còn một default route và ping `8.8.8.8` ổn định.
4. `write memory` trên **tất cả** thiết bị và Save lab trong PNET.
5. Quyết định các điểm chờ: dịch vụ USERS→SERVERS, ngoại lệ syslog DMZ, vị trí IDS (VLAN 40 hay VLAN 50, hiện để VLAN 40 vì Mgmt Server nằm sau IDS), có thay Edge bằng ASAv/pfSense hay không.
6. Áp dụng và kiểm tra rule bảo mật (mục 7), thêm VLAN 88 vào các trunk nhánh người dùng.
7. Cài Suricata, viết Orchestrator (Listener, Executor Netmiko dùng các template động, Dashboard Flask, AI Agent), quy trình Quarantine và khôi phục backup (rsync/cron).
