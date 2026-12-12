# Tài Liệu Giải Thích Chi Tiết Hệ Thống ACL & VACL (Dự Án CSN 301)

Tài liệu này tổng hợp toàn bộ danh sách kiểm soát truy cập (**Standard ACL**, **Extended ACL**, và **VLAN Access-Map / VACL**) đang triển khai trên hạ tầng mạng của dự án **Isolation Defense Network & Centralized Orchestrator**, phân loại theo từng thiết bị từ biên mạng vào tới cổng người dùng.

---

## 1. Quy Tắc Quản Trị Chung (Áp dụng trên tất cả Router & Switch)

### `MGMT_SSH` (Standard IP Access List)
* **Thiết bị áp dụng:** `ISP_ROUTER`, `Edge_Router`, `CoreSwitch`, `Dist_Switch13/14/15`, `Access_Switch16/17/18`, `DMZ_Switch`, `Quarantine_Switch`.
* **Vị trí gắn:** `line vty 0 15` (chiều `in`).
* **Nội dung:**
  ```ios
  ip access-list standard MGMT_SSH
   10 permit 192.168.40.10
  ```
* **Giải thích chức năng:** Khóa chặt quyền truy cập quản trị từ xa qua SSH, chỉ cho phép duy nhất **Management Server (`192.168.40.10` - nơi chạy Centralized Orchestrator)** được phép kết nối vào thiết bị mạng. Mọi nỗ lực SSH từ các VLAN người dùng hay máy chủ khác đều bị từ chối ngay tại tầng VTY.

---

## 2. Router Biên Ngoài (`ISP_ROUTER`)

### `10` (Standard IP Access List - Phục vụ NAT)
* **Vị trí gắn:** Sử dụng trong lệnh `ip nat inside source list 10 interface Ethernet0/0 overload`.
* **Nội dung:**
  ```ios
  access-list 10 permit 10.255.0.2
  ```
* **Giải thích chức năng:** Xác định địa chỉ IP của cổng ngoài `Edge_Router` (`10.255.0.2`) được phép thực hiện biên dịch địa chỉ NAT Overload để đưa toàn bộ lưu lượng hợp lệ từ mạng doanh nghiệp ra Internet qua cổng `Ethernet0/0` của ISP.

---

## 3. Router Biên & Tường Lửa Hai Lớp (`Edge_Router`)

`Edge_Router` thực thi kiến trúc **Firewall 2 lớp** bảo vệ vùng biên và vùng DMZ (`192.168.30.0/24`).

### 3.1. `OUTSIDE_IN` (Extended ACL — Lớp Firewall 1)
* **Vị trí gắn:** `interface Ethernet0/0` (chiều `in` từ `ISP_ROUTER` / Internet đi vào).
* **Lưu ý kỹ thuật:** Vì ACL chiều `in` chạy **trước** quá trình giải mã NAT (Destination NAT), địa chỉ đích trong các luật mở cổng phải là IP cổng ngoài `10.255.0.2`.
* **Giải thích từng nhóm luật:**
  * `seq 10, 20, 40, 50`: Chỉ mở đúng 4 cổng dịch vụ công cộng đi vào vùng DMZ (`10.255.0.2` được Static PAT sang `192.168.30.10`): **HTTP (`80`)**, **HTTPS (`443`)**, **SMTP (`25`)**, và **DNS (`53/udp`)**.
  * `seq 60–100`: Cho phép các gói tin phản hồi từ Internet quay về các phiên kết nối do mạng nội bộ chủ động khởi tạo ra (`tcp established`, `udp eq domain`, `icmp echo-reply`, `unreachable`, `time-exceeded`).
  * `seq 30, 110`: Ngoại lệ UDP tạm thời phục vụ truyền dữ liệu kiểm thử từ máy quản trị bên ngoài (`192.168.1.35`) vào `Management Server` (`192.168.40.10`).
  * `seq 120`: `deny ip any any log` — Chặn đứng và ghi nhật ký toàn bộ lưu lượng quét cổng, dò tìm hoặc tấn công trái phép từ Internet vào hệ thống.

### 3.2. `DMZ_IN` (Extended ACL — Lớp Firewall 2)
* **Vị trí gắn:** `interface Ethernet0/2` (chiều `in` từ vùng DMZ `192.168.30.0/24` đi vào `Edge_Router`).
* **Giải thích từng nhóm luật:**
  * `seq 10`: Cho phép các thiết bị trong vùng DMZ gửi gói kiểm tra ICMP tới Gateway của chính nó (`192.168.30.1`).
  * `seq 20`: **Ngoại lệ Syslog có kiểm soát** — `permit udp host 192.168.30.2 host 192.168.40.10 eq syslog`. Cho phép duy nhất `DMZ_Switch` đẩy nhật ký an ninh về Orchestrator.
  * `seq 30–50`: Chỉ cho phép máy chủ DMZ **trả lời** các yêu cầu do mạng nội bộ gọi ra (`tcp established`, `icmp echo-reply`, `udp eq domain` từ `192.168.30.10`).
  * `seq 60–70`: **Nguyên tắc cốt lõi của Lớp Firewall 2** — `deny ip 192.168.30.0/24 192.168.0.0/16 log` và `10.0.0.0/30 log`. Chặn tuyệt đối mọi kết nối chủ động khởi tạo từ vùng DMZ đi ngược vào mạng nội bộ; nếu vi phạm sẽ lập tức kích hoạt cảnh báo `dmz_initiated` trên Orchestrator.
  * `seq 80`: `permit ip 192.168.30.0/24 any` — Cho phép máy chủ DMZ đi ra Internet (gửi mail ra ngoài, tải bản cập nhật).

### 3.3. `INTERNAL_IN` (Extended ACL)
* **Vị trí gắn:** `interface Ethernet0/1` (chiều `in` từ `CoreSwitch` sang `Edge_Router`).
* **Giải thích từng nhóm luật:**
  * `seq 10`: `permit ospf any any` — Bắt buộc để duy trì gói tin định tuyến OSPF Area 0 giữa `CoreSwitch` và `Edge_Router`.
  * `seq 20`: Cho phép `Management Server` (`192.168.40.10`) SSH vào vùng DMZ (`TCP 22`) để quản trị.
  * `seq 30–90`: Chỉ cho phép mạng người dùng `VLAN 10` (`192.168.10.0/24`) truy cập đúng các dịch vụ nghiệp vụ trên `Web/Mail/DNS Server` (`192.168.30.10`: HTTP `80`, HTTPS `443`, SMTP `25`, POP3 `110`, IMAP `143`, DNS `53`).
  * `seq 100`: Luật mở tạm `icmp echo` phục vụ kiểm thử ping sang DMZ (khuyến nghị gỡ bỏ khi vận hành thực tế).
  * `seq 110`: `deny ip any 192.168.30.0/24 log` — Chặn mọi truy cập trái phép khác từ nội bộ vào DMZ và ghi log.
  * `seq 120`: `permit ip any any` — Cho phép toàn bộ lưu lượng hợp lệ từ nội bộ đi tiếp ra Internet.

### 3.4. `NAT_INSIDE` (Standard IP Access List - Phục vụ NAT)
* **Vị trí gắn:** Sử dụng trong lệnh `ip nat inside source list NAT_INSIDE interface Ethernet0/0 overload`.
* **Giải thích chức năng:** Cho phép dịch địa chỉ NAT cho cổng `10.0.0.2` (`CoreSwitch`) và toàn bộ dải mạng nội bộ `192.168.0.0/16` khi đi ra Internet.

---

## 4. Switch Lõi Phân Vùng (`CoreSwitch`)

`CoreSwitch` đóng vai trò định tuyến liên VLAN (Inter-VLAN Routing) và áp đặt chính sách phân tách giữa các vùng mạng thông qua các ACL gắn trên cổng ảo **SVI (Interface Vlan)**.

### 4.1. `USERS_IN` (Extended ACL — Vùng Người Dùng)
* **Vị trí gắn:** `interface Vlan10` (chiều `in` từ `192.168.10.0/24`).
* **Giải thích từng nhóm luật:**
  * `seq 10–30`: Cho phép máy trạm người dùng phản hồi kết nối từ `Management Server` (`192.168.40.10`) và gửi Syslog (`UDP 514`) về Orchestrator.
  * `seq 40–60`: Cho phép người dùng truy cập dịch vụ Web (`TCP 80, 443`) và kiểm tra kết nối (`ICMP`) tới vùng `SERVERS` (`VLAN 20`).
  * `seq 70`: `deny ip 192.168.10.0/24 192.168.20.0/24 log` — Chặn mọi kết nối sang các cổng dịch vụ khác trên vùng Server (như SSH, SMB, Backup) và ghi log cảnh báo hành vi di chuyển ngang.
  * `seq 80`: Cho phép lưu lượng từ `VLAN 10` đi tới `VLAN 30` (DMZ) để `Edge_Router` tiếp tục lọc chi tiết ở `INTERNAL_IN`.
  * `seq 90–110`: Chặn cứng (`deny ... log`) mọi truy cập từ người dùng sang **Vùng Quản Trị (`VLAN 40`)**, **Vùng An Ninh (`VLAN 50`)**, và **Vùng Cách Ly (`VLAN 88`)**.
  * `seq 120`: `permit ip 192.168.10.0/24 any` — Cho phép người dùng truy cập Internet.

### 4.2. `SERVERS_IN` (Extended ACL — Vùng Máy Chủ Nội Bộ & Backup)
* **Vị trí gắn:** `interface Vlan20` (chiều `in` từ `192.168.20.0/24`).
* **Giải thích từng nhóm luật:**
  * `seq 10`: Luật mở toàn quyền tạm thời cho `InternalBackup Server` (`192.168.20.10`) để cài đặt gói phần mềm (`rsync`, `rsnapshot`). *(Khuyến nghị gỡ bỏ khi vận hành chính thức để ngăn chặn mã độc tuồn dữ liệu ra ngoài)*.
  * `seq 20`: Cho phép ping tới Gateway `192.168.20.1`.
  * `seq 30–60`: Nguyên tắc **Server chỉ được phép trả lời** — chỉ cho phép các gói phản hồi (`established`, `echo-reply`) đi ngược về `VLAN 10` và `VLAN 40`, không cho phép máy chủ tự ý khởi tạo kết nối đi nơi khác.
  * `seq 70`: Cho phép gửi Syslog (`UDP 514`) về `192.168.40.10`.
  * `seq 80`: `deny ip 192.168.20.0/24 any log` — Chặn toàn bộ các lưu lượng phát sinh trái phép khác.

### 4.3. `MGMT_IN` (Extended ACL — Vùng Quản Trị)
* **Vị trí gắn:** `interface Vlan40` (chiều `in` từ `192.168.40.0/24`).
* **Giải thích từng nhóm luật:**
  * `seq 90`: `permit ip host 192.168.40.10 any` — Cấp toàn quyền truy cập cho **Management Server (Orchestrator)** đi điều khiển thiết bị mạng, thu thập cấu hình và gọi API AI bên ngoài.
  * `seq 80`: Cho phép các thiết bị quản trị ping tới Gateway `192.168.40.1`.
  * `seq 100–110`: Cho phép các thiết bị khác trong `VLAN 40` (như Switch, IDS) trả lời các phiên quản trị (`established`, `echo-reply`).
  * `seq 10` và `seq 20–70`: Các luật mở Internet tạm thời cho `IDS` (`192.168.40.11`) và `Mirror Server` (`192.168.40.20`) lúc tải bộ luật Suricata và cài đặt OVS.
  * `seq 120`: `deny ip 192.168.40.0/24 any log` — Chặn mọi kết nối trái phép phát sinh từ vùng quản trị.

### 4.4. `QUAR_IN` (Extended ACL — Vùng Cách Ly Mã Độc)
* **Vị trí gắn:** `interface Vlan88` (chiều `in` từ `192.168.88.0/24`).
* **Giải thích từng nhóm luật:**
  * `seq 20`: Cho phép ping tới Gateway `192.168.88.1`.
  * `seq 30–50`: Chỉ cho phép giao tiếp với `Management Server` (`192.168.40.10`) qua Syslog (`UDP 514`) hoặc gói phản hồi (`established`, `echo-reply`).
  * `seq 60–80`: Cho phép riêng **`Quarantine Server` (`192.168.88.10`)** đi ra ngoài qua cổng **HTTP (`80`)**, **HTTPS (`443`)**, và **DNS (`53/udp`)** để cập nhật cơ sở dữ liệu chữ ký virus ClamAV. *(Lưu ý: `seq 10` là dòng mở tạm lúc cài gói, nên gỡ bỏ để chỉ giữ lại `seq 60–80`)*.
  * `seq 90`: `deny ip 192.168.88.0/24 any log` — **Khóa chặt mọi lối thoát** của máy trạm đang bị nhốt trong `VLAN 88`, ngăn không cho mã độc lây lan sang các VLAN nội bộ khác (`10, 20, 30, 40`) hay kết nối ra máy chủ điều khiển (C2) trên Internet.

---

## 5. Switch Truy Cập (`Access_Switch16` & `Access_Switch17`) — Hệ Thống VACL

Khác với Router ACL chỉ lọc lưu lượng đi qua Gateway (Layer 3), **VACL (VLAN Access-Map)** hoạt động trực tiếp ở tầng **Layer 2**, kiểm soát mọi gói tin chuyển mạch giữa các máy trạm nằm trong cùng một VLAN.

### 5.1. Cấu trúc VACL `VLAN10_ISOLATION`
* **Vị trí gắn:** Kích hoạt trên toàn bộ `VLAN 10` qua lệnh `vlan filter VLAN10_ISOLATION vlan-list 10`.
* **Cơ chế hoạt động theo thứ tự ưu tiên (Sequence):**
  1. **`seq 1` – `seq 4` (Cô lập khẩn cấp động — Do `executor.py` tự động sinh ra):**
     * Khi quản trị viên duyệt sự cố trên Dashboard, Orchestrator SSH vào Switch và tạo một Extended ACL riêng cho IP vi phạm (ví dụ `ISOLATE_192_168_10_17` với 2 dòng `permit ip host <IP> any` và `permit ip any host <IP>`).
