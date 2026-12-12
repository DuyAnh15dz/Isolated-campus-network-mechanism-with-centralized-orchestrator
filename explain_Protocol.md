# Giải Thích Chi Tiết Các Giao Thức Định Tuyến, Biên Dịch & Giám Sát Mạng (CSN 301)

---

## 1. Giao Thức Định Tuyến Động OSPF (Open Shortest Path First)

### 1.1. Vị trí triển khai & Thông số kỹ thuật
* **Thiết bị tham gia:** `CoreSwitch` (`Router-ID: 2.2.2.2`) và `Edge_Router` (`Router-ID: 1.1.1.1`).
* **Phân vùng (Area):** Single-Area OSPF (`Area 0`).
* **Mạng liên kết trực tiếp:** Dải Point-to-Point `10.0.0.0/30` (`Core Et0/0: 10.0.0.2` ↔ `Edge Et0/1: 10.0.0.1`).

### 1.2. Cơ chế hoạt động trong dự án
1. **Trao đổi bảng định tuyến tự động:**
   * `CoreSwitch` quảng bá toàn bộ các dải mạng nội bộ (`192.168.10.0/24`, `20.0`, `40.0`, `88.0`) sang `Edge_Router` để Edge biết đường định tuyến gói tin trả về đúng VLAN bên trong.
   * `Edge_Router` sử dụng lệnh **`default-information originate`** để tự động quảng bá tuyến đường mặc định (`0.0.0.0/0`) sang `CoreSwitch`, giúp toàn bộ mạng nội bộ biết lối đi ra vùng DMZ và Internet.
2. **Bảo mật giao thức định tuyến (`Passive Interface`):**
   * Cả hai thiết bị đều cấu hình **`passive-interface default`** và chỉ mở duy nhất cổng nối trực tiếp giữa hai router (`no passive-interface Ethernet0/0` trên Core và `Ethernet0/1` trên Edge).
   * **Ý nghĩa bảo mật:** Ngăn chặn việc gửi các gói tin OSPF Hello xuống các VLAN người dùng (`VLAN 10`), máy chủ (`VLAN 20`) hoặc vùng `DMZ` (`VLAN 30`), chống lại tấn công giả mạo router (OSPF Spoofing) hay nghe lén cấu trúc bảng định tuyến.
   * Trên `Edge_Router`, ACL `INTERNAL_IN` có luật ưu tiên đầu bảng **`permit ospf any any`** để đảm bảo quá trình trao đổi gói tin OSPF không bị tường lửa chặn nhầm.

---

## 2. Cơ Chế Biên Dịch Địa Chỉ Mạng NAT (Network Address Translation)

Hệ thống áp dụng kiến trúc **Double NAT (NAT 2 lớp)** kết hợp giữa **Dynamic PAT (Overload)** cho chiều đi ra và **Static PAT (Port Forwarding)** cho chiều đi vào vùng DMZ.

### 2.1. NAT Overload / PAT (Chiều từ Nội bộ ra Internet)
* **Lớp 1 — Trên `Edge_Router`:**
  * Biên dịch toàn bộ địa chỉ IP Private của các VLAN nội bộ (`192.168.0.0/16`) và cổng Core (`10.0.0.2`) qua danh sách **`NAT_INSIDE`** thành địa chỉ cổng ngoài của Edge (`10.255.0.2`) khi đi qua `Ethernet0/0` (`ip nat outside`).
* **Lớp 2 — Trên `ISP_ROUTER`:**
  * Tiếp tục biên dịch địa chỉ `10.255.0.2` (qua ACL `10`) thành địa chỉ IP kết nối mạng thực tế của ISP (`192.168.1.68` trên `Ethernet0/0`) để truy cập Internet.
* **Ý nghĩa:** Ẩn hoàn toàn cấu trúc địa chỉ IP nội bộ khỏi mạng Internet bên ngoài và cho phép hàng trăm thiết bị cùng chia sẻ một địa chỉ IP công cộng duy nhất.

### 2.2. Static PAT / Port Forwarding (Chiều từ Internet vào vùng DMZ)
* **Thiết bị thực hiện:** `Edge_Router`.
* **Cấu hình:** Ánh xạ tĩnh 4 cổng dịch vụ công cộng từ IP ngoài `10.255.0.2` vào máy chủ `Web/Mail/DNS Server` (`192.168.30.10`) trong vùng DMZ:
  * **TCP 80** (HTTP) & **TCP 443** (HTTPS) → Dịch vụ Web.
  * **TCP 25** (SMTP) → Dịch vụ gửi nhận Email.
  * **UDP 53** (DNS) → Dịch vụ phân giải tên miền.
* **Lưu ý kỹ thuật khi kết hợp với ACL:** Trên `Edge_Router`, ACL `OUTSIDE_IN` gắn ở cổng `Ethernet0/0` chiều `in` sẽ xử lý gói tin **trước** khi NAT giải mã địa chỉ đích, do đó luật cho phép phải chỉ định đích là `10.255.0.2` thay vì `192.168.30.10`.

---

## 3. Cơ Chế Giám Sát Lưu Lượng Port Mirroring (SPAN / OVS Mirror)

### 3.1. Vai trò trong kiến trúc Isolation Defense
* **Suricata IDS** hoạt động ở chế độ lắng nghe thụ động (**Promiscuous Mode** — Out-of-band), không nằm trực tiếp trên đường truyền chính để tránh tạo điểm nghẽn cổ chai (bottleneck) hoặc làm gián đoạn mạng nếu IDS gặp sự cố.
* Toàn bộ lưu lượng đi qua các phân vùng trọng yếu đều được nhân bản (mirror) nguyên vẹn cả 2 chiều (`RX/TX`, giữ nguyên thẻ `802.1Q VLAN`) gửi về các cổng giám sát `ens5`, `ens6`, `ens7`, `ens8` của máy chủ `IDS`.

### 3.2. Giải pháp kiến trúc trong môi trường ảo hóa (Open vSwitch + Bridge Hub)
* **Vấn đề gặp phải trên môi trường giả lập:** Tính năng SPAN tích hợp sẵn của Cisco IOL trên PNETLab hoạt động không ổn định (làm rớt các gói tin Unicast ICMP/TCP) và kết nối điểm-điểm mặc định của PNETLab tạo ra Linux Bridge ngầm có tính năng học địa chỉ MAC (`ageing_time`), dẫn đến việc chặn các gói tin có địa chỉ MAC đích không thuộc về card mạng của máy `IDS`.
* **Giải pháp kỹ thuật đã triển khai:**
  1. Dựng node **`Mirror server` (Ubuntu chạy Open vSwitch - OVS)** đóng vai trò là thiết bị Tap/Mirror chuyên dụng nằm giữa các nhánh mạng (`Dist13`, `Dist14`, `Dist15`, `Edge`).
  2. Cấu hình 4 Bridge OVS độc lập (`br-mirror`, `br-dist14`, `br-dist15`, `br-edge`) để sao chép toàn bộ lưu lượng sang 4 cổng xuất (`output-port`).
  3. Chèn 4 node **`Network` (loại `Bridge` / Hub ảo)** làm trung gian nối từ `Mirror server` sang `IDS (Suricata)` và bật chế độ `promisc on` vĩnh viễn qua `systemd` (`promisc-ids.service`) để đảm bảo 100% gói tin Unicast và VLAN Tag tới được Suricata.
* **Đối chiếu khi triển khai thực tế:** Trong môi trường doanh nghiệp sử dụng phần cứng **Cisco Catalyst** thật, toàn bộ cụm `Mirror server` và 4 Bridge Hub này sẽ được **lược bỏ hoàn toàn** và thay bằng tính năng **SPAN / RSPAN (Remote SPAN)** tích hợp sẵn trong chip ASIC của Switch, giúp tối ưu chi phí và độ trễ bằng 0.
