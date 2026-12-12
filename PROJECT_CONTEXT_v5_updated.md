# PROJECT CONTEXT v5 — Isolation Defense Network (CSN 301)

> Cập nhật tới **22/11/2026**. File ngắn hơn v4, **đọc kèm**:
> - `PROJECT_CONTEXT_v4.md`: cấu hình chi tiết (Core, Edge, ISP, switch, ACL, VACL, template Executor, quy trình cài gói).
> - `ORCHESTRATOR_DESIGN.md`: thiết kế kịch bản tấn công, chức năng Orchestrator, AI, backup.
> - `listener.py`: Listener v0 (nhận syslog UDP, SQLite, luật ngưỡng); `--selftest` đã pass trong môi trường kiểm thử, **người dùng chưa chạy trên Management Server**.
>
> Quy ước: **[ĐÃ XÁC NHẬN]** = có ảnh hoặc người dùng khẳng định; **[ĐỀ XUẤT]** = AI đề xuất, chưa có bằng chứng; **[CHƯA RÕ]** = cần hỏi lại. Mục ghi **(MỚI)** là thay đổi so với v4.

---

## 0. Hướng dẫn cho AI đọc file này

- Người dùng viết **tiếng Việt**, hãy trả lời bằng tiếng Việt. Họ dán ảnh terminal để debug, nên yêu cầu **kết quả lệnh cụ thể**, đừng đoán.
- **Quy tắc do người dùng đặt:** khi sắp hết token/ngữ cảnh, xuất một file markdown tóm tắt trạng thái rồi dừng nghỉ cho tới khi người dùng tiếp tục (AI không đọc được bộ đếm token chính xác).
- Router/switch là **Cisco IOL** (cổng `Ethernet0/0`...). IOL **mất cấu hình chưa lưu** khi restart, luôn nhắc `write memory`. `ip routing` bật mặc định (không hiện trong running-config) nên switch phải dùng `ip route 0.0.0.0 0.0.0.0 <gateway>`, không dùng `ip default-gateway`.
- Server là **Ubuntu 22.04** trong PNET, card `ens3`... Thông báo `blk_update_request ... fd0` và `ovsdb-server` là vô hại. Đừng bấm **Wipe**, dùng Stop.
- **"Allowed" khác "active":** trên trunk, `allowed` chỉ là danh sách cho phép; VLAN chỉ `active` khi đã **tồn tại** trong VLAN database của switch đó.
- **Sai sót AI từng mắc:** (1) kết luận Dist15 nhầm theo sơ đồ gốc; (2) test `ping 8.8.8.8 source e0/1`; (3) viết ACL quên cho ICMP tới gateway và gói trả lời về Orchestrator; (4) hiểu `include ip routing` rỗng là routing tắt; (5) đưa lệnh `apt install` không dặn `apt update`; (6) tin file status cho rằng VLAN 88 đã active trên Dist13 trong khi ảnh cho thấy mới chỉ allowed.

---

## 1. Tóm tắt dự án

**Đề tài:** Design of Internal Network with Isolation Defense Mechanism and Centralized Orchestrator (CSN 301, Eastern International University, nhóm 3 người, giảng viên Dr. Phan Van Vinh). Bốn pha: **Phát hiện → Cô lập → Quét/diệt malware (Quarantine VLAN) → Khôi phục backup**; hai lớp firewall (Internet→DMZ, và chặn kết nối do DMZ khởi tạo); Orchestrator (Listener, AI Agent, Executor, Dashboard) có người duyệt.

**VLAN:** 10 USERS `192.168.10.0/24`; 20 SERVERS `.20.0/24`; 30 DMZ `.30.0/24` (gateway ở Edge e0/2); 40 MANAGEMENT `.40.0/24` (**đã gộp VLAN 99**); 50 SECURITY `.50.0/24` (chưa có cổng); 88 QUARANTINE `.88.0/24`. Gateway `.1` trên Core (trừ VLAN 30).

---

## 2. (MỚI) Điều chỉnh so với v4

| Hạng mục | v4 ghi | Thực tế |
|---|---|---|
| IP các VPC | VPC `.10.11`, VPC6 `.10.12`, VPC7 `.10.13` | **VPC `.10.11`, VPC6 `.10.16`, VPC7 `.10.17`** |
| Nhánh dưới Dist14 | Chưa rõ | **Dist14 → Access17 → VPC7** (VLAN 10) |
| Nhánh dưới Dist15 | – | Dist15 → Access18 → Internal Server (VLAN 20) |
| Dist14 / Dist15 trên bảng ghi chú ở sơ đồ PNET | `20,40` / `10,40` | **Ngược lại**: Dist14 `10,40,88`, Dist15 `20,40` (**bảng ghi chú trên sơ đồ cần sửa**) |
| SSH Netmiko | Chưa làm / lỗi kex | **Chạy được tới 10/10 thiết bị** (tài khoản trong script là `admin`, không phải `orchestrator`; `kex bo sung: []`) |
| Luật Suricata | Chưa có (`SC_ERR_NO_RULES`) | Đã nạp bằng `sudo suricata-update -o /etc/suricata/rules`; `suricata -T` thành công |
| Địa chỉ truy cập PNET | `trycloudflare.com` | `http://192.168.1.70` (mạng nội bộ); ISP e0/0 `192.168.1.68`, gateway `192.168.1.1` |

### 2.1. (MỚI, 22/11) NAT và DNS theo cập nhật người dùng

- **ISP NAT overload:** ACL chuẩn `10` có thêm `permit host 10.255.0.2` để NAT địa chỉ phía Edge qua `Ethernet0/0`.
- **Edge NAT overload:** ACL chuẩn `NAT_INSIDE` có `20 permit host 10.0.0.2`, sau đó `ip nat inside source list NAT_INSIDE interface Ethernet0/0 overload`. Người dùng cho biết các cấu hình NAT inside/outside và static NAT khác đã có.
- **Double NAT đã được kiểm thử thành công** sau các thay đổi ACL/NAT: ISP, Edge, Core (nguồn mặc định `10.0.0.2`), gateway VLAN 10/20/40/88 và gateway DMZ (`192.168.30.1`) đều ping `8.8.8.8` thành công 5/5; gateway VLAN 10 cũng ping `1.1.1.1` thành công 5/5. Edge và Core trước khi sửa đều 0/3 tới `8.8.8.8`; sau sửa 5/5. Máy `192.168.10.11` qua Access16/Dist13 nhận phản hồi 5/5. Gateway VLAN 10 sau khi lưu cấu hình cả hai router vẫn 5/5. (Bằng chứng: ảnh kết quả kiểm thử người dùng gửi ngày 22/11.)
- **DNS client:** người dùng đã đặt `8.8.8.8` làm DNS cho các máy. Riêng DMZ gặp `SERVFAIL`; chưa rõ dịch vụ/query cụ thể hoặc nguyên nhân. Cần phân biệt truy vấn trực tiếp tới `8.8.8.8` với truy vấn qua BIND trên Web/Mail/DNS Server (`192.168.30.10`), cùng cấu hình zone/forwarder và ACL UDP/TCP 53.
- Ảnh topology gửi ngày 22/11 còn bảng nhãn VLAN cũ (ví dụ Dist14/Dist15 và Access17); ưu tiên sơ đồ topology thực tế đã hiệu chỉnh trong mục 2 khi cập nhật nhãn.

---

## 3. Bằng chứng đã xác nhận

| Nội dung | Bằng chứng |
|---|---|
| SSH tới Core, Edge, DMZ-SW, Dist13/14/15, Access16/17/18, Quar-SW | Script Netmiko in `OK` cả 10 dòng; `show clock` của các thiết bị cùng 14:43 UTC ngày 17/11 (đồng hồ Cisco đồng nhất) |
| Syslog về Management (`192.168.40.10:514`) | tcpdump thấy từ Core `.40.1`, Edge `10.0.0.1`, Dist13 `.40.13`, Access16 `.40.16`. **Chưa thấy**: DMZ Switch, Dist14/15, Access17/18, Quarantine Switch |
| Suricata 6.0.4 | `Configuration provided was successfully loaded` |
| Backup Server | `rsync 3.2.7`; `rsnapshot` chạy được (`-V` chỉ in cách dùng, không phải kiểm tra phiên bản) |
| VACL VLAN 10 | Access16 và Access17 đã áp (`VLAN10_ISOLATION` seq 10 drop, seq 20 forward; `vlan filter ... vlan-list 10`) |
| Lớp firewall 2 | Dòng `50 deny` của `DMZ_IN` có `matches` tăng khi DMZ Switch ping Management |
| **VLAN 88 trên toàn đường** | Core e0/2, e0/3: `10,40,88` active + forwarding; Core e1/0: `40,88`; **Dist13** (sau khi tạo VLAN 88): `10,40,88` active + forwarding; **Dist14**: `10,40,88`; **Access16** (`Et0/0`): `10,40,88`; **Access17** (`Et0/0`): `10,40,88` |
| **Thử cô lập bằng VPC7 (19/11)** | VPC7 (cổng Access17 e0/1 đã đổi sang VLAN 88, IP `192.168.88.50/24`, gateway `192.168.88.1`) **ping `192.168.88.10` (Quarantine Server) 5/5, ttl=64**; ping `192.168.40.10` (Management) và `192.168.10.16` (VPC6) đều nhận `ICMP type 3 code 13 Communication administratively prohibited` từ `192.168.88.1` (Core, ACL `QUAR_IN`) |

Ghi chú về phép thử cô lập: các gói bị chặn đi qua dòng `deny ... log` của `QUAR_IN`, nên Core sẽ sinh syslog `%SEC-6-IPACCESSLOGP/DP`. Core mặc định trả `ICMP unreachable` nên máy bị cô lập biết có ACL; nếu muốn chặn im lặng, đặt `no ip unreachables` trên SVI **[ĐỀ XUẤT, tùy chọn]**.

---

## 4. Tình trạng server và phần mềm

| Node | IP | Trạng thái |
|---|---|---|
| Management (`managementserver`) | 192.168.40.10 | **Xong:** venv `~/orch-venv` (netmiko 4.8.0, paramiko, flask, requests, openai), `docker.io` 29.1.3. `listener.py` v0 đã viết, **chưa chạy** |
| IDS (`ids`) | 192.168.40.11 (`br0`) | Suricata 6.0.4, **luật đã nạp**. **Chưa cấu hình SPAN**, `HOME_NET`, capture interface |
| Quarantine (`quarantineserver`) | 192.168.88.10 | ClamAV 1.5.4; `daily.cvd` và `bytecode.cvd` đã cập nhật; **`main.cvd` chưa tải xong** do HTTP 429 từ CDN, cooldown tới **18/11 22:03:37 (giờ của server, có thể lệch)**; `clamd` chưa chạy |
| Internal/Backup (`itserver`) | 192.168.20.10 | `rsync`, `rsnapshot` đã cài; **chưa cấu hình** `rsnapshot.conf`, script backup, khóa SSH |
| Web/Mail/DNS (`serviceserver`) | 192.168.30.10 | nginx 1.18 `200 OK`; postfix, dovecot, bind9 đã cài, **chưa cấu hình** |

Quy trình cài gói khi lab có wifi tạm: chỉnh giờ → tắt tác vụ nền (`apt-daily`) → `sudo apt update` → cài. Chi tiết ở `PROJECT_CONTEXT_v4.md` mục 8. Đồng hồ các node Linux từng trôi (Web server chậm 6 ngày, rồi 40 phút), cần `chrony` làm nguồn giờ chung **[CHƯA LÀM]**.

---

## 5. Việc còn lại (ưu tiên)

**Làm ngay:**
1. **Trả VPC7 về VLAN 10** và xác nhận không lưu trạng thái thử: Access17 `interface Ethernet0/1` → `switchport access vlan 10`; VPC7 `ip 192.168.10.17/24 192.168.10.1`; `ping 192.168.10.1`. **Không `write memory` khi cổng còn ở VLAN 88**; kiểm tra `show startup-config interface Ethernet0/1` không có `vlan 88`. **[CHƯA RÕ]** đã trả chưa.
2. (Tùy chọn) Thử tương tự cho nhánh Dist13: VPC6 ở Access16 e0/2.
3. Quarantine: sau cooldown, chạy **một lần** `sudo freshclam`, rồi `sudo systemctl enable --now clamav-daemon`, thử bằng chuỗi EICAR (`clamscan`). Kiểm tra `date` trước.
4. `write memory` trên Core, Dist13/14, Access16/17 (đã thêm VLAN 88; Access16 và Dist14 đã `write`, các thiết bị khác **[CHƯA RÕ]**). Sau đó cập nhật bảng ghi chú trên sơ đồ.
5. **Gỡ ACL Internet tạm** trên Core (`MGMT_IN`, `SERVERS_IN`, `QUAR_IN` dòng `4`) sau khi bạn trong nhóm xong IDS/ClamAV; giữ lại các dòng cho Quarantine Server ra TCP 80/443 và UDP 53.
6. **Xử lý DNS SERVFAIL ở DMZ:** xác định máy phát sinh lỗi và server DNS mà nó hỏi; thử `dig @8.8.8.8 example.com` và `dig @192.168.30.10 example.com` từ DMZ, kiểm tra `/etc/resolv.conf`, `systemctl status bind9`, log BIND, zone/forwarder và ACL/routing UDP/TCP 53. NAT và ICMP tới Internet đã được kiểm thử; điều đó chưa chứng minh DNS hoạt động.

**Hạ tầng cho phát hiện:**
6. **SPAN cho IDS:** kiểm tra `monitor session ?` trên Core; nối card thứ ba của IDS (`ens5`) vào một cổng Core trống (ví dụ e1/1); đặt `HOME_NET` và capture interface trong `suricata.yaml`; chuyển cảnh báo Suricata về Orchestrator (script POST `eve.json` hoặc rsyslog).
7. Thêm **node Ubuntu vào VLAN 10** để giả lập máy nhiễm (VPC của PNET chỉ ping được).

**Orchestrator:**
8. Chạy `listener.py --selftest` rồi chạy thật (`sudo ~/orch-venv/bin/python listener.py --port 514`). Có thể dùng chính bài thử VLAN 88 để sinh log: từ VPC7 trong VLAN 88 ping **5 đích khác nhau** bị chặn, vì ACL log chỉ ghi lần đầu của mỗi luồng rồi gộp 5 phút. Lưu ý: máy đã bị cô lập vẫn sinh `deny` ở `QUAR_IN`, nên Orchestrator cần đánh dấu máy "đang cách ly" để không mở sự cố trùng.
9. Viết Dashboard Flask (hàng chờ duyệt Approve/Reject) và Executor (Netmiko, template, mặc định `dry-run`), rồi AI Agent (OpenAI chính, Gemini dự phòng, luật bắt buộc).
10. Backup: cấu hình `rsnapshot`/script (Backup Server **tự kéo** qua SSH), ACL ngoại lệ hẹp cho Backup Server (xem `ORCHESTRATOR_DESIGN.md` mục 7.4, **cần nhóm duyệt**).
11. Kịch bản đầu-cuối: nhiễm → phát hiện → cô lập → quét ClamAV → khôi phục; thu bằng chứng, dọn rule tạm, `write memory`, Save lab.

**Quyết định còn mở:** nhà cung cấp AI chính (đề xuất OpenAI), `AUTO_MODE` khi demo, mức cô lập mặc định, nguồn SPAN, dịch vụ thật USERS→SERVERS (hiện giả định 80/443), IDS ở VLAN 40 hay 50, cổng Quarantine → Management (đã hoãn).
