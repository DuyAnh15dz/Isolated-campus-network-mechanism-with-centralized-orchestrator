# CSN 301 — Trạng thái dự án v6

**Cập nhật:** 23/11/2026  
**Mục đích:** ghi lại các phần đã có bằng chứng, phần mới được người dùng xác nhận bằng lời, và phần chưa được xác nhận hoàn tất.  
**Nguồn:** ảnh terminal/topology và kết quả lệnh do nhóm gửi trong cuộc trao đổi; `mirror_setup.md`; `HUONG_DAN_EXECUTOR.md`, `HUONG_DAN_LISTENER.md`, `ORCHESTRATOR_DESIGN.md`; proposal nhóm. Tài liệu hướng dẫn/thiết kế chỉ cho biết dự định hoặc cách làm, không tự chứng minh thiết bị đã cấu hình.

## Quy ước trạng thái

- **Đã xác nhận bằng bằng chứng:** có ảnh/output lệnh thể hiện trạng thái hoặc kết quả.
- **Người dùng xác nhận:** người dùng nói đã làm, nhưng chưa có output cuối để đối chiếu.
- **Chưa xác nhận:** mới là hướng dẫn/đề xuất, hoặc chưa có bằng chứng kết thúc.
- **Cần quyết định/đồng bộ:** cấu hình có thể đã đổi; cần kiểm tra trạng thái hiện tại trước khi tiếp tục.

## Tóm tắt

| Phần | Trạng thái hiện biết |
|---|---|
| Mạng VLAN, ACL, OSPF, NAT | Các phần chính đã được cấu hình và một số luồng đã kiểm thử; không có ảnh trạng thái toàn mạng mới nhất để khẳng định mọi tuyến vẫn ổn định. |
| Mirror OVS → IDS | Đã có bằng chứng mirror hoạt động ít nhất trên Dist13 và Dist15; các bridge/session OVS đã được tạo. Mỗi nhánh còn lại cần xác nhận capture riêng. |
| IDS/Suricata | Suricata đã chạy và luật test ICMP từng sinh alert. YAML đã được sửa để liệt kê luật proposal, nhưng chưa restart sau lần sửa đó; file rule do bạn trong nhóm chuyển vào chưa được xác nhận có mặt. |
| Orchestrator | `listener.py`, `executor.py`, SQLite/audit artifacts và venv có Netmiko hiện diện trên Management. Chưa có bằng chứng luồng đầu-cuối Listener → duyệt → Executor. |
| Backup | `rsnapshot` cài trên itserver và `configtest` báo `Syntax OK`, nhưng cấu hình hiện thấy chỉ backup localhost; chưa xác nhận backup từ xa, chuyển cấu hình Cisco, lịch chạy hoặc restore. |
| Quarantine/AV | Chưa có bằng chứng hoàn tất quét/diệt/scan lại rồi xác nhận máy sạch. |

## 1. Mạng và phân đoạn

### Đã xác nhận bằng ảnh/output trước đây

- VLAN dự án gồm USERS VLAN 10 (`192.168.10.0/24`), SERVERS VLAN 20 (`192.168.20.0/24`), DMZ VLAN 30 (`192.168.30.0/24`), MANAGEMENT VLAN 40 (`192.168.40.0/24`), QUARANTINE VLAN 88 (`192.168.88.0/24`); VLAN 50 SECURITY cũng có trong cấu hình/bản thiết kế.
- Core và Edge từng có OSPF neighbor ở trạng thái `FULL`; Core đã học default route và mạng `192.168.30.0/24` qua OSPF.
- NAT/Internet connectivity đã từng được kiểm thử thành công từ một số gateway/VPC/server. Đây là bằng chứng cho các phép thử lúc đó, không đảm bảo topology hiện tại sau thay đổi dây vẫn hoạt động.
- ACL `MGMT_IN`, `USERS_IN`, `DMZ_IN`, `QUAR_IN` và các ACL liên quan đã được chụp. `MGMT_IN` chặn lưu lượng còn lại từ VLAN 40 bằng deny cuối; có các permit hẹp được thêm trong quá trình cài gói. Cần kiểm tra running-config hiện tại để biết các permit tạm còn tồn tại hay đã dọn.
- `AccessSwitch16` và `AccessSwitch17` có VACL `VLAN10_ISOLATION` được gắn vào VLAN 10 trong ảnh. `INTRA_VLAN10` có permit subnet-to-subnet khớp với sequence `action drop`; VACL này có thể chặn giao tiếp giữa các peer VLAN 10. Các lệnh gỡ filter đã được hướng dẫn, nhưng chưa có ảnh xác nhận đã gỡ và `write memory` trên cả hai switch.

### Chưa xác nhận

- Sau khi chỉnh topology OVS/bridge, chưa có bộ kiểm tra mới đồng thời cho OSPF neighbor, routing table, VLAN forwarding, ping gateway và Internet.
- Chưa xác nhận ACL permit Internet tạm đã được xóa.
- Chưa xác nhận trạng thái VACL VLAN 10 cuối cùng trên Access16/17; kiểm tra `show vlan filter`, `show vlan access-map` và startup-config trước khi kết luận.

## 2. Open vSwitch và IDS packet mirroring

### Đã xác nhận bằng bằng chứng

- Open vSwitch 2.17.12 đã cài trên `mirrorserver`; dịch vụ `openvswitch-switch` từng báo `active`.
- Ảnh `ovs-vsctl show` thể hiện các bridge `br-mirror`, `br-dist15`, `br-dist14`, `br-edge` cùng các cổng ens tương ứng; `ovs-vsctl list Mirror` cho thấy các mirror objects và bộ đếm packet/byte tăng.
- Người dùng xác nhận đã đổi đường nối IDS qua node Network loại **Bridge** (hub ảo) và bật `PROMISC` cho các NIC phía IDS. `mirror_setup.md` ghi service tự bật UP/PROMISC cho IDS `ens5`–`ens8`.
- Có ảnh `tcpdump` trên IDS `ens6` thấy ICMP Echo Request/Reply VLAN 20 giữa `192.168.20.10` và `8.8.8.8`; đây là bằng chứng trực tiếp mirror đưa traffic tới IDS cho nhánh InternalBackup/Dist15.
- Người dùng xác nhận nhánh Dist13 mirror được; ảnh trước đó cho thấy alert `LOCAL TEST ICMP Echo Request` từ `192.168.10.16` tới `192.168.10.1` trong EVE, chứng minh đường capture + detection đã hoạt động cho luồng thử đó.

### Ánh xạ cổng ghi trong `mirror_setup.md` — cần đối chiếu topology đang chạy

| Nhánh | Bridge | Cổng OVS data | Output mirror | IDS NIC |
|---|---|---|---|---|
| Dist13 | `br-mirror` | `ens4`, `ens5` | `ens6` | `ens5` |
| Dist15 / InternalBackup | `br-dist15` | `ens7`, `ens8` | `ens9` | `ens6` |
| Dist14 | `br-dist14` | `ens10`, `ens11` | `ens12` | `ens7` |
| Edge Router / Core | `br-edge` | `ens13`, `ens14` | `ens15` | `ens8` |

### Chưa xác nhận

- Chưa có capture ICMP được gửi kèm cho IDS `ens7` (Dist14) và IDS `ens8` (Edge/Core). Counter tăng trên OVS một mình chưa chứng minh IDS nhận đúng gói.
- Chưa xác nhận các mirror/bridge và PNET links còn đúng sau lần khởi động lại lab gần nhất.
- Chưa có kiểm tra mới về `promisc-ids.service` (`systemctl is-enabled/is-active`) và cờ `PROMISC` trên cả bốn NIC IDS.

## 3. Suricata và rule

### Đã xác nhận

- Suricata 6.0.4 đã qua `sudo suricata -T -c /etc/suricata/suricata.yaml`, service từng `active (running)` và log cho thấy AF_PACKET threads chạy.
- Luật test ICMP `LOCAL TEST ICMP Echo Request` từng xuất hiện trong `/var/log/suricata/eve.json` sau khi ping được mirror tới IDS.
- File luật proposal `LOCAL_PROPOSAL.rules` đã được soạn trong workspace. Các luật là alert-only, gồm: TCP SYN từ DMZ vào internal; nhiều SYN tới DMZ; nhiều SYN từ một host nội bộ; ICMP echo request tăng cao.
- Người dùng cho biết đã sửa `rule-files:` trong `suricata.yaml`, và ảnh cho thấy có mục `local_proposal.rules` cùng `local-test.rules`/`suricata.rules`.

### Chưa xác nhận / cần đồng bộ

- Bạn trong nhóm sẽ TFTP file rule vào IDS; chưa có bằng chứng file đã được chép xong.
- Cần xác nhận **tên file thật** khớp với dòng `rule-files:`. File được soạn trong workspace tên `LOCAL_PROPOSAL.rules`, trong khi ảnh YAML hiển thị `local_proposal.rules`; Linux phân biệt chữ hoa/thường và dấu gạch nối với gạch dưới.
- Người dùng nói chưa restart Suricata sau khi sửa YAML vì chờ file rule. Vì vậy chưa xác nhận Suricata đang nạp luật mới.
- Chưa xác nhận bốn cổng IDS `ens5`–`ens8` đều được Suricata capture trong cấu hình AF_PACKET đang chạy; trước đó cấu hình AF_PACKET từng chỉ có `ens5`.
- Chưa xác nhận mỗi rule proposal đã được trigger có kiểm soát và cảnh báo hiện trong EVE.

## 4. Management / Orchestrator / Executor

### Đã xác nhận

- Management server dùng venv `~/orch-venv`; người dùng đã activate thành công. `import netmiko` trong venv trả `Netmiko OK: 4.6.0`.
- Trên `~/orchestrator` có `executor.py`, `listener.py`, `orchestrator.db`, `audit.log` và thư mục audit theo ảnh terminal.
- `executor.py` hiện có isolate/release qua Netmiko, dry-run mặc định, kiểm tra cấu hình VACL/interface, và `--save` để gọi save-config khi thành công.
- `listener.py` nhận syslog UDP, phân tích ACL deny/login failure, ghi events/incidents vào SQLite và tạo sự cố theo ngưỡng.
- Người dùng đã nói Listener và Executor chạy được riêng lẻ; chưa có ảnh kiểm chứng gần đây của lần chạy đó.

### Chưa xác nhận

- `executor.py` hiện tại **không phải chức năng backup**: `show running-config` chỉ được đọc để xác minh trạng thái cô lập/nhả; không lưu cấu hình ra file và không SCP sang itserver.
- `executor_full.py` và `README_EXECUTOR_FULL.md` mới được tạo trong workspace Codex. Chưa chuyển lên Management, chưa chạy, chưa kiểm tra IP quản trị của mọi thiết bị; danh sách mặc định chỉ có CoreSwitch `.40.1`, Access16 `.40.16`, Access17 `.40.17`.
- Chưa xác nhận Dashboard/approval flow, AI analysis, hoặc Listener gọi Executor. Tài liệu thiết kế không phải bằng chứng tích hợp đã xong.
- Chưa có bằng chứng cảnh báo Suricata được chuyển vào Listener/Orchestrator.

## 5. Backup và khôi phục

### Đã xác nhận

- Trên itserver (`192.168.20.10`), `rsnapshot` package đã cài (`1.4.3-2`), `/usr/bin/rsnapshot` có tồn tại và `sudo rsnapshot configtest` trả `Syntax OK`.
- `rsnapshot` không có systemd unit trên máy (`rsnapshot.service could not be found`); điều đó tự nó không có nghĩa package bị lỗi.
- Cấu hình chụp được có `snapshot_root /var/cache/rsnapshot/` và backup các đường dẫn `/home/`, `/etc/`, `/usr/local/` từ `localhost`.

### Chưa xác nhận / còn thiếu

- Các dòng hiện tại là local backup của itserver, không chứng minh có backup dữ liệu từ server khác.
- Chưa thấy cấu hình remote sources, SSH key/account giới hạn quyền, lịch cron/rsnapshot, retention đã chạy, checksum manifest, hay snapshot thực tế.
- Chưa có bằng chứng restore thử và xác minh hash/dịch vụ sau restore.
- Chưa xác nhận ACL cho phép luồng backup mà nhóm định triển khai. Lưu ý: theo proposal, Backup Server tự pull dữ liệu máy chủ; còn cấu hình Cisco được Management lấy bằng SSH rồi đẩy sang Backup Server bằng SCP. Đây là hai luồng riêng.
- Chưa xác nhận ClamAV đã hoạt động để quét snapshot trước restore.

## 6. Quarantine / malware scan

- VLAN 88 và một số đường trunk đã từng được cấu hình; có phép thử VPC7 ở VLAN 88 truy cập được Quarantine Server `192.168.88.10` và bị chặn khi thử Management/User VLAN. Bằng chứng này thuộc lần thử trước, chưa thay cho kiểm tra lại trạng thái hiện tại.
- Chưa có bằng chứng hoàn tất quy trình EICAR → phát hiện → cleanup → scan lại 0 phát hiện → restore/release.
- Trạng thái ClamAV hiện tại trên Quarantine Server/Backup Server chưa được cập nhật trong lượt trao đổi gần nhất.

## 7. Danh sách việc còn lại theo ưu tiên

1. **Chốt VACL VLAN 10:** trên Access16 và Access17 kiểm tra `show vlan filter`/`show vlan access-map`; nếu mục tiêu hiện thời là cho peer VLAN 10 liên lạc bình thường, xác nhận đã gỡ `vlan filter VLAN10_ISOLATION vlan-list 10` trên cả hai. Chỉ `write memory` sau khi đúng trạng thái mong muốn.
2. **Chốt rule Suricata:** xác nhận file đã TFTP, thống nhất đúng filename/case với YAML, chạy `suricata -T`, restart service, rồi kiểm tra một alert test.
3. **Xác minh full mirror:** capture test riêng ở IDS ens5, ens6, ens7, ens8 bằng traffic được tạo trên từng nhánh; chụp `ovs-vsctl show` và cờ PROMISC/service.
4. **Hoàn thiện backup cấu hình mạng:** đồng bộ/duyệt `executor_full.py`, nhập đúng IP quản trị thiết bị còn thiếu, chạy dry-run, sau đó backup thử; xác minh file + SHA-256 và SCP sang itserver.
5. **Hoàn thiện backup dữ liệu:** cấu hình remote sources/SSH/retention/cron trên itserver theo nguyên tắc pull; tạo snapshot và thực hiện restore test.
6. **Kiểm tra Quarantine:** cập nhật AV signatures, chạy EICAR test có kiểm soát, xác nhận phát hiện và scan lại sạch.
7. **Tích hợp Orchestrator:** chứng minh syslog hoặc Suricata alert → Listener/SQLite → sự cố chờ duyệt → Executor sau phê duyệt → audit; không để AI trực tiếp phát lệnh thiết bị.
8. **Chạy kịch bản demo đầu-cuối, thu bằng chứng, đồng bộ giờ, lưu cấu hình cuối (`write memory`) và hoàn thiện báo cáo/proposal.**

## 8. Các lệnh kiểm tra cuối nên lưu làm bằng chứng

```text
Core/Access: show ip ospf neighbor
Core/Access: show ip route
Access16/17: show vlan filter
Access16/17: show vlan access-map
Core/Dist: show interfaces trunk
Mirror server: sudo ovs-vsctl show
Mirror server: sudo ovs-vsctl --columns=name,output_port,select_all,statistics list Mirror
IDS: ip -br link
IDS: sudo tcpdump -ni ens5 -e -nn icmp
IDS: sudo tcpdump -ni ens6 -e -nn icmp
IDS: sudo tcpdump -ni ens7 -e -nn icmp
IDS: sudo tcpdump -ni ens8 -e -nn icmp
IDS: sudo suricata -T -c /etc/suricata/suricata.yaml
IDS: sudo systemctl status suricata --no-pager
itserver: sudo rsnapshot configtest
itserver: sudo crontab -l
Management: source ~/orch-venv/bin/activate && python -c "import netmiko; print(netmiko.__version__)"
```

Các lệnh trên là danh sách thu thập bằng chứng; không có nghĩa chúng đã được chạy trong trạng thái hiện tại.
