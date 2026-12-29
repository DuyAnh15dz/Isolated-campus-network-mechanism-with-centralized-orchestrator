# Trạng thái dự án CSN 301 — 17/11/2026

## Đã xác nhận hoàn tất

- SSH từ Management Server tới 10 thiết bị mạng Cisco hoạt động. Script Netmiko chạy `show clock` thành công trên Core, Edge, DMZ-SW, Dist13/14/15, Access16/17/18 và Quarantine Switch.
- `rsync` và `rsnapshot` đã cài trên Internal/Backup Server. Ảnh xác nhận `rsync version 3.2.7`; lệnh `rsnapshot -V` chạy được và hiện phần trợ giúp.
- Đã chạy `write memory` trên các thiết bị vừa cấu hình; người dùng xác nhận mục lưu cấu hình hoàn tất. Tiếp tục lưu cấu hình sau mọi thay đổi mới.
- Suricata trên IDS tải bộ luật ET Open bằng `suricata-update`. Ban đầu luật được ghi vào `/var/lib/suricata/rules`, trong khi cấu hình trỏ `/etc/suricata/rules`; sau đó đã chạy `sudo suricata-update -o /etc/suricata/rules` và kiểm tra `sudo suricata -T -c /etc/suricata/suricata.yaml`. Ảnh mới nhất báo `Configuration provided was successfully loaded. Exiting.`
- VACL trên Access16 đã xác nhận: `VLAN10_ISOLATION` sequence 10 drop, sequence 20 forward; `show vlan filter` cho thấy đang lọc VLAN 10; ACL `INTRA_VLAN10` chặn tới/từ gateway `192.168.10.1` và khớp lưu lượng trong `192.168.10.0/24` để VACL drop.
- Access17 được cấu hình trunk cho VLAN 10,40,88 và VACL VLAN 10 đã được áp theo ảnh terminal.
- VLAN 88 đã được thêm vào danh sách trunk của các nhánh người dùng theo các ảnh gửi: Core e0/2, e0/3; Dist13/14; Access17. Trên Dist14, VLAN 88 `QUARANTINE` đã được tạo và `write` thành công; `show vlan` báo VLAN 88 active.

## Phần mềm máy chủ

- Quarantine Server: gói ClamAV đã cài (phiên bản 1.5.4). `daily.cvd` và `bytecode.cvd` đã cập nhật thành công.
- `main.cvd` chưa xác nhận tải xong. ClamAV báo HTTP 429 từ CDN và cooldown đến **18/11/2026 22:03:37**. Tránh chạy `freshclam` lặp lại trước thời điểm đó; sau cooldown chạy một lần và kiểm tra kết quả.
- Ảnh trước báo `clamd` socket chưa tồn tại; chưa xác nhận `clamav-daemon` đang hoạt động. Sau khi dữ liệu cập nhật xong, kiểm tra/bật daemon và thử quét.
- IDS: luật đã được nạp/kiểm tra thành công theo ảnh sau cùng.

## VLAN 88 / VACL — việc kế tiếp

1. Trên Dist14 kiểm tra lại:
   ```text
   show interfaces trunk
   show spanning-tree vlan 88
   ```
   VLAN 88 cần xuất hiện trong `allowed and active` và `spanning-tree forwarding` trên trunk hướng Core (Et0/0) và Access17 (Et0/1).
2. Kiểm tra Access17 và Core tương ứng. Xác nhận VLAN 88 tồn tại ở mọi switch cần mang VLAN đó; VLAN phải active và trunk forwarding ở từng đoạn.
3. Dist13: ảnh cho thấy VLAN 88 được phép/active trên trunk nhưng chưa xuất hiện trong danh sách spanning-tree forwarding. Kiểm tra `show spanning-tree vlan 88` và đầu trunk đối diện. Chỉ cần sửa nhánh Dist13 nếu muốn hỗ trợ cách ly máy ở Access16.
4. Kiểm tra Core SVI VLAN 88 (`192.168.88.1/24`) và Quarantine Server (`192.168.88.10/24`, gateway `192.168.88.1`).
5. Khi đường trunk sẵn sàng, kiểm tra cách ly trên một VPC thử nghiệm, không chuyển máy thật trước khi xác nhận đường đi. VPC7 nằm sau Access17 theo sơ đồ; cổng Access17 e0/1 được ghi là cổng xuống VPC7, nhưng xác minh bằng `show vlan brief`/`show running-config interface Ethernet0/1` trước khi đổi VLAN.
6. Cổng thử: chuyển access port của VPC7 sang VLAN 88; đặt IP thử `192.168.88.50/24`, gateway `192.168.88.1`; ping `192.168.88.10`. Sau thử, trả cổng về VLAN 10 và khôi phục IP VPC7 `192.168.10.17/24`.
7. `write memory` trên từng switch đã thay đổi và lưu lab trong PNETLab.

## Các việc lớn còn lại

- Xác nhận/gỡ ACL Internet tạm trên Core nếu còn; lưu lại bằng `write memory`.
- Xác nhận syslog trên các thiết bị chưa được xác nhận đầy đủ (Dist14/15, Access17/18, Quarantine Switch, DMZ Switch); SSH đã thành công tới toàn bộ thiết bị.
- Hoàn thiện kiểm thử VLAN 88/VACL trên Access17 (và Access16 nếu nhánh đó cũng cần cách ly).
- Cấu hình SPAN để IDS thấy lưu lượng cần giám sát; cấu hình Suricata `HOME_NET`/capture interface phù hợp. Hiện kết nối IDS trong VLAN 40 chưa đảm bảo nhìn thấy lưu lượng các VLAN người dùng.
- Xây dựng Orchestrator (syslog/API listener, xử lý cảnh báo, SQLite, rule-based/human approval, Netmiko executor, dashboard).
- Hoàn thiện quy trình kiểm thử đầu-cuối: phát hiện → cô lập → quét ClamAV → phục hồi từ backup; thu bằng chứng và dọn rule tạm.
- Sau mọi thay đổi: `write memory` trên Cisco, Save lab trong PNETLab, cập nhật tài liệu trạng thái.

## Lệnh kiểm tra nhanh tiếp theo

**Dist14:**
```text
show vlan brief
show interfaces trunk
show spanning-tree vlan 88
```

**Access17:**
```text
show vlan brief
show interfaces trunk
show vlan filter
show vlan access-map
show ip access-lists INTRA_VLAN10
```

**Core:**
```text
show ip interface brief | include Vlan88
show interfaces trunk
```

**ClamAV sau cooldown:**
```bash
sudo freshclam
sudo systemctl enable --now clamav-daemon
sudo systemctl status clamav-daemon --no-pager
```

> Lưu ý: đây là ảnh chụp trạng thái theo kết quả/ảnh người dùng đã gửi đến thời điểm ghi file. Những điểm ghi “chưa xác nhận” cần được kiểm tra trên lab trực tiếp.
