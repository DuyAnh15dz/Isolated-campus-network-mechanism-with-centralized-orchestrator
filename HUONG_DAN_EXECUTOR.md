# Hướng dẫn dùng `executor.py` (Executor v0)

`executor.py` tự động hóa đúng chu trình bạn đã làm tay khi cô lập VPC7: **chặn mọi gói IP của một máy, rồi (tùy mức) đưa cổng switch của máy đó sang VLAN 88 (Quarantine)**, và thả máy về như cũ khi xong. Nó dùng **Netmiko** qua SSH.

> **An toàn mặc định:** chỉ **in lệnh** (dry-run), **không lưu** cấu hình. Muốn áp thật phải thêm `--apply`; muốn lưu phải thêm `--save`. Mình đã chạy thử chế độ in lệnh và các trường hợp bị từ chối, nhưng **chưa chạy thử thật với Netmiko và thiết bị**. Lần đầu hãy thử trên VPC7 theo mục 5.

---

## 1. Điều kiện cần có

| Điều kiện | Cách kiểm tra |
|---|---|
| Chạy trên Management Server, trong venv có Netmiko | `source ~/orch-venv/bin/activate`, `python3 -c "import netmiko; print('ok')"` |
| SSH Netmiko tới các switch chạy được | `python3 ~/test_devices.py` in `OK` cho Access16 và Access17 |
| Switch đã có **VACL nền** VLAN 10 | Trên switch: `show vlan access-map` thấy `VLAN10_ISOLATION` với seq `10` (drop) và `20` (forward); `show vlan filter` thấy VLAN 10 |
| VLAN 88 chạy trên toàn đường tới Quarantine | `show interfaces trunk` thấy `88` ở mục `allowed and active` và `forwarding` trên Access, Dist, Core |
| Tên đăng nhập và mật khẩu thiết bị | Mặc định tên là `admin` (đổi bằng `--user`) |

Đặt file vào `~/orch/executor.py` (dán bằng `nano`, giống `listener.py`).

---

## 2. Cách hoạt động

| Lệnh | Việc làm trên switch chứa cổng của máy |
|---|---|
| `isolate <ip> --level 1` | Tạo ACL `ISOLATE_<ip>` (`permit ip host <ip> any` và `permit ip any host <ip>`) và một mục `vlan access-map VLAN10_ISOLATION <seq>` với `action drop`. Máy vẫn ở VLAN cũ nhưng **mất mọi kết nối IP**, kể cả tới gateway |
| `isolate <ip> --level 2` (mặc định) | Mức 1, thêm đổi cổng sang **VLAN 88** |
| `release <ip>` | Trả cổng về VLAN cũ, gỡ mục access-map và ACL |

Mục access-map dùng số thứ tự nhỏ hơn 10 (từ bảng `INVENTORY`) để khớp **trước** rule nền `seq 10`.

Sau khi áp, Executor **tự kiểm tra** (`show vlan access-map`, và `show running-config interface` với mức 2). Nếu không đạt thì **tự hoàn tác** bằng lệnh release. Mọi thao tác ghi vào `audit.log` (mỗi dòng một JSON).

**Từ chối chạy** khi mục tiêu là tài sản được bảo vệ (Management, IDS, các server, các gateway) hoặc không có trong `INVENTORY`.

---

## 3. Bảng `INVENTORY` (sửa đầu file)

```python
INVENTORY = {
    "192.168.10.11": {"name": "Access16", "switch": "192.168.40.16", "port": "Ethernet0/1", "vlan": 10, "vacl_seq": 1},
    "192.168.10.16": {"name": "Access16", "switch": "192.168.40.16", "port": "Ethernet0/2", "vlan": 10, "vacl_seq": 2},
    "192.168.10.17": {"name": "Access17", "switch": "192.168.40.17", "port": "Ethernet0/1", "vlan": 10, "vacl_seq": 3},
}
```

| Trường | Ý nghĩa |
|---|---|
| Khóa (IP) | IP của máy cần cô lập |
| `switch` | IP quản trị của switch có cổng máy cắm vào |
| `port` | Tên cổng trên switch |
| `vlan` | VLAN gốc để trả về khi `release` |
| `vacl_seq` | Số thứ tự trong access-map, **từ 1 đến 9, không trùng** giữa các máy đang bị cô lập cùng lúc (phải nhỏ hơn 10) |

Thêm máy mới: thêm một dòng, chọn `vacl_seq` chưa dùng trên **cùng switch**. Danh sách `PROTECTED` cũng ở đầu file.

---

## 4. Cách chạy

```bash
cd ~/orch
source ~/orch-venv/bin/activate
```

**Chỉ xem lệnh sẽ chạy (dry-run):**

```bash
python3 executor.py isolate 192.168.10.17 --level 2
python3 executor.py release 192.168.10.17
```

**Áp thật:**

```bash
python3 executor.py isolate 192.168.10.17 --level 2 --apply
python3 executor.py release 192.168.10.17 --apply
```

**Mật khẩu:** nhập khi được hỏi. Có thể dùng biến môi trường, nhưng nên nhập ẩn để khỏi lưu vào lịch sử shell:

```bash
read -s -p "Mat khau: " ORCH_PASS; export ORCH_PASS
```

**Tùy chọn:**

| Tùy chọn | Ý nghĩa |
|---|---|
| `--level 1` hoặc `--level 2` | Mức cô lập (chỉ cho `isolate`, mặc định 2) |
| `--apply` | Áp thật lên thiết bị (không có thì chỉ in lệnh) |
| `--save` | `write memory` sau khi thành công. **Đừng dùng khi đang thử**, chỉ dùng khi chủ ý lưu |
| `--user` | Tên đăng nhập (mặc định `admin`, hoặc biến `ORCH_USER`) |

---

## 5. Thử an toàn với VPC7 (từng bước)

1. **Dry-run:** `python3 executor.py isolate 192.168.10.17 --level 2`. Danh sách lệnh phải giống những gì bạn từng gõ tay: ACL `ISOLATE_192_168_10_17`, `vlan access-map VLAN10_ISOLATION 3`, `interface Ethernet0/1`, `switchport access vlan 88`.
2. **Chụp trạng thái trước:** trên Access17 `show running-config interface Ethernet0/1` (phải là `access vlan 10`) và `show vlan access-map`.
3. **Áp thật:** `python3 executor.py isolate 192.168.10.17 --level 2 --apply`. Phải thấy `[ok] da co lap va kiem tra thanh cong.`
4. **Kiểm tra từ VPC7.** Executor chỉ đổi VLAN của cổng, **không đổi IP của VPC**. Đặt IP dải 88 để thử:
   ```
   ip 192.168.88.50/24 192.168.88.1
   ping 192.168.88.10      -> thông (Quarantine Server)
   ping 192.168.40.10      -> bị chặn (administratively prohibited)
   ```
5. **Thả:** `python3 executor.py release 192.168.10.17 --apply`, rồi trên VPC7 `ip 192.168.10.17/24 192.168.10.1` và `ping 192.168.10.1`.
6. **Đối chiếu sau khi thả:** trên Access17 `show vlan access-map` không còn mục seq `3` hay ACL `ISOLATE_*`, và cổng đã về `vlan 10`.

Chỉ chạy `write memory` trên Access17 **sau khi** đã thả và kiểm tra xong.

---

## 6. Xử lý sự cố

| Thông báo hoặc hiện tượng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `TU CHOI: ... tai san duoc bao ve` | IP nằm trong `PROTECTED` | Đúng thiết kế, đừng cô lập tài sản này |
| `TU CHOI: ... khong co trong INVENTORY` | Máy chưa khai báo | Thêm vào `INVENTORY` |
| `Authentication failed` | Sai mật khẩu hoặc user | Kiểm tra `--user` và mật khẩu |
| `no acceptable kex algorithm` | Switch chỉ có thuật toán SSH cũ | Dùng đoạn vá `_preferred_kex` như trong `test_devices.py` |
| Timeout kết nối | Sai `switch` IP, ACL, hoặc switch chưa bật SSH | Chạy lại `test_devices.py` để thử riêng |
| `[LOI] kiem tra that bai, tu dong hoan tac` | Sau khi áp, switch không hiện đúng cấu hình | Xem `show vlan access-map`, `show running-config interface <port>` rồi chạy lại |
| `[CANH BAO] kiem tra chua dat` sau `release` | Còn dòng sót lại | Dọn tay (xem bên dưới) |

**Dọn tay nếu Executor dừng giữa chừng** (ví dụ mất mạng), trên switch ở chế độ cấu hình:

```
no vlan access-map VLAN10_ISOLATION <seq>
no ip access-list extended ISOLATE_<ip dạng gạch dưới>
interface <port>
 switchport access vlan <VLAN gốc>
```

Một mục access-map hay ACL `ISOLATE_*` bị **bỏ sót** sẽ làm máy đó mất kết nối IP (ARP vẫn qua), một trong những nguyên nhân khiến ping gateway timeout dù lớp 2 bình thường. Nếu bạn gặp lại triệu chứng này, kiểm tra `show vlan access-map` đầu tiên.

---

## 7. Giới hạn của bản v0

- Chỉ cô lập bằng **VACL và đổi VLAN cổng** trên switch Access; chưa chèn `deny` vào ACL ở Core.
- Chưa xử lý máy chủ trong DMZ (cần `shutdown` cổng ở DMZ Switch hoặc `deny` ở `DMZ_IN` trên Edge).
- `INVENTORY` là bảng tĩnh; chưa tự dò máy theo ARP hoặc bảng MAC.
- Không đổi IP của máy; máy Linux sẽ cần cấu hình mạng phù hợp VLAN 88 (hoặc DHCP).
- Chưa nối với Listener và Dashboard: hiện bạn gọi tay từ dòng lệnh. Bước tiếp theo là Dashboard có nút Approve/Reject gọi các hàm này.
- Mật khẩu thiết bị nhập mỗi lần chạy; về sau nên lưu trong tệp `.env` có quyền hạn chế.
