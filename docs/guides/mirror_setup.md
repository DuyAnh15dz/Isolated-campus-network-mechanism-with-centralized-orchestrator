# Báo Cáo & Tài Liệu Cấu Hình Hệ Thống Port Mirroring (OVS + PNETLab + Suricata IDS)

## 1. Tóm Tắt Các Vấn Đề Đã Giải Quyết Thành Công

### 1.1. Ánh xạ chính xác các Bridge và Port trên Open vSwitch (`Mirror server`)
Do cơ chế đánh số thiết bị PCI của Linux trên môi trường ảo hóa QEMU/PNETLab, thứ tự interface `ens*` có sự chênh lệch so với nhãn cổng trên giao diện web. Đã xác định và kiểm chứng luồng gói tin thực tế qua từng Bridge:

| Nhánh mạng | Bridge OVS | Cổng In/Out | Cổng Mirror (`output-port`) | Cổng nhận trên `IDS (Suricata)` |
| :--- | :--- | :--- | :--- | :--- |
| **Dist Switch13** *(VPC, VPC6)* | `br-mirror` | `ens4`, `ens5` | `ens6` *(e3)* | `ens5` *(e2)* |
| **Dist Switch15** *(InternalBackup IT)* | `br-dist15` | `ens7`, `ens8` | `ens9` *(e6)* | `ens6` *(e3)* |
| **Dist Switch14** *(VPC7)* | `br-dist14` | `ens10`, `ens11` | `ens12` *(e9)* | `ens7` *(e4)* |
| **Edge Router / CoreSwitch** *(Internet)* | `br-edge` | `ens13`, `ens14` | `ens15` *(e12)* | `ens8` *(e5)* |

### 1.2. Khắc phục lỗi mất gói tin Unicast (ICMP) giữa `Mirror server` và `IDS`
* **Nguyên nhân:** Đường nối điểm-điểm (Point-to-Point) mặc định trên PNETLab tạo ra Linux Bridge ngầm có tính năng học địa chỉ MAC (`ageing_time`), dẫn đến việc chặn các gói tin Unicast (ICMP, TCP/UDP) có địa chỉ MAC đích không thuộc về máy ảo `IDS` (trong khi vẫn cho gói Broadcast/Multicast như STP, CDP đi qua).
* **Giải pháp:** Chèn 4 node **`Network` (loại `Bridge` / Hub ảo)** độc lập làm trung gian cho 4 đường truyền từ `Mirror server` sang `IDS (Suricata)`.
* **Kết quả:** Máy `IDS` tại cổng `ens6` đã nhận đầy đủ cả hai chiều gói tin `ICMP echo request` và `ICMP echo reply` bọc thẻ `802.1Q (VLAN 20)` từ `InternalBackup Server (192.168.20.10)` đi ra `8.8.8.8`.

---

## 2. Cấu Hình Tự Động Kích Hoạt Card Mạng (Auto UP & Promiscuous Mode)

Hệ thống chạy trên **Ubuntu 22.04**, sử dụng **Netplan** (`/etc/netplan/50-cloud-init.yaml`) kết hợp với **Systemd Service** để đảm bảo toàn bộ cổng mạng tự động bật `UP` và `PROMISC` ngay khi khởi động lại máy ảo.

### 2.1. Cấu hình trên `Mirror server` (Auto UP `ens4` – `ens15`)

Chỉnh sửa file `/etc/netplan/50-cloud-init.yaml`:

```yaml
network:
  version: 2
  ethernets:
    # Giữ nguyên cấu hình cổng quản lý (ens3) hiện có tại đây...
    ens4:
      dhcp4: false
      dhcp6: false
      optional: true
    ens5:
      dhcp4: false
      dhcp6: false
      optional: true
    ens6:
      dhcp4: false
      dhcp6: false
      optional: true
    ens7:
      dhcp4: false
      dhcp6: false
      optional: true
    ens8:
      dhcp4: false
      dhcp6: false
      optional: true
    ens9:
      dhcp4: false
      dhcp6: false
      optional: true
    ens10:
      dhcp4: false
      dhcp6: false
      optional: true
    ens11:
      dhcp4: false
      dhcp6: false
      optional: true
    ens12:
      dhcp4: false
      dhcp6: false
      optional: true
    ens13:
      dhcp4: false
      dhcp6: false
      optional: true
    ens14:
      dhcp4: false
      dhcp6: false
      optional: true
    ens15:
      dhcp4: false
      dhcp6: false
      optional: true
```

Áp dụng cấu hình:
```bash
sudo netplan apply
```
*(Ghi chú: Cấu hình của Open vSwitch được lưu tự động trong `/etc/openvswitch/conf.db`, sẽ tự động kích hoạt lại các bridge và session mirror ngay khi các cổng `ens4`–`ens15` lên trạng thái `UP`).*

---

### 2.2. Cấu hình trên `IDS (Suricata)` (Auto UP & Auto Promisc `ens5` – `ens8`)

#### Bước 1: Cấu hình Netplan (`/etc/netplan/50-cloud-init.yaml`)
Thêm 4 cổng nhận mirror vào mục `ethernets:`:

```yaml
network:
  version: 2
  ethernets:
    # Giữ nguyên cấu hình cổng quản lý hiện có tại đây...
    ens5:
      dhcp4: false
      dhcp6: false
      optional: true
    ens6:
      dhcp4: false
      dhcp6: false
      optional: true
    ens7:
      dhcp4: false
      dhcp6: false
      optional: true
    ens8:
      dhcp4: false
      dhcp6: false
      optional: true
```

Áp dụng cấu hình:
```bash
sudo netplan apply
```

#### Bước 2: Systemd Service tự động bật chế độ `PROMISC` (`/etc/systemd/system/promisc-ids.service`)
Vì Netplan trên Ubuntu 22.04 không hỗ trợ trực tiếp tham số `promisc`, sử dụng service sau để bật chế độ lắng nghe hỗn tạp (`promisc on`) khi khởi động:

```ini
[Unit]
Description=Enable Promiscuous Mode on IDS Mirror Interfaces
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'for i in ens5 ens6 ens7 ens8; do /sbin/ip link set \$i up promisc on; done'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

Lệnh kích hoạt service:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now promisc-ids.service
```

---

## 3. Các Lệnh Kiểm Tra & Vận Hành Nhanh

* **Kiểm tra trạng thái các cổng trên Linux:**
  ```bash
  ip -br link show
  ```
* **Kiểm tra danh sách Bridge và Mirror trên Open vSwitch:**
  ```bash
  sudo ovs-vsctl show
  sudo ovs-vsctl list mirror
  ```
* **Bắt gói tin có gắn thẻ VLAN (`802.1Q`) trên máy `IDS`:**
  ```bash
  sudo tcpdump -i ens6 -e -nn "vlan and host 8.8.8.8"
  ```
