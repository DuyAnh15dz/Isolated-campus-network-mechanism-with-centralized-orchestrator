# Executor mở rộng cho CSN 301

File `executor_full.py` giữ các chức năng `isolate` / `release` của Executor hiện tại và thêm `backup` để lấy `show running-config` từ switch/router qua Netmiko.

## Điểm cần sửa theo lab

Trong đầu file, cập nhật `BACKUP_DEVICES` với **địa chỉ SSH quản trị đã xác nhận** của từng thiết bị. Mặc định chỉ có CoreSwitch (`192.168.40.1`), Access16 (`192.168.40.16`) và Access17 (`192.168.40.17`). Dist, Edge Router hoặc thiết bị khác chưa được tự đoán. Có thể bổ sung khi chạy bằng `--device 'TEN=IP'`.

`HOST_INVENTORY` vẫn là danh sách endpoint được phép cô lập. Kiểm tra switch, port, VLAN và sequence VACL theo cấu hình hiện tại trước khi dùng `isolate` / `release`.

## Cài file trên Management Server

Chuyển file vào `~/orchestrator/executor.py` sau khi sao lưu bản đang dùng; file mới không ghi đè trực tiếp bản cũ trong hướng dẫn này:

```bash
cp ~/orchestrator/executor.py ~/orchestrator/executor.py.bak
# Chép executor_full.py vào ~/orchestrator/executor.py bằng SCP/SFTP hoặc dán nội dung vào nano
source ~/orch-venv/bin/activate
cd ~/orchestrator
python3 executor.py --help
```

Netmiko phải import được trong `orch-venv`. Mật khẩu SSH thiết bị nhập khi được hỏi hoặc đọc từ `ORCH_PASS`; không đặt mật khẩu trực tiếp trong file.

## Lấy backup cấu hình thiết bị

Đầu tiên chạy dry-run để xem thiết bị và thư mục đích:

```bash
python3 executor.py backup
```

Khi danh sách IP đúng, lấy cấu hình về Management Server:

```bash
python3 executor.py backup --apply
```

Mỗi lần chạy tạo thư mục UTC riêng dưới `backups/network-config/`, một file `.cfg` cho từng thiết bị thành công và `manifest.json` chứa SHA-256, dung lượng và kết quả từng thiết bị. Quyền trên thư mục snapshot là `0700`, file cấu hình và manifest là `0600` vì running-config có thể chứa thông tin xác thực.

Thêm thiết bị chưa khai báo hoặc ghi đè địa chỉ:

```bash
python3 executor.py backup --device 'DistSwitch13=192.168.40.13' --device 'EdgeRouter=10.0.0.1'
```

Chỉ dùng các địa chỉ quản trị SSH đã kiểm tra; ví dụ trên là cú pháp minh họa, hãy thay bằng IP thật trong lab.

## Đẩy snapshot sang Backup Server

Proposal yêu cầu Management đẩy bản cấu hình sang Backup Server bằng SCP. Trước tiên cần cấu hình SSH key từ Management sang Backup Server và tạo sẵn thư mục nhận trên Backup Server, có quyền ghi cho tài khoản nhận. Sau đó:

```bash
python3 executor.py backup --apply --push 'eiu123@192.168.20.10:/backup/network-configs'
```

Lệnh SCP chép cả thư mục snapshot mới vào thư mục đích. Cần xác nhận ACL Management → Backup cho phép SSH và kiểm tra file đã tới Backup Server. Không dùng `--push` nếu SSH key/đích nhận chưa chuẩn bị; nếu không có cờ này snapshot chỉ nằm trên Management.

## Cô lập / nhả endpoint

Dry-run mặc định, không thay đổi switch:

```bash
python3 executor.py isolate 192.168.10.17 --level 2
python3 executor.py release 192.168.10.17
```

Áp thật cần thêm `--apply`; chỉ dùng `--save` sau khi đã xác nhận muốn lưu cấu hình switch:

```bash
python3 executor.py isolate 192.168.10.17 --level 2 --apply
python3 executor.py release 192.168.10.17 --apply --save
```

Các thao tác được ghi vào `audit.log`. Backup cấu hình mạng này chưa thay thế `rsnapshot`/`rsync` cho dữ liệu `/home`, web, mail, DNS, Orchestrator hoặc quy trình kiểm tra và khôi phục dữ liệu. Đây là phần backup riêng theo proposal.
