# Dashboard duyệt cô lập

Dashboard đọc `incidents` trong `orchestrator.db`. Khi operator bấm **Duyệt và cô lập**, ứng dụng kiểm tra IP với `HOST_INVENTORY`/`PROTECTED`, gọi `executor.run_host_action(..., apply=True)`, xác minh cấu hình trên switch rồi cập nhật trạng thái incident. Chọn mức 1 để dùng VACL; mức 2 thêm chuyển cổng sang VLAN 88. IP không nằm trong inventory hoặc IP được bảo vệ sẽ không có nút cô lập.

Mật khẩu đăng nhập dashboard nằm trong file môi trường systemd. Mật khẩu SSH switch chỉ nhập lúc bấm duyệt, không ghi vào DB hoặc audit log. Dịch vụ chỉ nghe trên `127.0.0.1:8080`; truy cập từ máy Windows bằng SSH tunnel.

## 1. Chép file lên Management Server

Chép các file này vào `/home/eiu123/orchestrator/`:

- `dashboard.py`
- `executor.py` (phiên bản có `run_host_action()` trả về kết quả `ok`/`rolled_back`/`check_failed`)
- `dashboard.service`

Đảm bảo chúng cùng thư mục với `listener.py`, `orchestrator.db` và thư mục `orch-venv` ở `/home/eiu123/orch-venv`.

## 2. Tạo thông tin đăng nhập dashboard

Trên Management Server:

```bash
sudo install -d -o root -g root -m 0700 /etc/orchestrator
sudo nano /etc/orchestrator/dashboard.env
```

Điền các dòng sau, thay hai giá trị `CHANGE_ME` bằng chuỗi riêng của nhóm (không dùng lại mật khẩu switch):

```ini
DASHBOARD_USER=operator
DASHBOARD_PASSWORD=CHANGE_ME_LONG_RANDOM_PASSWORD
DASHBOARD_SECRET=CHANGE_ME_LONG_RANDOM_SECRET
ORCH_DB=/home/eiu123/orchestrator/orchestrator.db
ORCH_AUDIT=/home/eiu123/orchestrator/audit.log
ORCH_USER=admin
DASHBOARD_PORT=8080
```

Lưu file, sau đó khóa quyền đọc:

```bash
sudo chown root:root /etc/orchestrator/dashboard.env
sudo chmod 600 /etc/orchestrator/dashboard.env
```

`ORCH_USER` phải là username SSH của switch mà `executor.py` đang dùng. Mật khẩu switch được nhập riêng trong form duyệt.

## 3. Cài và bật service

```bash
sudo install -m 0644 ~/orchestrator/dashboard.service /etc/systemd/system/dashboard.service
sudo systemctl daemon-reload
sudo systemctl enable --now dashboard.service
sudo systemctl status dashboard.service --no-pager
sudo journalctl -u dashboard.service -n 50 --no-pager
```

Nếu báo `No module named flask` hoặc `netmiko`, kiểm tra thư viện trong venv:

```bash
source ~/orch-venv/bin/activate
python -m pip show Flask netmiko
```

## 4. Mở dashboard qua SSH tunnel

Giữ service chỉ nghe `127.0.0.1`. Trên Windows PowerShell, mở một cửa sổ terminal và để lệnh này chạy:

```powershell
ssh -L 8080:127.0.0.1:8080 eiu123@192.168.40.10
```

Nếu Management Server có SSH IP khác, thay `192.168.40.10` bằng IP SSH thực tế. Sau khi SSH đăng nhập thành công, mở trình duyệt tại:

```text
http://127.0.0.1:8080
```

Đăng nhập bằng `DASHBOARD_USER`/`DASHBOARD_PASSWORD` trong file môi trường.

## 5. Diễn tập luồng duyệt

1. Tạo cảnh báo Suricata severity 2 trở xuống từ một endpoint thử nghiệm có trong `HOST_INVENTORY`, ví dụ `192.168.10.17`.
2. Tải lại dashboard; kiểm tra IP nguồn, chi tiết cảnh báo và asset/switch/port.
3. Chọn mức 1 hoặc 2, nhập thông tin người duyệt, lý do và mật khẩu SSH switch; bấm **Duyệt và cô lập**.
4. Dashboard gọi Executor. Mức 1 thành công đổi incident thành `ISOLATED`; mức 2 thành công đổi thành `QUARANTINED`. Nếu cấu hình hoặc xác minh lỗi, incident thành `FAILED`; Executor sẽ thử rollback khi xác minh cô lập thất bại.
5. Kiểm tra lịch sử:

```bash
sudo journalctl -u dashboard.service -n 80 --no-pager
tail -n 20 ~/orchestrator/audit.log
sqlite3 -header -column ~/orchestrator/orchestrator.db "select id,rule,src,level,status,details from incidents order by id desc limit 10;"
```

**Lưu ý:** dashboard chỉ phê duyệt và cô lập; nó chưa tự quét ClamAV, dọn malware, khôi phục backup hoặc tự release. Alert có nguồn như `192.168.20.10` (IT server) sẽ không được phép cô lập bởi vì IP này được đánh dấu protected trong Executor.
