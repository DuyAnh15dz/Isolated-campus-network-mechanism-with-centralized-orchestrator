#!/usr/bin/env python3
"""Approval dashboard for CSN 301 Orchestrator: Isolate, Release, and Restore from Backup."""
from __future__ import annotations

import hmac
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, abort, flash, redirect, render_template_string, request, session, url_for

import executor


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("ORCH_DB", str(BASE_DIR / "orchestrator.db")))
AUDIT_PATH = Path(os.environ.get("ORCH_AUDIT", str(BASE_DIR / "audit.log")))
BACKUP_ROOT = Path(os.environ.get("ORCH_BACKUP_ROOT", str(BASE_DIR / "backups/network-config")))
WEB_USER = os.environ.get("DASHBOARD_USER", "")
WEB_PASSWORD = os.environ.get("DASHBOARD_PASSWORD", "")
APP_SECRET = os.environ.get("DASHBOARD_SECRET", "")

if not WEB_USER or not WEB_PASSWORD:
    raise SystemExit("Set DASHBOARD_USER and DASHBOARD_PASSWORD before starting the dashboard.")
if not APP_SECRET:
    APP_SECRET = secrets.token_urlsafe(32)

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")


def db_connect():
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=15000")
    return db


@contextmanager
def db_session():
    db = db_connect()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_snapshots() -> list[dict]:
    if not BACKUP_ROOT.is_dir():
        return []
    snaps = []
    for p in sorted(BACKUP_ROOT.iterdir(), reverse=True):
        manifest_file = p / "manifest.json"
        if p.is_dir() and manifest_file.is_file():
            try:
                dt = datetime.strptime(p.name, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).astimezone()
                time_str = dt.strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                time_str = p.name
            try:
                data = json.loads(manifest_file.read_text(encoding="utf-8"))
                dev_count = len(data.get("devices", []))
                label = f"{time_str} ({dev_count} thiết bị · {p.name})"
            except Exception:
                label = f"{time_str} ({p.name})"
            snaps.append({"id": p.name, "label": label})
    return snaps


@app.before_request
def protect_dashboard():
    auth = request.authorization
    if (
        auth is None
        or not hmac.compare_digest(auth.username or "", WEB_USER)
        or not hmac.compare_digest(auth.password or "", WEB_PASSWORD)
    ):
        response = app.response_class(
            "Authentication required",
            401,
            {"WWW-Authenticate": 'Basic realm="CSN301 Orchestrator"'},
        )
        abort(response)
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        expected = session.get("csrf", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Invalid or expired form token. Reload the page and try again.")


PAGE = r"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CSN301 Orchestrator</title>
<style>
body{font:15px system-ui,sans-serif;background:#f3f5f8;color:#17202a;margin:0}main{max-width:1280px;margin:32px auto;padding:0 18px}
h1{margin-bottom:4px}.sub{color:#596579;margin-top:0}.card{background:white;border:1px solid #dce2ea;border-radius:12px;padding:18px;margin:16px 0;box-shadow:0 2px 8px #17202a0a}
.row{display:flex;gap:12px;flex-wrap:wrap}.pill{border-radius:99px;padding:4px 10px;background:#eef2f7;font-size:13px}.pending{background:#fff2cc}.danger{color:#8c2424;background:#fff0ef;padding:10px;border-radius:8px}
table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:9px;border-bottom:1px solid #e7ebf0;vertical-align:middle}code{background:#f1f3f6;padding:2px 5px;border-radius:4px}
input,select,button{font:inherit;padding:7px 10px;border:1px solid #c9d1dc;border-radius:7px}button{background:#166534;color:white;border:0;font-weight:650;cursor:pointer}
button.reject{background:#8b1e1e}button.release{background:#1d4ed8}button.restore{background:#7e22ce}
label{display:block;margin:8px 0 4px}.muted{color:#64748b}.actions{display:flex;gap:10px;align-items:end;flex-wrap:wrap}.flash{padding:10px;border-radius:7px;background:#e7f5ec;margin-bottom:12px}
</style></head><body><main>
<h1>CSN301 Orchestrator</h1><p class="sub">Pha 2: Cô lập · Pha 3: Quét diệt Quarantine · Pha 4: Xác thực SHA-256 & Khôi phục Backup.</p>
{% with messages=get_flashed_messages() %}{% for message in messages %}<div class="flash">{{message}}</div>{% endfor %}{% endwith %}

<div class="card"><h2>Đang chờ duyệt ({{incidents|length}})</h2>
{% if not incidents %}<p class="muted">Không có sự cố chờ duyệt.</p>{% endif %}
{% for i in incidents %}<section class="card">
 <div class="row"><strong>#{{i.id}} · {{i.rule}}</strong><span class="pill pending">{{i.status}}</span><span class="pill">{{i.level}}</span><span class="pill">{{i.created_text}}</span></div>
 <p>{{i.details}}</p><p>Nguồn: <code>{{i.src}}</code></p>
 {% if i.target_ok %}
  <p>Inventory: {{i.asset.name}} · switch {{i.asset.switch}} · port {{i.asset.port}} · VLAN {{i.asset.vlan}}</p>
  <form method="post" action="{{url_for('approve', incident_id=i.id)}}">
   <input type="hidden" name="csrf" value="{{csrf}}">
   <div class="actions">
    <div><label>Mức xử lý</label><select name="level"><option value="1">1 — Cô lập mềm (VACL)</option><option value="2">2 — Cô lập + chuyển VLAN 88</option></select></div>
    <div><label>Mật khẩu SSH switch</label><input type="password" name="device_password" required autocomplete="current-password"></div>
    <div><label>Người duyệt</label><input name="approver" required maxlength="80" value="{{web_user}}"></div>
    <div><label>Lý do</label><input name="reason" required maxlength="300" value="Duyệt cô lập theo cảnh báo"></div>
    <label><input type="checkbox" name="save_config" value="yes"> Lưu cấu hình</label>
    <button type="submit" onclick="return confirm('Xác nhận gọi Executor để cô lập đúng IP {{i.src}}?')">Duyệt và cô lập</button>
   </div>
  </form>
 {% else %}
  <p class="danger">Không thể cô lập tự động: IP nguồn không nằm trong HOST_INVENTORY hoặc là tài sản được bảo vệ.</p>
 {% endif %}
 <form method="post" action="{{url_for('reject', incident_id=i.id)}}" class="actions" style="margin-top:12px">
  <input type="hidden" name="csrf" value="{{csrf}}"><input name="reason" required maxlength="300" placeholder="Lý do từ chối">
  <input name="approver" required maxlength="80" value="{{web_user}}"><button class="reject" type="submit">Từ chối</button>
 </form>
</section>{% endfor %}</div>

<div class="card"><h2>Đã xử lý gần đây & Khôi phục hệ thống (Pha 4)</h2>
{% if recent %}<table><tr><th>ID</th><th>Luật</th><th>Nguồn</th><th>Thời điểm sự cố</th><th>Trạng thái</th><th>Hành động Gỡ cô lập / Khôi phục từ Backup</th></tr>
{% for i in recent %}<tr>
 <td>{{i.id}}</td><td>{{i.rule}}</td><td><code>{{i.src}}</code></td><td><small>{{i.created_text}}</small></td>
 <td><strong>{{i.status}}</strong></td>
 <td>
  {% if i.status in ('ISOLATED', 'QUARANTINED') %}
   <form method="post" action="{{url_for('release', incident_id=i.id)}}" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
    <input type="hidden" name="csrf" value="{{csrf}}">
    <input type="password" name="device_password" required placeholder="Pass SSH switch" style="width:130px">
    <button class="release" type="submit" onclick="return confirm('Xác nhận gỡ cô lập cho {{i.src}}?')">1. Gỡ cô lập (Release)</button>
   </form>
  {% elif i.status == 'RELEASED' %}
   {% if snapshots %}
    <form method="post" action="{{url_for('restore', incident_id=i.id)}}" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
     <input type="hidden" name="csrf" value="{{csrf}}">
     <select name="snapshot" title="Chọn bản backup sạch trước thời điểm bị nhiễm">
      {% for s in snapshots %}<option value="{{s.id}}">{{s.label}}</option>{% endfor %}
     </select>
     <input type="password" name="device_password" required placeholder="Pass SSH switch" style="width:130px">
     <button class="restore" type="submit" onclick="return confirm('Xác thực SHA-256 và khôi phục cấu hình sạch cho switch quản lý {{i.src}}?')">2. Restore từ Backup</button>
    </form>
   {% else %}
    <span class="muted">Chưa có bản snapshot backup nào (chạy executor.py backup --apply trước)</span>
   {% endif %}
  {% elif i.status == 'RESTORED' %}
   <span style="color:#166534;font-weight:600">✓ Đã xác thực SHA-256 & Khôi phục sạch</span>
  {% else %}
   <span class="muted">—</span>
  {% endif %}
 </td>
</tr>{% endfor %}</table>
{% else %}<p class="muted">Chưa có sự cố đã xử lý.</p>{% endif %}</div>
</main></body></html>"""


def enrich_incident(row, db):
    item = dict(row)
    try:
        item["created_text"] = datetime.fromtimestamp(item["created"]).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OSError):
        item["created_text"] = "—"
    asset = executor.HOST_INVENTORY.get(item["src"])
    item["target_ok"] = bool(asset and item["src"] not in executor.PROTECTED)
    item["asset"] = asset
    return item


@app.get("/")
def index():
    session["csrf"] = secrets.token_urlsafe(24)
    with db_session() as db:
        pending = db.execute(
            "SELECT id,created,rule,src,level,status,details FROM incidents "
            "WHERE status='PENDING_APPROVAL' ORDER BY created DESC LIMIT 100"
        ).fetchall()
        completed = db.execute(
            "SELECT id,created,rule,src,level,status,details FROM incidents "
            "WHERE status!='PENDING_APPROVAL' ORDER BY created DESC LIMIT 30"
        ).fetchall()
        incidents = [enrich_incident(row, db) for row in pending]
        recent = [enrich_incident(row, db) for row in completed]
    return render_template_string(
        PAGE,
        incidents=incidents,
        recent=recent,
        snapshots=get_snapshots(),
        csrf=session["csrf"],
        web_user=WEB_USER,
    )


def change_status(incident_id: int, expected: str, target: str) -> dict | None:
    with db_session() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None or row["status"] != expected:
            db.rollback()
            return None
        db.execute(
            "UPDATE incidents SET status=? WHERE id=? AND status=?",
            (target, incident_id, expected),
        )
        db.commit()
        return dict(row)


@app.post("/incidents/<int:incident_id>/approve")
def approve(incident_id: int):
    password = request.form.get("device_password", "")
    approver = request.form.get("approver", "").strip()[:80]
    reason = request.form.get("reason", "").strip()[:300]
    try:
        level = int(request.form.get("level", "1"))
    except ValueError:
        abort(400, "Invalid isolation level")
    if not password or not approver or not reason or level not in (1, 2):
        abort(400, "Missing required approval field")
    incident = change_status(incident_id, "PENDING_APPROVAL", "ISOLATING")
    if incident is None:
        flash("Sự cố đã được xử lý.")
        return redirect(url_for("index"))
    ip = incident["src"]
    try:
        executor.check_target(ip)
        args = SimpleNamespace(
            action="isolate",
            ip=ip,
            level=level,
            apply=True,
            save=(request.form.get("save_config") == "yes"),
            user=os.environ.get("ORCH_USER", "eiu123"),
            audit_file=AUDIT_PATH,
        )
        result = executor.run_host_action(args, password)
        final_status = ("QUARANTINED" if level == 2 else "ISOLATED") if result == "ok" else "FAILED"
        with db_session() as db:
            db.execute("UPDATE incidents SET status=? WHERE id=?", (final_status, incident_id))
            db.commit()
        flash(f"Incident #{incident_id}: {final_status}; Executor result={result}.")
    except Exception as exc:
        with db_session() as db:
            db.execute("UPDATE incidents SET status='FAILED' WHERE id=?", (incident_id,))
            db.commit()
        flash(f"Cô lập thất bại cho {ip}: {exc}")
    finally:
        password = ""
    return redirect(url_for("index"))


@app.post("/incidents/<int:incident_id>/release")
def release(incident_id: int):
    password = request.form.get("device_password", "")
    if not password:
        abort(400, "Missing switch password")
    with db_session() as db:
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None or row["status"] not in ("ISOLATED", "QUARANTINED"):
            flash("Sự cố không ở trạng thái đang bị cô lập.")
            return redirect(url_for("index"))
    ip = row["src"]
    try:
        executor.check_target(ip)
        args = SimpleNamespace(
            action="release",
            ip=ip,
            apply=True,
            save=False,
            user=os.environ.get("ORCH_USER", "eiu123"),
            audit_file=AUDIT_PATH,
        )
        result = executor.run_host_action(args, password)
        if result == "ok":
            with db_session() as db:
                db.execute("UPDATE incidents SET status='RELEASED' WHERE id=?", (incident_id,))
                db.commit()
            flash(f"Đã gỡ cô lập thành công cho {ip}. Sẵn sàng khôi phục từ bản backup sạch.")
        else:
            flash(f"Gỡ cô lập chưa hoàn tất: {result}")
    except Exception as exc:
        flash(f"Lỗi khi gỡ cô lập {ip}: {exc}")
    finally:
        password = ""
    return redirect(url_for("index"))


@app.post("/incidents/<int:incident_id>/restore")
def restore(incident_id: int):
    password = request.form.get("device_password", "")
    snap_name = request.form.get("snapshot", "").strip()
    if not password or not snap_name or Path(snap_name).name != snap_name:
        abort(400, "Invalid snapshot or missing password")
    with db_session() as db:
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None or row["status"] != "RELEASED":
            flash("Cần gỡ cô lập (Release) trước khi thực hiện Restore.")
            return redirect(url_for("index"))
    ip = row["src"]
    asset = executor.HOST_INVENTORY.get(ip)
    if not asset:
        flash(f"Không tìm thấy thiết bị quản lý cho {ip} trong Inventory.")
        return redirect(url_for("index"))
    try:
        snap_dir = BACKUP_ROOT / snap_name
        executor.restore_from_snapshot(
            snap_dir,
            asset["name"],
            os.environ.get("ORCH_USER", "eiu123"),
            password,
            AUDIT_PATH,
            save=True,
        )
        with db_session() as db:
            db.execute("UPDATE incidents SET status='RESTORED' WHERE id=?", (incident_id,))
            db.commit()
        flash(f"Pha 4 hoàn tất: Đã kiểm tra SHA-256 hợp lệ và khôi phục cấu hình sạch cho {asset['name']} từ snapshot {snap_name}!")
    except Exception as exc:
        flash(f"Khôi phục thất bại: {exc}")
    finally:
        password = ""
    return redirect(url_for("index"))


@app.post("/incidents/<int:incident_id>/reject")
def reject(incident_id: int):
    approver = request.form.get("approver", "").strip()[:80]
    reason = request.form.get("reason", "").strip()[:300]
    if not approver or not reason:
        abort(400, "Approver and rejection reason are required")
    incident = change_status(incident_id, "PENDING_APPROVAL", "REJECTED")
    if incident:
        flash(f"Đã từ chối incident #{incident_id}.")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("DASHBOARD_PORT", "8080")),
        debug=False,
        threaded=True,
    )