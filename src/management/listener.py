#!/usr/bin/env python3
"""Listener v0 cho Orchestrator (CSN 301).

Nhận syslog UDP từ thiết bị Cisco, phân tích, lưu SQLite, phát hiện bằng ngưỡng.
Chỉ dùng thư viện chuẩn của Python (chạy được cả khi lab không có Internet).

Chạy thử không cần mạng:   python3 listener.py --selftest
Chạy thật (cổng 514 cần root): sudo ~/orch-venv/bin/python listener.py --port 514
Chạy thử không cần root:        python3 listener.py --port 5514
"""
import argparse
import re
import socket
import sqlite3
import sys
import time
from collections import defaultdict, deque

# ----------------------------- Cấu hình luật -----------------------------
SCAN_WINDOW = 60          # giây
SCAN_FLOWS = 5            # số luồng (đích, cổng) khác nhau bị chặn từ một IP nguồn trong cửa sổ
LOGIN_WINDOW = 60
LOGIN_FAILS = 5           # số lần đăng nhập thất bại
DEDUP_SECONDS = 300       # không mở sự cố trùng (cùng luật, cùng nguồn) trong khoảng này
DMZ_HOSTS = {"192.168.30.10"}   # máy chủ DMZ: chạm 'deny' của DMZ_IN là tín hiệu mạnh

# ----------------------------- Mẫu nhận dạng -----------------------------
MNEMONIC_RE = re.compile(r"%(?P<fac>[A-Z0-9_]+)-(?P<sev>\d)-(?P<mn>[A-Z0-9_]+):\s*(?P<msg>.*)")
ACL_RE = re.compile(
    r"list (?P<acl>\S+) (?P<act>permitted|denied) (?P<proto>\S+) "
    r"(?P<src>\d+\.\d+\.\d+\.\d+)(?:\((?P<sport>\d+)\))?\s*(?:\([^)]*\))?\s*-> "
    r"(?P<dst>\d+\.\d+\.\d+\.\d+)(?:\((?P<dport>\d+)\))?"
)
LOGIN_RE = re.compile(r"Login failed.*\[Source: (?P<src>\d+\.\d+\.\d+\.\d+)\]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device TEXT, facility TEXT,
  severity INTEGER, mnemonic TEXT, acl TEXT, action TEXT, proto TEXT,
  src TEXT, sport TEXT, dst TEXT, dport TEXT, raw TEXT);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, rule TEXT, src TEXT,
  level TEXT, status TEXT, details TEXT);
"""


def parse(device_ip, raw, now=None):
    """Trả về dict sự kiện, hoặc None nếu không phải log Cisco có mnemonic."""
    m = MNEMONIC_RE.search(raw)
    if not m:
        return None
    ev = {"ts": now or time.time(), "device": device_ip, "facility": m["fac"],
          "severity": int(m["sev"]), "mnemonic": m["mn"], "acl": None, "action": None,
          "proto": None, "src": None, "sport": None, "dst": None, "dport": None,
          "raw": raw.strip()[:500]}
    if m["mn"] in ("IPACCESSLOGP", "IPACCESSLOGDP", "IPACCESSLOGNP", "IPACCESSLOGRP"):
        a = ACL_RE.search(m["msg"])
        if a:
            ev.update(acl=a["acl"], action=a["act"], proto=a["proto"], src=a["src"],
                      sport=a["sport"], dst=a["dst"], dport=a["dport"])
    elif m["mn"] == "LOGIN_FAILED":
        l = LOGIN_RE.search(m["msg"])
        if l:
            ev["src"] = l["src"]
    return ev


class Detector:
    def __init__(self, db):
        self.db = db
        self.flows = defaultdict(deque)   # src -> deque[(ts, (dst, dport))]
        self.fails = defaultdict(deque)   # src -> deque[ts]

    def _prune(self, dq, window, now, key=lambda x: x):
        while dq and now - key(dq[0]) > window:
            dq.popleft()

    def _open(self, rule, src, level, details, now):
        row = self.db.execute(
            "SELECT 1 FROM incidents WHERE rule=? AND src=? AND created>? AND status!='REJECTED'",
            (rule, src, now - DEDUP_SECONDS)).fetchone()
        if row:
            return None
        cur = self.db.execute(
            "INSERT INTO incidents(created,rule,src,level,status,details) VALUES (?,?,?,?,?,?)",
            (now, rule, src, level, "PENDING_APPROVAL", details))
        self.db.commit()
        return cur.lastrowid

    def evaluate(self, ev):
        """Áp luật cho một sự kiện; trả về danh sách mô tả sự cố vừa mở."""
        opened, now, src = [], ev["ts"], ev["src"]
        if not src:
            return opened
        # Luật 1: quét / thử kết nối nhiều luồng khác nhau bị ACL chặn
        if ev["action"] == "denied":
            dq = self.flows[src]
            dq.append((now, (ev["dst"], ev["dport"])))
            self._prune(dq, SCAN_WINDOW, now, key=lambda x: x[0])
            distinct = {f for _, f in dq}
            if len(distinct) >= SCAN_FLOWS:
                i = self._open("scan_or_lateral", src, "high",
                               f"{len(distinct)} luong khac nhau bi chan trong {SCAN_WINDOW}s (ACL {ev['acl']})", now)
                if i:
                    opened.append(f"#{i} scan_or_lateral high {src}")
            # Luật 2: máy chủ DMZ chạm deny của DMZ_IN (lớp firewall 2)
            if ev["acl"] == "DMZ_IN" and src in DMZ_HOSTS:
                i = self._open("dmz_initiated", src, "high",
                               f"May chu DMZ {src} khoi tao ket noi toi {ev['dst']}:{ev['dport']}", now)
                if i:
                    opened.append(f"#{i} dmz_initiated high {src}")
        # Luật 3: đăng nhập SSH thất bại nhiều lần
        if ev["mnemonic"] == "LOGIN_FAILED":
            dq = self.fails[src]
            dq.append(now)
            self._prune(dq, LOGIN_WINDOW, now)
            if len(dq) >= LOGIN_FAILS:
                i = self._open("brute_force", src, "medium",
                               f"{len(dq)} lan dang nhap that bai trong {LOGIN_WINDOW}s", now)
                if i:
                    opened.append(f"#{i} brute_force medium {src}")
        return opened


def store(db, ev):
    db.execute(
        "INSERT INTO events(ts,device,facility,severity,mnemonic,acl,action,proto,src,sport,dst,dport,raw) "
        "VALUES (:ts,:device,:facility,:severity,:mnemonic,:acl,:action,:proto,:src,:sport,:dst,:dport,:raw)", ev)
    db.commit()


def handle(db, det, device_ip, raw, now=None):
    ev = parse(device_ip, raw, now)
    if not ev:
        return []
    store(db, ev)
    return det.evaluate(ev)


def serve(db_path, host, port):
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)
    det = Detector(db)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[listener] nghe UDP {host}:{port}, luu vao {db_path}", flush=True)
    while True:
        data, addr = sock.recvfrom(4096)
        text = data.decode("utf-8", errors="replace")
        opened = handle(db, det, addr[0], text)
        print(f"[{time.strftime('%H:%M:%S')}] {addr[0]:15} {text.strip()[:110]}", flush=True)
        for o in opened:
            print(f"   >>> SU CO MOI: {o}", flush=True)


def selftest():
    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)
    det = Detector(db)
    t = 1000.0
    out = []
    # 5 luồng khác nhau từ 192.168.10.17 -> phải mở 1 sự cố scan
    for i, port in enumerate((22, 23, 80, 443, 3389)):
        out += handle(db, det, "192.168.40.1",
                      f"<189>{i}: *Nov 17 13:14:15: %SEC-6-IPACCESSLOGP: list USERS_IN denied tcp "
                      f"192.168.10.17({50000 + i}) -> 192.168.40.10({port}), 1 packet", now=t + i)
    assert len(out) == 1 and "scan_or_lateral" in out[0], out
    # ICMP bị chặn, có kèm giao diện trong ngoặc
    ev = parse("192.168.40.1", "%SEC-6-IPACCESSLOGDP: list USERS_IN denied icmp 192.168.10.17 -> 192.168.88.1 (8/0), 1 packet")
    assert ev and ev["proto"] == "icmp" and ev["dst"] == "192.168.88.1", ev
    # máy chủ DMZ chạm deny của DMZ_IN -> sự cố ngay
    out = handle(db, det, "10.0.0.1",
                 "%SEC-6-IPACCESSLOGP: list DMZ_IN denied tcp 192.168.30.10(40000) -> 192.168.40.10(22), 1 packet", now=t + 10)
    assert len(out) == 1 and "dmz_initiated" in out[0], out
    # trùng lặp trong 300 giây không mở thêm
    out = handle(db, det, "10.0.0.1",
                 "%SEC-6-IPACCESSLOGP: list DMZ_IN denied tcp 192.168.30.10(40001) -> 192.168.40.10(22), 1 packet", now=t + 20)
    assert out == [], out
    # 5 lần đăng nhập thất bại -> brute force
    out = []
    for i in range(5):
        out += handle(db, det, "192.168.40.1",
                      "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: x] [Source: 192.168.40.99] "
                      "[localport: 22] [Reason: Login Authentication Failed] at 13:14:15 UTC", now=t + 30 + i)
    assert len(out) == 1 and "brute_force" in out[0], out
    # log không phải Cisco bị bỏ qua
    assert parse("1.1.1.1", "hello world") is None
    n_ev = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    n_inc = db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    print(f"SELFTEST OK: {n_ev} su kien, {n_inc} su co")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=514)
    ap.add_argument("--db", default="orchestrator.db")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        selftest()
        sys.exit(0)
    serve(args.db, args.host, args.port)
