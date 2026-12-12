#!/usr/bin/env python3
"""Receive Suricata EVE alert JSON over UDP and store it in the Orchestrator SQLite DB."""

from __future__ import annotations

import argparse
import json
import socket
import sqlite3
import time
from datetime import datetime

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device TEXT, facility TEXT,
  severity INTEGER, mnemonic TEXT, acl TEXT, action TEXT, proto TEXT,
  src TEXT, sport TEXT, dst TEXT, dport TEXT, raw TEXT);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, rule TEXT, src TEXT,
  level TEXT, status TEXT, details TEXT);
"""


def number(value):
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def parse_event(payload: bytes):
    text = payload.decode("utf-8", errors="replace")
    event = json.loads(text)
    alert = event.get("alert")
    if event.get("event_type") != "alert" or not isinstance(alert, dict):
        return None

    ts_value = event.get("timestamp")
    try:
        ts = datetime.fromisoformat(ts_value.replace("Z", "+00:00")).timestamp()
    except (AttributeError, ValueError):
        ts = time.time()

    severity = number(alert.get("severity"))
    src = event.get("src_ip")
    dst = event.get("dest_ip")
    signature = str(alert.get("signature", "unknown signature"))[:300]
    raw = json.dumps(event, separators=(",", ":"), ensure_ascii=False)[:4000]
    ev = {
        "ts": ts,
        "device": "Suricata IDS",
        "facility": "SURICATA",
        "severity": severity,
        "mnemonic": "ALERT",
        "acl": None,
        "action": None,
        "proto": event.get("proto"),
        "src": src,
        "sport": str(event.get("src_port")) if event.get("src_port") is not None else None,
        "dst": dst,
        "dport": str(event.get("dest_port")) if event.get("dest_port") is not None else None,
        "raw": raw,
    }
    return ev, severity, src or "unknown", dst or "unknown", signature


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5515)
    parser.add_argument("--db", default="/home/eiu123/orchestrator/orchestrator.db")
    parser.add_argument("--allow-source", default="192.168.40.11",
                        help="Accept UDP only from this IDS source IP")
    args = parser.parse_args()

    db = sqlite3.connect(args.db, timeout=15)
    db.execute("PRAGMA busy_timeout=15000")
    db.executescript(SCHEMA)
    db.commit()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    print(f"[suricata-receiver] listening on {args.host}:{args.port}/udp; "
          f"allowed source={args.allow_source}; db={args.db}", flush=True)

    while True:
        payload, addr = sock.recvfrom(65535)
        if addr[0] != args.allow_source:
            print(f"[drop] unexpected sender {addr[0]}", flush=True)
            continue
        try:
            parsed = parse_event(payload)
            if parsed is None:
                continue
            ev, severity, src, dst, signature = parsed
            db.execute(
                "INSERT INTO events(ts,device,facility,severity,mnemonic,acl,action,proto,src,sport,dst,dport,raw) "
                "VALUES (:ts,:device,:facility,:severity,:mnemonic,:acl,:action,:proto,:src,:sport,:dst,:dport,:raw)", ev)

            # Keep every alert in events. Raise an approval-pending incident for
            # Suricata severity 1 or 2, with five-minute duplicate suppression.
            if severity is not None and severity <= 2:
                level = "high" if severity == 1 else "medium"
                details = f"Suricata severity {severity}: {signature}; {src} -> {dst}"
                prior = db.execute(
                    "SELECT 1 FROM incidents WHERE rule='suricata_alert' AND src=? AND details=? "
                    "AND created>? AND status!='REJECTED' LIMIT 1",
                    (src, details, ev["ts"] - 300),
                ).fetchone()
                if not prior:
                    db.execute(
                        "INSERT INTO incidents(created,rule,src,level,status,details) "
                        "VALUES (?,?,?,?,?,?)",
                        (ev["ts"], "suricata_alert", src, level, "PENDING_APPROVAL", details),
                    )
            db.commit()
            print(f"[stored] {signature}; severity={severity}; {src} -> {dst}", flush=True)
        except (json.JSONDecodeError, UnicodeError, sqlite3.Error, TypeError, ValueError) as exc:
            db.rollback()
            print(f"[ERROR] rejected packet from {addr[0]}: {exc}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
