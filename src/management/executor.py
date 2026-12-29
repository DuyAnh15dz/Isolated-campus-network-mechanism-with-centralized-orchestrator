#!/usr/bin/env python3
"""Executor for the CSN 301 lab: isolate/release hosts, backup, and restore Cisco configs."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

QUARANTINE_VLAN = 88
VACL_MAP = "VLAN10_ISOLATION"

HOST_INVENTORY = {
    "192.168.10.11": {"name": "Access16", "switch": "192.168.40.16", "port": "Ethernet0/1", "vlan": 10, "vacl_seq": 1},
    "192.168.10.16": {"name": "Access16", "switch": "192.168.40.16", "port": "Ethernet0/2", "vlan": 10, "vacl_seq": 2},
    "192.168.10.17": {"name": "Access17", "switch": "192.168.40.17", "port": "Ethernet0/1", "vlan": 10, "vacl_seq": 3},
    "192.168.10.18": {"name": "Access17", "switch": "192.168.40.17", "port": "Ethernet0/2", "vlan": 10, "vacl_seq": 4},
}

BACKUP_DEVICES = {
    "CoreSwitch": "192.168.40.1",
    "Access16": "192.168.40.16",
    "Access17": "192.168.40.17",
    "Access18": "192.168.40.18",
    "DistSW13": "192.168.40.13",
    "DistSW14": "192.168.40.14",
    "DistSW15": "192.168.40.15",
    "DMZ_Switch": "192.168.30.2",
    "Edge": "10.0.0.1",
    "QuarSW": "192.168.40.88",
}

PROTECTED = {
    "192.168.40.10", "192.168.40.11", "192.168.20.10", "192.168.30.10", "192.168.88.10",
    "192.168.10.1", "192.168.20.1", "192.168.30.1", "192.168.40.1", "192.168.88.1",
}


def acl_name(ip: str) -> str:
    return "ISOLATE_" + ip.replace(".", "_")


def isolate_commands(ip: str, level: int) -> list[str]:
    host = HOST_INVENTORY[ip]
    acl = acl_name(ip)
    commands = [
        f"ip access-list extended {acl}",
        f"permit ip host {ip} any",
        f"permit ip any host {ip}",
        "exit",
        f"vlan access-map {VACL_MAP} {host['vacl_seq']}",
        f"match ip address {acl}",
        "action drop",
        "exit",
        f"vlan access-map {VACL_MAP} 20",
        "action forward",
        "exit",
        f"vlan filter {VACL_MAP} vlan-list {host['vlan']}",
    ]
    if level >= 2:
        commands += [f"interface {host['port']}", f"switchport access vlan {QUARANTINE_VLAN}", "exit"]
    return commands


def release_commands(ip: str) -> list[str]:
    host = HOST_INVENTORY[ip]
    return [
        f"interface {host['port']}",
        f"switchport access vlan {host['vlan']}",
        "exit",
        f"no vlan access-map {VACL_MAP} {host['vacl_seq']}",
        f"no ip access-list extended {acl_name(ip)}",
    ]


def check_target(ip: str) -> None:
    if ip in PROTECTED:
        raise ValueError(f"{ip} la tai san duoc bao ve, Executor tu choi co lap.")
    if ip not in HOST_INVENTORY:
        raise ValueError(f"{ip} chua co trong HOST_INVENTORY.")


def audit(entry: dict, audit_path: Path) -> None:
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    entry["ts_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    fd = os.open(audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(entry, ensure_ascii=False) + "\n")


def connect(host: str, user: str, password: str):
    from netmiko import ConnectHandler
    return ConnectHandler(
        device_type="cisco_ios",
        host=host,
        username=user,
        password=password,
        timeout=20,
        conn_timeout=20,
        auth_timeout=20,
        banner_timeout=20,
        disabled_algorithms=dict(pubkeys=["rsa-sha2-512", "rsa-sha2-256"]),
    )


def verify_isolated(conn, ip: str, level: int) -> bool:
    host = HOST_INVENTORY[ip]
    access_map = conn.send_command(f"show vlan access-map {VACL_MAP}")
    ok = acl_name(ip) in access_map
    if level >= 2:
        interface = conn.send_command(f"show running-config interface {host['port']}")
        ok = ok and f"switchport access vlan {QUARANTINE_VLAN}" in interface
    return ok


def verify_released(conn, ip: str) -> bool:
    host = HOST_INVENTORY[ip]
    access_map = conn.send_command(f"show vlan access-map {VACL_MAP}")
    interface = conn.send_command(f"show running-config interface {host['port']}")
    return acl_name(ip) not in access_map and f"switchport access vlan {host['vlan']}" in interface


def run_host_action(args, password: str | None) -> str:
    check_target(args.ip)
    host = HOST_INVENTORY[args.ip]
    if args.action == "isolate":
        commands = isolate_commands(args.ip, args.level)
        description = f"isolate {args.ip}, level {args.level} via {host['name']} {host['switch']} port {host['port']}"
    else:
        commands = release_commands(args.ip)
        description = f"release {args.ip} via {host['name']} {host['switch']} port {host['port']}"
    print(f"[plan] {description}")
    for command in commands:
        print("  " + command)
    if not args.apply:
        print("[dry-run] no device changes made; add --apply to execute.")
        audit({"action": args.action, "ip": args.ip, "apply": False}, args.audit_file)
        return "dry-run"

    conn = connect(host["switch"], args.user, password)
    result = "error"
    try:
        conn.send_config_set(commands, cmd_verify=False)
        if args.action == "isolate":
            ok = verify_isolated(conn, args.ip, args.level)
            if not ok:
                print("[ERROR] verification failed; attempting automatic release rollback.")
                conn.send_config_set(release_commands(args.ip), cmd_verify=False)
                result = "rolled_back"
            else:
                print("[ok] isolation verified.")
                result = "ok"
        else:
            ok = verify_released(conn, args.ip)
            print("[ok] release verified." if ok else "[WARN] release verification failed; inspect the switch.")
            result = "ok" if ok else "check_failed"
        if args.save and result == "ok":
            conn.save_config()
            print("[ok] configuration saved to device startup-config.")
    finally:
        conn.disconnect()
    audit(
        {
            "action": args.action,
            "ip": args.ip,
            "level": getattr(args, "level", None),
            "apply": True,
            "result": result,
        },
        args.audit_file,
    )
    return result


def restore_from_snapshot(
    snapshot_dir: Path,
    device_name: str,
    user: str,
    password: str,
    audit_path: Path,
    save: bool = True,
) -> str:
    """Xác thực SHA-256 từ manifest.json và khôi phục cấu hình sạch xuống thiết bị."""
    manifest_path = snapshot_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Không tìm thấy manifest.json tại {snapshot_dir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    target_entry = next((d for d in manifest.get("devices", []) if d["device"] == device_name), None)
    if not target_entry:
        raise ValueError(f"Thiết bị {device_name} không có trong manifest của bản backup này.")

    cfg_path = snapshot_dir / target_entry["file"]
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Thiếu file cấu hình backup: {cfg_path}")

    actual_sha256 = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    expected_sha256 = target_entry["sha256"].lower()
    if actual_sha256 != expected_sha256:
        raise RuntimeError(f"CẢNH BÁO TOÀN VẸN: Sai lệch SHA-256 cho {device_name}! Bản backup có thể đã bị sửa đổi.")

    raw_lines = cfg_path.read_text(encoding="utf-8").splitlines()
    clean_cmds = [
        line
        for line in raw_lines
        if line.strip()
        and not line.startswith(("!", "Building configuration", "Current configuration", "version "))
        and not line.startswith(("ISOLATE_", "vlan access-map VLAN10_ISOLATION", "vlan filter VLAN10_ISOLATION"))
    ]

    device_ip = target_entry["ip"]
    conn = connect(device_ip, user, password)
    try:
        conn.send_config_set(clean_cmds, cmd_verify=False)
        if save:
            conn.save_config()
    finally:
        conn.disconnect()

    audit(
        {
            "action": "restore_backup",
            "device": device_name,
            "ip": device_ip,
            "snapshot": str(snapshot_dir),
            "sha256_verified": actual_sha256,
            "result": "ok",
        },
        audit_path,
    )
    return "ok"


def parse_device_overrides(
    values: list[str] | None,
    only_values: list[str] | None = None,
) -> dict[str, str]:
    devices = {} if only_values else dict(BACKUP_DEVICES)
    for value in (only_values or []) + (values or []):
        if "=" not in value:
            raise ValueError(f"Invalid --device {value!r}; expected NAME=IP.")
        name, ip = value.split("=", 1)
        if not name.strip() or not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip.strip()):
            raise ValueError(f"Invalid --device {value!r}; expected NAME=IPv4.")
        devices[name.strip()] = ip.strip()
    result, seen = {}, set()
    for name, ip in devices.items():
        if ip not in seen:
            result[name] = ip
            seen.add(ip)
    return result


def backup_configs(args, password: str | None) -> None:
    devices = parse_device_overrides(args.device, args.only)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snapshot = args.backup_root / timestamp
    print(f"[plan] backup {len(devices)} device(s) to {snapshot}")
    for name, ip in devices.items():
        print(f"  {name}: {ip} -> {name}.cfg")
    if args.push:
        print(f"  SCP destination: {args.push}")
    if not args.apply:
        print("[dry-run] no SSH connection or files written; add --apply to collect configs.")
        audit(
            {"action": "backup_configs", "apply": False, "devices": devices, "push": bool(args.push)},
            args.audit_file,
        )
        return

    snapshot.mkdir(parents=True, exist_ok=False)
    os.chmod(snapshot, 0o700)
    results, manifest_entries = {}, []
    for name, ip in devices.items():
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
        target = snapshot / f"{safe_name}.cfg"
        print(f"[backup] connecting to {name} ({ip}) ...", flush=True)
        conn = None
        try:
            conn = connect(ip, args.user, password)
            config = conn.send_command("show running-config", read_timeout=90)
            if not config.strip() or "% Invalid" in config or "% Authorization failed" in config:
                raise RuntimeError("show running-config returned empty output or a device error")
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(config.rstrip() + "\n")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            manifest_entries.append(
                {
                    "device": name,
                    "ip": ip,
                    "file": target.name,
                    "sha256": digest,
                    "bytes": target.stat().st_size,
                }
            )
            results[name] = "ok"
            print(f"[ok] saved {target.name} sha256={digest}")
        except Exception as exc:
            results[name] = f"error: {exc}"
            print(f"[ERROR] {name} ({ip}): {exc}", file=sys.stderr)
        finally:
            if conn is not None:
                conn.disconnect()

    manifest = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "devices": manifest_entries,
        "results": results,
    }
    manifest_path = snapshot / "manifest.json"
    fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(manifest, stream, ensure_ascii=False, indent=2)
        stream.write("\n")

    failed = [name for name, result in results.items() if result != "ok"]
    if args.push and manifest_entries:
        try:
            subprocess.run(["scp", "-r", str(snapshot), args.push], check=True)
            print(f"[ok] snapshot copied with scp to {args.push}")
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"[ERROR] SCP failed: {exc}", file=sys.stderr)
            failed.append("SCP")

    audit(
        {
            "action": "backup_configs",
            "apply": True,
            "snapshot": str(snapshot),
            "devices": devices,
            "results": results,
            "push": args.push,
            "failures": failed,
        },
        args.audit_file,
    )
    if failed:
        raise RuntimeError(f"backup finished with failures: {', '.join(failed)}; see {snapshot}")
    print(f"[complete] {len(manifest_entries)} device config(s) saved in {snapshot}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", default=os.environ.get("ORCH_USER", "admin"))
    parser.add_argument("--audit-file", type=Path, default=Path("audit.log"))
    sub = parser.add_subparsers(dest="command", required=True)

    isolate = sub.add_parser("isolate")
    isolate.add_argument("ip")
    isolate.add_argument("--level", type=int, choices=(1, 2), default=2)
    isolate.add_argument("--apply", action="store_true")
    isolate.add_argument("--save", action="store_true")

    release = sub.add_parser("release")
    release.add_argument("ip")
    release.add_argument("--apply", action="store_true")
    release.add_argument("--save", action="store_true")

    backup = sub.add_parser("backup")
    backup.add_argument("--apply", action="store_true")
    backup.add_argument("--device", action="append", metavar="NAME=IP")
    backup.add_argument("--only", action="append", metavar="NAME=IP")
    backup.add_argument(
        "--backup-root",
        type=Path,
        default=Path(os.environ.get("ORCH_BACKUP_ROOT", "backups/network-config")),
    )
    backup.add_argument("--push", metavar="USER@BACKUP_IP:/existing/remote/dir")

    restore = sub.add_parser("restore", help="verify SHA-256 and restore clean config")
    restore.add_argument("snapshot", type=Path, help="Path to snapshot folder containing manifest.json")
    restore.add_argument("device", help="Device name in manifest (e.g., Access17)")
    restore.add_argument("--save", action="store_true")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command in ("isolate", "release"):
            args.action = args.command
            if args.save and not args.apply:
                raise ValueError("--save requires --apply")
            password = (os.environ.get("ORCH_PASS") or getpass.getpass("Device SSH password: ")) if args.apply else None
            run_host_action(args, password)
        elif args.command == "restore":
            password = os.environ.get("ORCH_PASS") or getpass.getpass("Device SSH password: ")
            restore_from_snapshot(args.snapshot, args.device, args.user, password, args.audit_file, args.save)
            print(f"[ok] SHA-256 verified & restored clean config for {args.device}.")
        else:
            if args.push and not args.apply:
                raise ValueError("--push requires --apply")
            password = (os.environ.get("ORCH_PASS") or getpass.getpass("Device SSH password: ")) if args.apply else None
            backup_configs(args, password)
        return 0
    except KeyboardInterrupt:
        print("\n[stopped] interrupted by operator", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())