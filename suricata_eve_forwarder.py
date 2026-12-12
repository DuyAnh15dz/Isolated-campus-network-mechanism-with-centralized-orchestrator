#!/usr/bin/env python3
"""Forward new Suricata EVE alert JSON lines to the Management Listener over UDP."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time

EVE_PATH = os.environ.get("EVE_PATH", "/var/log/suricata/eve.json")
MANAGEMENT_IP = os.environ.get("MANAGEMENT_IP", "192.168.40.10")
MANAGEMENT_PORT = int(os.environ.get("MANAGEMENT_PORT", "5515"))


def main() -> int:
    if not os.path.isfile(EVE_PATH):
        print(f"EVE file does not exist yet: {EVE_PATH}", file=sys.stderr, flush=True)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    command = ["/usr/bin/tail", "-n0", "-F", EVE_PATH]
    print(f"Forwarding new EVE alerts from {EVE_PATH} to {MANAGEMENT_IP}:{MANAGEMENT_PORT}/udp",
          flush=True)

    while True:
        try:
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=None, text=True,
                                  encoding="utf-8", errors="replace", bufsize=1) as tail:
                assert tail.stdout is not None
                for line in tail.stdout:
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if event.get("event_type") != "alert" or not isinstance(event.get("alert"), dict):
                        continue
                    payload = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    try:
                        sock.sendto(payload, (MANAGEMENT_IP, MANAGEMENT_PORT))
                    except OSError as exc:
                        print(f"UDP send failed: {exc}", file=sys.stderr, flush=True)
                    else:
                        alert = event.get("alert", {})
                        print(f"forwarded alert sid={alert.get('signature_id')} "
                              f"src={event.get('src_ip')} dst={event.get('dest_ip')}", flush=True)
                code = tail.wait()
                print(f"tail exited with status {code}; restarting", file=sys.stderr, flush=True)
        except FileNotFoundError:
            print("/usr/bin/tail not found", file=sys.stderr, flush=True)
            return 2
        except OSError as exc:
            print(f"tail failed: {exc}; retrying in 3s", file=sys.stderr, flush=True)
        time.sleep(3)


if __name__ == "__main__":
    raise SystemExit(main())
