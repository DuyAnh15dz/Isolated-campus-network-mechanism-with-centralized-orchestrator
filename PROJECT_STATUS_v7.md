# CSN 301 — Project Status v7

**Updated:** 2026-11-24  
**Purpose:** Record work confirmed by terminal output/screenshots, user statements, and remaining items. Images and project notes are evidence/context; planned steps are not treated as completed until an outcome is shown.

## Summary

| Component | Current status |
|---|---|
| VLAN/routing/ACL network | Existing lab configuration and earlier connectivity tests are documented. A fresh full-network health check and final saved-config review are still needed before submission. |
| OVS mirror to IDS | User-provided captures confirm traffic on IDS `ens5`–`ens8`; user asked not to repeat confirmation for mirror/MTU checks. |
| Suricata | Rule file exists and is listed by `suricata.yaml`; config test succeeded, service restarted and is running. Test ICMP alerts are visible in EVE. Proposal-rule alert trigger still needs a separate proof. |
| Cisco syslog → Listener | Confirmed: syslog events are stored in SQLite; Listener created `dmz_initiated` high incidents in `PENDING_APPROVAL`. Listener self-test passed. |
| Suricata → Management | Not yet deployed. Forwarder/receiver scripts and systemd unit files were prepared in this workspace; installation and end-to-end test on lab nodes remain. |
| Network-config backup | Complete for 10 Cisco devices: configs copied to ITserver and all 10 SHA-256 checks matched `manifest.json`. |
| Quarantine/ClamAV | Daemon active and database self-check reports OK. EICAR scan did **not** detect the test file (`OK`, 0 infected), so the detection test is not complete. |
| Executor isolate/release | Controlled test for `192.168.10.17` succeeded and release verification passed. The commands did not use `--save`; startup-config persistence was not tested. |

## Confirmed evidence

### Network mirror and IDS capture

- `promisc-ids.service` is enabled and exited successfully as a oneshot service.
- IDS `ens5`, `ens6`, `ens7`, and `ens8` were shown `UP` with `PROMISC`.
- Captures showed ICMP on all four IDS interfaces, including VLAN 10, VLAN 20, VLAN 40, and traffic mirrored from the edge/core branch.
- Per user instruction, no extra mirror/MTU confirmation is requested in this status update.

### Suricata

- `/etc/suricata/rules/local_proposal.rules` exists and the `rule-files` list includes `local_proposal.rules`.
- `sudo suricata -T -c /etc/suricata/suricata.yaml` returned `Configuration provided was successfully loaded`.
- `suricata.service` restarted and showed `active (running)`.
- EVE output showed `LOCAL TEST ICMP Echo Request`, severity 3. The jq filter must use `.alert.signature` and `.alert.severity` because those fields are nested under `alert`.
- Still needed: trigger at least one rule from `local_proposal.rules` and retain its alert evidence. The visible local-test alert does not alone prove proposal rules triggered.

### Listener and Cisco syslog

- `python listener.py --selftest` returned `SELFTEST OK: 12 su kien, 3 su co`.
- UDP port 514 was already occupied by a Python listener process when a second `nohup` instance was attempted; the duplicate exited with `Address already in use`.
- SQLite `events` contained Cisco `MGMT_IN denied` syslog records.
- SQLite `incidents` contained `dmz_initiated`, source `192.168.30.10`, level `high`, status `PENDING_APPROVAL`.
- This confirms Cisco syslog → Listener → SQLite incident generation. It does not confirm Suricata alert ingestion, dashboard approval, or automatic Executor invocation.

### Backup

- Management successfully collected `show running-config` from 10 devices: CoreSwitch, Access16/17/18, DistSW13/14/15, DMZ_Switch, Edge, QuarSW.
- Snapshot copied to ITserver under `/backup/network-configs/20261124T045359Z` with ten `.cfg` files and `manifest.json`.
- On ITserver, `python3 ~/verify_backup.py /backup/network-configs/20261124T045359Z` returned `RESULT: all 10 file(s) match the manifest`.
- This confirms Cisco network-device configuration backup and integrity. It is separate from rsnapshot host-data backup.
- ITserver `/etc/rsnapshot.conf` currently lists `/home/`, `/etc/`, and `/usr/local/` from `localhost`; no remote sources are evidenced. Remote Linux-host data backup is not confirmed and should only be added if required by the project scope.
- No restore of a Cisco config or remote server data has been demonstrated yet.

### Quarantine / ClamAV

- `clamscan` exists; `clamav-daemon` is enabled and `active (running)`.
- Daemon logs report periodic `SelfCheck: Database status OK`.
- EICAR test file was scanned but result was `/tmp/eicar.com: OK`, `Infected files: 0`; this is a **failed/inconclusive detection test**, not a pass.
- The EICAR command shown in the latest image appears to contain the standard string, including `4\`, `7}$`, and `!$H+H*`. Standard payload length should be 68 bytes. File was removed after the scan.
- Remaining: recreate, check `wc -c` equals 68, scan again, and only record success if ClamAV reports EICAR `FOUND` and one infected file.

### Executor isolation/release

- `python executor.py isolate 192.168.10.17 --level 1 --apply` reported `[ok] isolation verified` through Access17 `192.168.40.17`, port `Ethernet0/1`.
- `python executor.py release 192.168.10.17 --apply` reported `[ok] release verified` and returned the port to VLAN 10 while removing the isolation VACL/ACL entries.
- Neither command included `--save`. These screenshots prove the live test and rollback, not persistence after a switch restart.

## Prepared but not deployed

The following files are in this project directory and have not yet been confirmed installed on lab nodes:

- `suricata_eve_forwarder.py` and `suricata-eve-forwarder.service` — IDS tails new EVE alert records and sends JSON by UDP to Management `192.168.40.10:5515`.
- `suricata_eve_receiver.py` and `suricata-eve-receiver.service` — Management receives alerts from source `192.168.40.11`, stores them in the existing Orchestrator SQLite schema, and opens approval-pending incidents for severity 1–2.

This receiver is separate from the existing Cisco syslog listener on UDP 514. Deployment order is Management receiver first, IDS forwarder second. UDP connectivity/firewall and database writes still need an on-lab test.

## Remaining work, prioritized

1. **Suricata proposal-rule proof:** generate traffic that matches a proposal rule and retain the EVE alert showing the actual proposal signature.
2. **Deploy and test Suricata bridge:** install the two scripts/services above, confirm UDP 5515 reaches Management, then query SQLite for `facility='SURICATA'` and `rule='suricata_alert'`.
3. **Complete quarantine test:** verify EICAR is detected; record the detection, cleanup, and rescan outcome. Do not call the EICAR test passed while result is `OK`.
4. **Clarify backup scope and restore evidence:** network-device configs are backed up and hash-verified. If project requires host data, configure remote rsnapshot sources and test a restore to a safe test directory. If it only requires network configs, demonstrate recovery/review using a saved config in a lab-safe manner.
5. **Orchestrator integration boundary:** current Listener makes pending incidents, and Executor works when manually called. Dashboard approve/reject and automatic approved-incident → Executor flow remain unproven/not implemented in the current Listener v0 notes.
6. **Final network/config and report:** inspect OSPF, routes, trunks, ACL/VACL; save only the intended final Cisco configuration with `write memory`; assemble screenshots/logs and a short end-to-end demo narrative.

## Key files in this project directory

- `executor.py`, `listener.py`
- `HUONG_DAN_EXECUTOR.md`, `HUONG_DAN_LISTENER.md`, `ORCHESTRATOR_DESIGN.md`
- `mirror_setup.md`, `LOCAL_PROPOSAL.rules`
- `verify_backup.py`
- `suricata_eve_forwarder.py`, `suricata_eve_receiver.py`
- `suricata-eve-forwarder.service`, `suricata-eve-receiver.service`
