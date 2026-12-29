# CSN301 Isolated Campus Network Orchestrator

Repository files are grouped by role: runtime code, deployment units, Suricata rules, and project documentation.

## Repository layout

- `src/management/`: Management Server programs — dashboard, executor, listener, EVE receiver, and backup verifier.
- `src/ids/`: IDS-side Suricata EVE forwarder.
- `deploy/systemd/management/`: systemd units installed on Management Server.
- `deploy/systemd/ids/`: systemd unit installed on IDS.
- `rules/`: local Suricata signatures.
- `docs/guides/`: installation and operation guides.
- `docs/architecture/`: design and protocol explanations, plus the network structure image.
- `docs/project/context/`: project context snapshots.
- `docs/project/status/`: dated project status notes.

## Start here

- [Orchestrator design](docs/architecture/ORCHESTRATOR_DESIGN.md)
- [Executor guide](docs/guides/HUONG_DAN_EXECUTOR.md)
- [Listener guide](docs/guides/HUONG_DAN_LISTENER.md)
- [Suricata SPAN guide](docs/guides/HUONG_DAN_SPAN_SURICATA.md)
- [Dashboard setup](docs/guides/DASHBOARD_SETUP.md)
- [Latest project status](docs/project/status/PROJECT_STATUS_v7.md)

The files under `src/` are the source copies. The systemd unit files under `deploy/` describe how the lab installs and runs those programs on its servers.
