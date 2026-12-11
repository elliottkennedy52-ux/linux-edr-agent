# linux-edr-agent

Lightweight, zero-dependency Python Endpoint Detection & Response (EDR) and File Integrity Monitoring (FIM) agent for Linux hosts.

## Capabilities
- **Process & Reverse-Shell Detection (`--scan-procs`):** Flags `/dev/tcp` reverse shells, `nc -e`, Python inline socket shells, `curl | sh` droppers, and `chmod +s` privilege escalation mapped to MITRE ATT&CK (`T1059.004`, `T1059.006`, `T1105`, `T1548.001`).
- **File Integrity Monitoring (`--init-fim` / `--check-fim`):** Detects unauthorized edits or deletions on sensitive files (`/etc/sudoers`, `~/.ssh/authorized_keys`) via SHA-256 baselines (`T1098.004`).
- **Persistence Hunting (`--scan-persistence`):** Audits cron jobs and systemd unit files for reverse shells, `curl | sh` droppers, and `/tmp` execution (`T1053.003`, `T1543.002`).
- **Active Containment (`--quarantine --execute`):** Strips execution permissions (`000`) and isolates malicious binaries into a quarantine vault, exporting SIEM-ready JSON alerts.

## Quick Start
```bash
pytest -v
python3 edr_agent.py --scan-procs
```
