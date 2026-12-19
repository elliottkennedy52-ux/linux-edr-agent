#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

DEFAULT_YARA_RULES = Path(__file__).resolve().parent / "rules" / "malware_triage.yar"

YARA_RULE_META = {
    "Linux_Reverse_Shell_Payload": ("T1059.004", "CRITICAL", "YARA match: Reverse-shell payload detected"),
    "Encoded_Dropper_Payload": ("T1027", "HIGH", "YARA match: Encoded PowerShell/Bash dropper detected"),
    "Suspicious_ELF_Binary_Staging": ("T1059", "HIGH", "YARA match: Suspicious ELF binary staging indicators"),
}

SUSPICIOUS_PATTERNS = [
    (r"/dev/tcp/", "T1059.004", "HIGH", "Bash /dev/tcp reverse shell pattern"),
    (r"nc\s+.*-e\s+/bin/(ba)?sh", "T1059.004", "CRITICAL", "Netcat reverse shell execution"),
    (r"python3?\s+-c\s+.*socket\.socket", "T1059.006", "HIGH", "Python inline reverse shell"),
    (r"curl\s+.*\|\s*(ba)?sh", "T1105", "HIGH", "Remote script piped directly to shell"),
    (r"chmod\s+\+s\s+", "T1548.001", "HIGH", "SUID privilege escalation bit set"),
]

PERSISTENCE_PATTERNS = [
    (r"(/dev/tcp/|nc\s+.*-e|curl\s+.*\|\s*(ba)?sh|wget\s+.*\|\s*(ba)?sh)", "HIGH", "Malicious payload in scheduled task or service"),
    (r"(/tmp/|/dev/shm/|/var/tmp/)", "HIGH", "Execution from world-writable temp directory"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_alert(rule_id: str, technique: str, severity: str, title: str, detail: dict) -> dict:
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "rule_id": rule_id,
        "mitre_technique": technique,
        "severity": severity,
        "title": title,
        "detail": detail,
    }


def scan_processes(proc_lines: list[str]) -> list[dict]:
    alerts = []
    for line in proc_lines:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        pid, user, cmd = parts
        for pattern, tech, sev, desc in SUSPICIOUS_PATTERNS:
            if re.search(pattern, cmd):
                alerts.append(make_alert("EDR-PROC-001", tech, sev, desc, {"pid": pid, "user": user, "cmdline": cmd}))
    return alerts


def scan_persistence(paths: list[Path]) -> list[dict]:
    alerts = []
    files: list[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend([f for f in p.rglob("*") if f.is_file()])
    for f in sorted(set(files)):
        try:
            content = f.read_text(errors="ignore")
        except OSError:
            continue
        is_systemd = f.suffix == ".service" or "systemd" in str(f)
        rule_id = "EDR-PERS-002" if is_systemd else "EDR-PERS-001"
        technique = "T1543.002" if is_systemd else "T1053.003"
        kind = "Systemd service persistence" if is_systemd else "Cron job persistence"
        for line_num, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for pattern, sev, desc in PERSISTENCE_PATTERNS:
                if re.search(pattern, stripped):
                    alerts.append(make_alert(rule_id, technique, sev, f"{kind}: {desc}", {"file": str(f), "line": line_num, "entry": stripped}))
                    break
    return alerts


def scan_yara(targets: list[Path], rules_file: Path = DEFAULT_YARA_RULES) -> list[dict]:
    if not rules_file.is_file() or shutil.which("yara") is None:
        return []
    alerts = []
    for target in targets:
        if not target.exists():
            continue
        cmd = ["yara"] + (["-r"] if target.is_dir() else []) + [str(rules_file), str(target)]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        for line in res.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) != 2:
                continue
            rule_name, matched_path = parts
            tech, sev, desc = YARA_RULE_META.get(rule_name, ("T1059", "HIGH", f"YARA signature match: {rule_name}"))
            alerts.append(make_alert("EDR-YARA-001", tech, sev, desc, {"yara_rule": rule_name, "path": matched_path, "rules_file": str(rules_file)}))
    return alerts


def check_fim(targets: list[Path], baseline_file: Path, init: bool = False) -> list[dict]:
    current = {str(p): sha256_file(p) for p in targets if p.is_file()}
    if init or not baseline_file.exists():
        baseline_file.write_text(json.dumps(current, indent=2))
        return []
    baseline = json.loads(baseline_file.read_text())
    alerts = []
    for path_str, expected_hash in baseline.items():
        if path_str not in current:
            alerts.append(make_alert("EDR-FIM-001", "T1070.004", "HIGH", "Monitored file deleted", {"path": path_str}))
        elif current[path_str] != expected_hash:
            alerts.append(make_alert("EDR-FIM-002", "T1098.004", "CRITICAL", "File integrity violation detected", {"path": path_str, "old_sha256": expected_hash, "new_sha256": current[path_str]}))
    return alerts


def quarantine_file(target: Path, vault_dir: Path, dry_run: bool = True) -> dict:
    vault_dir.mkdir(parents=True, exist_ok=True)
    dest = vault_dir / f"{target.name}.{int(datetime.now().timestamp())}.quarantine"
    if not dry_run and target.exists():
        os.chmod(target, 0o000)
        shutil.move(str(target), str(dest))
    return {"action": "DRY_RUN_QUARANTINE" if dry_run else "QUARANTINED", "source": str(target), "destination": str(dest)}


def main():
    p = argparse.ArgumentParser(description="Lightweight Linux EDR & File Integrity Monitoring Agent")
    p.add_argument("--init-fim", nargs="*", help="Initialize FIM baseline for given file paths")
    p.add_argument("--check-fim", nargs="*", help="Check FIM baseline against given file paths")
    p.add_argument("--baseline", default="/tmp/edr_fim_baseline.json", help="Baseline JSON path")
    p.add_argument("--scan-procs", action="store_true", help="Scan live running processes via ps")
    p.add_argument("--scan-persistence", nargs="*", help="Scan cron and systemd paths for persistence")
    p.add_argument("--scan-yara", nargs="*", help="Scan files or directories using YARA malware triage rules")
    p.add_argument("--yara-rules", default=str(DEFAULT_YARA_RULES), help="Path to custom .yar rules file")
    p.add_argument("--quarantine", help="Quarantine a suspicious binary path")
    p.add_argument("--execute", action="store_true", help="Execute containment (default is dry-run)")
    p.add_argument("--json-out", help="Write SIEM-ready JSON alerts to file")
    args = p.parse_args()

    alerts = []
    if args.init_fim:
        check_fim([Path(x) for x in args.init_fim], Path(args.baseline), init=True)
        print(f"[+] FIM baseline saved to {args.baseline}")
    if args.check_fim:
        alerts.extend(check_fim([Path(x) for x in args.check_fim], Path(args.baseline), init=False))
    if args.scan_procs:
        raw = subprocess.check_output(["ps", "-eo", "pid,user,args", "--no-headers"], text=True).splitlines()
        alerts.extend(scan_processes(raw))
    if args.scan_persistence is not None:
        targets = [Path(x) for x in args.scan_persistence] if args.scan_persistence else [Path("/etc/crontab"), Path("/etc/cron.d"), Path("/etc/systemd/system")]
        alerts.extend(scan_persistence(targets))
    if args.scan_yara:
        alerts.extend(scan_yara([Path(x) for x in args.scan_yara], Path(args.yara_rules)))
    if args.quarantine:
        res = quarantine_file(Path(args.quarantine), Path("/tmp/edr_quarantine"), dry_run=not args.execute)
        alerts.append(make_alert("EDR-RESP-001", "T1059", "HIGH", "Active file containment triggered", res))

    output = json.dumps({"alert_count": len(alerts), "alerts": alerts}, indent=2)
    print(output)
    if args.json_out:
        Path(args.json_out).write_text(output)
    sys.exit(1 if alerts else 0)


if __name__ == "__main__":
    main()
