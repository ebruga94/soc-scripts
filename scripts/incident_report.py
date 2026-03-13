#!/usr/bin/env python3
"""
Incident Report Generator — Creates structured incident reports from CLI input.
Outputs a professional Markdown report ready to send to stakeholders.

Usage:
    python incident_report.py --severity HIGH --type "Brute Force" --src-ip 192.168.1.50
    python incident_report.py --interactive
"""

import argparse
from datetime import datetime
import os
import sys
from colorama import init, Fore, Style

init(autoreset=True)

SEVERITY_COLOURS = {
    "CRITICAL": Fore.RED,
    "HIGH": Fore.YELLOW,
    "MEDIUM": Fore.CYAN,
    "LOW": Fore.GREEN,
}

MITRE_MAP = {
    "Brute Force": "T1110",
    "Phishing": "T1566",
    "Ransomware": "T1486",
    "Lateral Movement": "T1021",
    "Data Exfiltration": "T1048",
    "Malware": "T1204",
    "Privilege Escalation": "T1068",
    "C2 Communication": "T1071",
    "Reconnaissance": "T1595",
    "Credential Dumping": "T1003",
}


def get_incident_id() -> str:
    return f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}"


def generate_report(data: dict) -> str:
    inc_id = data.get("incident_id", get_incident_id())
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mitre = MITRE_MAP.get(data.get("incident_type", ""), "N/A")

    report = f"""# Incident Report — {inc_id}

---

## 1. Executive Summary

| Field | Details |
|-------|---------|
| **Incident ID** | {inc_id} |
| **Date / Time** | {now} UTC |
| **Severity** | {data.get('severity', 'N/A')} |
| **Incident Type** | {data.get('incident_type', 'N/A')} |
| **Status** | {data.get('status', 'Under Investigation')} |
| **Analyst** | {data.get('analyst', 'N/A')} |
| **Client / Asset** | {data.get('client', 'N/A')} |
| **MITRE ATT&CK** | [{mitre}](https://attack.mitre.org/techniques/{mitre.replace('.', '/')}) |

---

## 2. Incident Description

{data.get('description', 'No description provided.')}

---

## 3. Affected Assets

| Asset | IP Address | Role |
|-------|-----------|------|
| {data.get('affected_host', 'N/A')} | {data.get('src_ip', 'N/A')} | {data.get('asset_role', 'N/A')} |

---

## 4. Timeline of Events

| Time (UTC) | Event |
|-----------|-------|
| {data.get('first_seen', now)} | First alert triggered |
| {now} | Incident opened by analyst |
| — | Investigation ongoing |

---

## 5. Indicators of Compromise (IOCs)

| Type | Value | Context |
|------|-------|---------|
| Source IP | `{data.get('src_ip', 'N/A')}` | Attack origin |
| Destination IP | `{data.get('dst_ip', 'N/A')}` | Target |
| User Account | `{data.get('user', 'N/A')}` | Involved account |

---

## 6. Analysis

{data.get('analysis', 'Analysis in progress. See timeline for updates.')}

---

## 7. Containment Actions Taken

{data.get('containment', '- No containment actions taken yet.')}

---

## 8. Recommendations

{data.get('recommendations', '- Pending full investigation.')}

---

## 9. Next Steps

- [ ] Complete forensic analysis of affected host
- [ ] Verify no lateral movement occurred
- [ ] Confirm IOCs are blocked at perimeter
- [ ] Send client notification (if required by SLA)
- [ ] Close ticket and update knowledge base

---

*Report generated automatically by incident_report.py — Enric Brugarolas, SOC Analyst*
"""
    return report


def interactive_mode() -> dict:
    print(Fore.CYAN + "\n[*] Incident Report Generator — Interactive Mode\n")
    data = {}
    data["incident_id"] = get_incident_id()
    print(f"  Incident ID: {data['incident_id']}\n")

    fields = [
        ("severity", "Severity [CRITICAL/HIGH/MEDIUM/LOW]", "HIGH"),
        ("incident_type", "Incident type (e.g. Brute Force, Phishing)", "Unknown"),
        ("analyst", "Analyst name", "Enric Brugarolas"),
        ("client", "Client / affected asset", "N/A"),
        ("src_ip", "Source IP", "N/A"),
        ("dst_ip", "Destination IP", "N/A"),
        ("user", "Affected user account", "N/A"),
        ("affected_host", "Affected hostname", "N/A"),
        ("asset_role", "Asset role (e.g. Workstation, DC, Server)", "N/A"),
        ("description", "Brief description of the incident", "Under investigation."),
        ("analysis", "Analysis notes", "Analysis in progress."),
        ("containment", "Containment actions taken", "- None yet."),
        ("recommendations", "Recommendations", "- Pending investigation."),
    ]

    for key, label, default in fields:
        val = input(f"  {label} [{default}]: ").strip()
        data[key] = val if val else default

    return data


def main():
    parser = argparse.ArgumentParser(description="Incident Report Generator")
    parser.add_argument("--interactive", action="store_true", help="Interactive input mode")
    parser.add_argument("--severity", default="MEDIUM", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    parser.add_argument("--type", dest="incident_type", default="Unknown")
    parser.add_argument("--src-ip", dest="src_ip", default="N/A")
    parser.add_argument("--dst-ip", dest="dst_ip", default="N/A")
    parser.add_argument("--analyst", default="Enric Brugarolas")
    parser.add_argument("--client", default="N/A")
    parser.add_argument("--output", help="Output file path (default: auto-named .md)")
    args = parser.parse_args()

    if args.interactive:
        data = interactive_mode()
    else:
        data = {
            "severity": args.severity,
            "incident_type": args.incident_type,
            "src_ip": args.src_ip,
            "dst_ip": args.dst_ip,
            "analyst": args.analyst,
            "client": args.client,
        }

    report = generate_report(data)

    output_file = args.output or f"IR_{data.get('incident_id', 'report')}.md"
    with open(output_file, "w") as f:
        f.write(report)

    col = SEVERITY_COLOURS.get(data.get("severity", ""), "")
    print(f"\n{col}[+] Report generated: {output_file}{Style.RESET_ALL}")
    print(f"    Severity: {col}{data.get('severity')}{Style.RESET_ALL}")
    print(f"    Type:     {data.get('incident_type')}")


if __name__ == "__main__":
    main()
