#!/usr/bin/env python3
"""
Alert Triage — Automates first-pass triage logic for SIEM alerts.
Reads alerts from JSON/CSV, applies triage rules, outputs prioritised queue.

Usage:
    python alert_triage.py --input alerts.json
    python alert_triage.py --input alerts.csv --format csv --output triaged.json
"""

import argparse
import csv
import json
import sys
from datetime import datetime
from colorama import init, Fore, Style
from tabulate import tabulate

init(autoreset=True)

# ─── TRIAGE RULES ────────────────────────────────────────────────────────────
# Each rule has: name, condition function, priority boost, recommended action

TRIAGE_RULES = [
    {
        "name": "Brute Force Detected",
        "match": lambda a: a.get("event_count", 0) > 10 and "login" in a.get("event_type", "").lower(),
        "priority": "HIGH",
        "action": "Block source IP. Check account lockout policy. Investigate successful logins.",
        "mitre": "T1110 — Brute Force"
    },
    {
        "name": "Lateral Movement — Internal Scanning",
        "match": lambda a: a.get("dst_port") in [445, 135, 3389] and a.get("src_ip", "").startswith("10."),
        "priority": "HIGH",
        "action": "Isolate source host. Check for credential dumping. Review recent logins.",
        "mitre": "T1021 — Remote Services"
    },
    {
        "name": "Suspicious PowerShell Execution",
        "match": lambda a: "powershell" in a.get("process_name", "").lower() and
                           any(flag in a.get("command_line", "").lower()
                               for flag in ["-enc", "-encodedcommand", "bypass", "downloadstring", "iex"]),
        "priority": "HIGH",
        "action": "Capture memory dump. Check parent process. Block hash in EDR.",
        "mitre": "T1059.001 — PowerShell"
    },
    {
        "name": "Outbound Connection to Known Malicious IP",
        "match": lambda a: a.get("threat_intel_match") is True,
        "priority": "CRITICAL",
        "action": "Block IP at firewall immediately. Isolate host. Begin IR process.",
        "mitre": "T1071 — Application Layer Protocol"
    },
    {
        "name": "Large Data Exfiltration",
        "match": lambda a: a.get("bytes_out", 0) > 100_000_000,  # >100MB
        "priority": "HIGH",
        "action": "Block outbound connection. Identify destination. Check for DLP policy hit.",
        "mitre": "T1048 — Exfiltration Over Alternative Protocol"
    },
    {
        "name": "After-Hours Admin Login",
        "match": lambda a: (a.get("user_role") == "admin" and
                            _is_after_hours(a.get("timestamp", ""))),
        "priority": "MEDIUM",
        "action": "Verify with user. Check geolocation. Review commands executed.",
        "mitre": "T1078 — Valid Accounts"
    },
    {
        "name": "Failed Login from Foreign Country",
        "match": lambda a: (a.get("event_type", "").lower() == "failed_login" and
                            a.get("geo_country") not in ["ES", "EU", None, ""]),
        "priority": "MEDIUM",
        "action": "Check if user is travelling. Review full login history.",
        "mitre": "T1078 — Valid Accounts"
    },
]


def _is_after_hours(timestamp_str: str) -> bool:
    """Returns True if timestamp is outside 08:00–20:00."""
    try:
        dt = datetime.fromisoformat(timestamp_str)
        return dt.hour < 8 or dt.hour >= 20
    except (ValueError, TypeError):
        return False


def triage_alert(alert: dict) -> dict:
    """Apply triage rules to a single alert. Returns enriched alert."""
    matched_rules = []
    final_priority = alert.get("original_severity", "LOW")

    priority_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

    for rule in TRIAGE_RULES:
        try:
            if rule["match"](alert):
                matched_rules.append(rule)
                if priority_order.get(rule["priority"], 0) > priority_order.get(final_priority, 0):
                    final_priority = rule["priority"]
        except Exception:
            continue

    alert["triage_priority"] = final_priority
    alert["matched_rules"] = [r["name"] for r in matched_rules]
    alert["recommended_actions"] = [r["action"] for r in matched_rules]
    alert["mitre_techniques"] = list(set(r["mitre"] for r in matched_rules))
    alert["triage_timestamp"] = datetime.now().isoformat()
    alert["escalate"] = final_priority in ["CRITICAL", "HIGH"]

    return alert


def load_alerts_json(path: str) -> list:
    with open(path) as f:
        data = json.load(f)
    return data if isinstance(data, list) else [data]


def load_alerts_csv(path: str) -> list:
    alerts = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            # Convert numeric fields
            for field in ["event_count", "bytes_out", "dst_port"]:
                if field in row and row[field]:
                    try:
                        row[field] = int(row[field])
                    except ValueError:
                        pass
            alerts.append(dict(row))
    return alerts


def print_summary(triaged: list) -> None:
    priority_colours = {
        "CRITICAL": Fore.RED,
        "HIGH": Fore.YELLOW,
        "MEDIUM": Fore.CYAN,
        "LOW": Fore.GREEN,
        "INFO": Fore.WHITE,
    }

    table = []
    for a in sorted(triaged, key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2,
                                              "LOW": 3, "INFO": 4}.get(x.get("triage_priority", "LOW"), 3)):
        prio = a.get("triage_priority", "LOW")
        colour = priority_colours.get(prio, "")
        table.append([
            colour + prio + Style.RESET_ALL,
            a.get("alert_id", "N/A"),
            a.get("src_ip", "N/A"),
            a.get("event_type", "N/A"),
            "✓ YES" if a.get("escalate") else "NO",
            ", ".join(a.get("matched_rules", ["No rules matched"]))[:60]
        ])

    print(f"\n{'='*80}")
    print(Fore.CYAN + f"  TRIAGE RESULTS — {len(triaged)} alert(s) processed")
    print(f"{'='*80}")
    print(tabulate(table, headers=["Priority", "Alert ID", "Source IP", "Type", "Escalate", "Matched Rules"],
                   tablefmt="rounded_outline"))

    counts = {}
    for a in triaged:
        p = a.get("triage_priority", "LOW")
        counts[p] = counts.get(p, 0) + 1

    print(f"\n  Summary: ", end="")
    for prio, col in priority_colours.items():
        if prio in counts:
            print(col + f"{counts[prio]} {prio}" + Style.RESET_ALL, end="  ")
    print()


def main():
    parser = argparse.ArgumentParser(description="SIEM Alert Triage Automation")
    parser.add_argument("--input", required=True, help="Input file (JSON or CSV)")
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    parser.add_argument("--output", help="Save triaged results to JSON file")
    args = parser.parse_args()

    print(Fore.CYAN + f"\n[*] Loading alerts from {args.input}...")

    try:
        if args.format == "csv":
            alerts = load_alerts_csv(args.input)
        else:
            alerts = load_alerts_json(args.input)
    except FileNotFoundError:
        print(Fore.RED + f"[!] File not found: {args.input}")
        sys.exit(1)

    print(f"[*] Loaded {len(alerts)} alert(s). Applying triage rules...")

    triaged = [triage_alert(a) for a in alerts]
    print_summary(triaged)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(triaged, f, indent=2)
        print(f"\n[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()
