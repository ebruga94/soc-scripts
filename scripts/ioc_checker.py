#!/usr/bin/env python3
"""
IOC Checker — Bulk threat intelligence lookup for IPs, domains, and hashes.
Queries VirusTotal and AbuseIPDB APIs.

Usage:
    python ioc_checker.py --file iocs.txt --type ip
    python ioc_checker.py --ioc 8.8.8.8 --type ip
    python ioc_checker.py --file hashes.txt --type hash
"""

import argparse
import json
import os
import sys
import time
import requests
from dotenv import load_dotenv
from tabulate import tabulate
from colorama import init, Fore, Style

init(autoreset=True)
load_dotenv()

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_BASE = "https://api.abuseipdb.com/api/v2"


def vt_check_ip(ip: str) -> dict:
    """Query VirusTotal for an IP address."""
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(f"{VT_BASE}/ip_addresses/{ip}", headers=headers, timeout=10)
        if r.status_code == 200:
            data = r.json()["data"]["attributes"]
            malicious = data.get("last_analysis_stats", {}).get("malicious", 0)
            suspicious = data.get("last_analysis_stats", {}).get("suspicious", 0)
            country = data.get("country", "N/A")
            return {
                "source": "VirusTotal",
                "malicious": malicious,
                "suspicious": suspicious,
                "country": country,
                "verdict": "MALICIOUS" if malicious > 2 else "SUSPICIOUS" if malicious > 0 else "CLEAN"
            }
    except requests.RequestException as e:
        return {"source": "VirusTotal", "error": str(e)}
    return {}


def abuseipdb_check(ip: str) -> dict:
    """Query AbuseIPDB for an IP address."""
    headers = {"Key": ABUSE_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        r = requests.get(f"{ABUSE_BASE}/check", headers=headers, params=params, timeout=10)
        if r.status_code == 200:
            data = r.json()["data"]
            score = data.get("abuseConfidenceScore", 0)
            reports = data.get("totalReports", 0)
            country = data.get("countryCode", "N/A")
            isp = data.get("isp", "N/A")
            return {
                "source": "AbuseIPDB",
                "abuse_score": score,
                "total_reports": reports,
                "country": country,
                "isp": isp,
                "verdict": "MALICIOUS" if score > 50 else "SUSPICIOUS" if score > 10 else "CLEAN"
            }
    except requests.RequestException as e:
        return {"source": "AbuseIPDB", "error": str(e)}
    return {}


def vt_check_hash(file_hash: str) -> dict:
    """Query VirusTotal for a file hash (MD5/SHA1/SHA256)."""
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(f"{VT_BASE}/files/{file_hash}", headers=headers, timeout=10)
        if r.status_code == 200:
            data = r.json()["data"]["attributes"]
            malicious = data.get("last_analysis_stats", {}).get("malicious", 0)
            name = data.get("meaningful_name", "N/A")
            file_type = data.get("type_description", "N/A")
            return {
                "source": "VirusTotal",
                "malicious_engines": malicious,
                "file_name": name,
                "file_type": file_type,
                "verdict": "MALICIOUS" if malicious > 2 else "SUSPICIOUS" if malicious > 0 else "CLEAN"
            }
        elif r.status_code == 404:
            return {"source": "VirusTotal", "verdict": "NOT FOUND", "malicious_engines": 0}
    except requests.RequestException as e:
        return {"source": "VirusTotal", "error": str(e)}
    return {}


def vt_check_domain(domain: str) -> dict:
    """Query VirusTotal for a domain."""
    headers = {"x-apikey": VT_API_KEY}
    try:
        r = requests.get(f"{VT_BASE}/domains/{domain}", headers=headers, timeout=10)
        if r.status_code == 200:
            data = r.json()["data"]["attributes"]
            malicious = data.get("last_analysis_stats", {}).get("malicious", 0)
            categories = data.get("categories", {})
            return {
                "source": "VirusTotal",
                "malicious": malicious,
                "categories": list(categories.values())[:3],
                "verdict": "MALICIOUS" if malicious > 2 else "SUSPICIOUS" if malicious > 0 else "CLEAN"
            }
    except requests.RequestException as e:
        return {"source": "VirusTotal", "error": str(e)}
    return {}


def colour_verdict(verdict: str) -> str:
    if verdict == "MALICIOUS":
        return Fore.RED + verdict + Style.RESET_ALL
    elif verdict == "SUSPICIOUS":
        return Fore.YELLOW + verdict + Style.RESET_ALL
    return Fore.GREEN + verdict + Style.RESET_ALL


def check_ioc(ioc: str, ioc_type: str) -> None:
    print(f"\n{'='*60}")
    print(f"  IOC: {ioc}  |  Type: {ioc_type.upper()}")
    print(f"{'='*60}")

    results = []

    if ioc_type == "ip":
        if VT_API_KEY:
            vt = vt_check_ip(ioc)
            results.append(["VirusTotal", vt.get("malicious", "N/A"), vt.get("country", "N/A"),
                             colour_verdict(vt.get("verdict", "ERROR"))])
        if ABUSE_API_KEY:
            ab = abuseipdb_check(ioc)
            results.append(["AbuseIPDB", f"{ab.get('abuse_score', 'N/A')}% ({ab.get('total_reports', 0)} reports)",
                             ab.get("country", "N/A"), colour_verdict(ab.get("verdict", "ERROR"))])

    elif ioc_type == "hash":
        if VT_API_KEY:
            vt = vt_check_hash(ioc)
            results.append(["VirusTotal", f"{vt.get('malicious_engines', 'N/A')} engines",
                             vt.get("file_type", "N/A"), colour_verdict(vt.get("verdict", "ERROR"))])

    elif ioc_type == "domain":
        if VT_API_KEY:
            vt = vt_check_domain(ioc)
            cats = ", ".join(vt.get("categories", []))
            results.append(["VirusTotal", vt.get("malicious", "N/A"), cats,
                             colour_verdict(vt.get("verdict", "ERROR"))])

    if results:
        print(tabulate(results, headers=["Source", "Detections", "Info", "Verdict"], tablefmt="rounded_outline"))
    else:
        print(Fore.YELLOW + "  No API keys configured. Set VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY in .env")


def main():
    parser = argparse.ArgumentParser(description="Bulk IOC checker against threat intel APIs")
    parser.add_argument("--ioc", help="Single IOC to check")
    parser.add_argument("--file", help="File with one IOC per line")
    parser.add_argument("--type", required=True, choices=["ip", "domain", "hash"],
                        help="Type of IOC: ip, domain, hash")
    parser.add_argument("--output", help="Save results to JSON file")
    args = parser.parse_args()

    iocs = []
    if args.ioc:
        iocs = [args.ioc.strip()]
    elif args.file:
        try:
            with open(args.file) as f:
                iocs = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except FileNotFoundError:
            print(Fore.RED + f"[!] File not found: {args.file}")
            sys.exit(1)
    else:
        parser.print_help()
        sys.exit(1)

    print(Fore.CYAN + f"\n[*] IOC Checker — checking {len(iocs)} indicator(s) [{args.type.upper()}]")

    for i, ioc in enumerate(iocs):
        check_ioc(ioc, args.type)
        if i < len(iocs) - 1:
            time.sleep(0.5)  # Rate limiting

    print(f"\n[*] Done. Checked {len(iocs)} IOC(s).")


if __name__ == "__main__":
    main()
