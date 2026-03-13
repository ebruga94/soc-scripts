# 🛡️ SOC Scripts

A collection of Python scripts built for day-to-day **SOC analyst** workflows — alert triage, IOC enrichment, log parsing, and incident reporting automation.

Developed from real-world experience handling security monitoring for multiple clients across Splunk, Microsoft Sentinel, and FortiSIEM environments.

---

## 📁 Scripts

| Script | Description |
|--------|-------------|
| [`ioc_checker.py`](scripts/ioc_checker.py) | Bulk check IPs, domains and hashes against threat intel sources |
| [`log_parser.py`](scripts/log_parser.py) | Parse and normalise common log formats (Syslog, Windows Event, CEF) |
| [`alert_triage.py`](scripts/alert_triage.py) | Automate first-pass triage logic for SIEM alerts |
| [`ip_reputation.py`](scripts/ip_reputation.py) | Query AbuseIPDB + VirusTotal for IP reputation scoring |
| [`incident_report.py`](scripts/incident_report.py) | Generate structured incident report from CLI input |

---

## 🚀 Quick Start

```bash
git clone https://github.com/enric-brugarolas-soto/soc-scripts.git
cd soc-scripts
pip install -r requirements.txt
```

### IOC Checker
```bash
python scripts/ioc_checker.py --file iocs.txt --type ip
```

### Log Parser
```bash
python scripts/log_parser.py --input auth.log --format syslog --output parsed.json
```

### Incident Report Generator
```bash
python scripts/incident_report.py --severity HIGH --type "Brute Force" --src-ip 192.168.1.50
```

---

## 🔧 Requirements

```
requests>=2.28.0
python-dotenv>=1.0.0
colorama>=0.4.6
tabulate>=0.9.0
```

Set up your API keys in `.env`:
```env
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
```

---

## 📋 Use Cases

- **Alert Triage** — Quickly enrich indicators from incoming SIEM alerts
- **IOC Hunting** — Batch process IOC lists from threat intel feeds or client reports
- **Incident Documentation** — Standardise incident reports across multiple clients
- **Log Normalisation** — Preprocess raw logs before ingestion into SIEM

---

## 🧠 Background

These scripts were written to solve real problems encountered while managing security monitoring for multiple clients simultaneously — where speed, consistency, and documentation quality directly impact SLA compliance.

---

## ⚠️ Disclaimer

These tools are intended for **authorised security operations only**. Always ensure you have proper authorisation before running any script against systems or IP addresses you don't own.

---

## 📄 License

MIT License — free to use, modify and distribute with attribution.
