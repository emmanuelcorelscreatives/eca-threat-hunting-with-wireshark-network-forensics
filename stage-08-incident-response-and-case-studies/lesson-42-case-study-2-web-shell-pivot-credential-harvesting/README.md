# Lesson 42 — Case Study 2: Web Shell Compromise, Internal Pivot & Credential Harvesting

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** 8 — Incident Response & Real-World Case Studies  
**Instructor:** Emmanuel Corels (**Emmanuel Corels Academy**)

## Scenario Overview
External customers (`198.51.100.14` and `198.51.100.29`) browse normal pages on a public DMZ web server (`172.16.50.10:80`). At `09:15:18 UTC`, external attacker `203.0.113.91` (RFC 5737 documentation IP) exploits `POST /admin/upload.php` to drop a synthetic lab PHP web shell (`health_check.php`), executes `id`, `ip addr`, and `cat /var/www/app/.env` (stealing synthetic service credentials `svc_app_sync:ECA-Lab-Sync-2026!` and internal endpoint `10.50.20.25:8080`), pivots East-West from the DMZ server to probe internal ports (`22`, `3306`, `5432` closed via `RST-ACK`; `8080` open via `SYN-ACK`), harvests 3 vault tokens (`ECA-CS2-CREDS-HARVESTED`) over HTTP Basic Auth, and exfiltrates the 461-byte dump back out through `/uploads/health_check.php?dl=vault_dump.json`.

## Included Practice Files
- `lesson42_webshell_pivot_creds.pcapng` — Clean 129-packet synthetic enterprise PCAP (0 malformed frames, SHA-256 prefix `a2a2ca0119b17152`)
- `reconstruct_webshell_pivot.py` — Automated Python + tshark kill-chain reconstructor
- `commands.sh` — Exact Lab 1, Lab 2, and Lab 3 commands demonstrated on screen
- `cs2_webshell_pivot_report.json` — Reference 10-event chronological SIEM JSON report
- `ground_truth_outputs.txt` — Verified terminal outputs for self-checking

## Quick Start
```bash
chmod +x commands.sh
./commands.sh
```

All IP addresses, credentials, and tokens in this lab are 100% synthetic educational artifacts created strictly for defensive network forensics training.
