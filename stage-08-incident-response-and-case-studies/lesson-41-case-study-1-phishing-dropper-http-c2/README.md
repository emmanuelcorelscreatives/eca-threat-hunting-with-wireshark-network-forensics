# Lesson 41 — Case Study 1: Phishing Link to Malware Dropper & HTTP C2 Takeover

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)  
**Stage:** Stage 8 — Incident Response & Enterprise Case Studies

## Scenario Overview
Workstation `10.90.20.18` (employee `CORP\m.vance`) clicked a phishing link masquerading as an HR benefits portal. Within seconds, an HTTP `302 Found` redirect delivered a PowerShell dropper (`benefits_update_2026.ps1`), which initiated periodic HTTP POST command-and-control (C2) beaconing on port `8080` mixed alongside benign enterprise traffic from `10.90.20.5` and `10.90.20.9`.

## Included Files
- `lesson41_phishing_http_c2.pcapng` — Clean 92-packet enterprise case study capture (0 malformed frames, 12 kB, 81.018s UTC)
- `decode_http_c2.py` — Python + TShark script that pairs `POST /api/v2/checkin` requests with `200 OK` responses by `tcp.stream`, Base64-decodes commands and outputs, and calculates beacon timing
- `commands.sh` — Exact reproducible Lab 1–3 command sequence
- `cs1_iocs_and_transcript.json` — Structured SOC IOC & takeover transcript report
- `ground_truth_outputs.txt` — Verified literal terminal outputs for all three labs

## Verified Key Indicators (RFC 5737 Lab IPs)
- **Victim Host:** `10.90.20.18` (`CORP\m.vance`, `WKSTN-MVANCE`)
- **Phishing Redirector:** `hr-benefits-portal.net` -> `203.0.113.44` (`GET /verify?user=m.vance` -> `302 Found`)
- **Payload / C2 Server:** `cdn-docs-delivery.org` -> `198.51.100.77`
- **Carved Dropper:** `benefits_update_2026.ps1` (668 bytes, SHA-256 prefix `1ea433dc`)
- **C2 Channel:** `POST http://198.51.100.77:8080/api/v2/checkin`, `User-Agent: Mozilla/5.0 (Windows NT 10.0; ECA-Agent/4.1)`, `X-Session-ID: CS1-8841`
- **Beacon Cadence:** 4 beacons, intervals `15.1s`, `14.9s`, `15.2s` (mean `15.067s`)
- **Attacker Tasks Recovered:** `whoami`, `ipconfig /all`, `dir C:\Users\m.vance\Documents`, `sleep 300`

---
*All IP addresses use RFC 5737 documentation ranges and all payloads are 100% benign synthetic educational artifacts.*
