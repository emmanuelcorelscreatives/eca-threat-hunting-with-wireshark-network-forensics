# Stage 7 · Lesson 38: Automating Threat Hunts with Python (tshark/pyshark) & Custom IOC Scanners

**Instructor:** Emmanuel Corels | **Emmanuel Corels Academy**

## Overview
Move from manual Wireshark GUI analysis to repeatable, high-speed Python threat hunting across multiple packet captures. In this lesson you build and test three SOC-ready tools against 3 clean synthetic PCAPNG captures (**298 total frames, 0 malformed frames**):

1. **Lab 1 (`tshark_stream_hunter.py`):** Constant-memory streaming `tshark -T fields` via `subprocess.Popen` on `finance_vlan_02.pcapng` (106 frames, **48 CRITICAL IOC hits** in ~0.16s).
2. **Lab 2 (`pyshark_deep_inspect.py`):** Layered protocol object inspection via `pyshark.FileCapture` with display filter and `keep_packets=False` on `dmz_web_03.pcapng` (14 filtered packets, **7 alerts** in ~0.32s).
3. **Lab 3 (`batch_ioc_scanner.py`):** Multi-PCAP batch IOC scanner iterating over `captures/*.pcapng` against `ioc_watchlist.json`, outputting a severity-ranked SOC triage table and SIEM-ready `soc_triage_report.json` (**87 total hits** across 298 frames; **0 false positives** on `branch_office_01.pcapng`).

## Included Files
- `captures/branch_office_01.pcapng` — 104 frames, 0 malformed (clean corporate baseline, 0 IOC hits)
- `captures/finance_vlan_02.pcapng` — 106 frames, 0 malformed (compromised host `10.70.10.24`, C2 IP `198.51.100.214`, DNS `update-cdn-auth.xyz`, HTTP UA `CobaltBeacon/4.9`, TLS SNI `vault-sync-drop.top`)
- `captures/dmz_web_03.pcapng` — 88 frames, 0 malformed (attacker `203.0.113.188` probing `10.70.50.10` with `sqlmap/1.8`, `/cgi-bin/.%2e/etc/passwd`, and compromised DMZ DNS query to `c2.shadow-relay.net`)
- `ioc_watchlist.json` — Structured IOC watchlist mapped to severity (`CRITICAL`/`HIGH`) and MITRE ATT&CK technique IDs
- `tshark_stream_hunter.py` — Lab 1 streaming tshark subprocess hunter
- `pyshark_deep_inspect.py` — Lab 2 pyshark deep protocol inspector
- `batch_ioc_scanner.py` — Lab 3 multi-PCAP batch IOC scanner & JSON report generator
- `commands.sh` — Exact commands run during the lesson
- `ground_truth_outputs.txt` — Verified verbatim terminal outputs

## Quick Start
```bash
pip install pyshark
bash commands.sh
```
