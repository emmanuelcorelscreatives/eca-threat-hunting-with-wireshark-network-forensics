# Stage 7 · Lesson 36: Detecting High-Volume & Low-and-Slow Data Exfiltration (Asymmetric Flows)

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Scenario Overview
Enterprise subnet `10.50.20.0/24` contains three external TLS-encrypted TCP flows captured in `lesson36_exfiltration_flows.pcapng` (882 packets, 861 KB, 263.77 seconds, **0 malformed frames**):

| Stream | Internal Host | External Destination | Bytes Out | Bytes In | Out/In Ratio | Out% | Duration | Peak 10s Out | Chunks / Cadence | Verdict |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---|
| 0 | `10.50.20.15:52410` | `198.51.100.20:443` | 4,221 | 99,250 | 0.04x | 4.1% | 34.59s | 1,766 B | 5 reqs | `NORMAL_INBOUND` (5/100) |
| 1 | `10.50.20.77:58904` | `198.51.100.88:8443` | 78,732 | 1,080 | 72.90x | 98.6% | 255.77s | 4,470 B | 18 x 4,200 B @ 15.00s (CV 0.0120) | `LOW_AND_SLOW_DRIP_EXFIL` (100/100 CRITICAL) |
| 2 | `10.50.20.40:54812` | `203.0.113.99:443` | 654,869 | 12,551 | 52.18x | 98.1% | 11.88s | 387,225 B | 1 continuous burst | `HIGH_VOLUME_BURST_EXFIL` (100/100 CRITICAL) |

## Files Included
- `lesson36_exfiltration_flows.pcapng` — Clean synthetic enterprise PCAP (0 malformed frames)
- `commands.sh` — Verified Lab 1–3 TShark & Python commands
- `exfil_ratio_hunter.py` — Automated Python Asymmetric Flow & Low-and-Slow Exfiltration Hunter
- `generate_lesson36_pcap.py` — Reproducible Scapy generator script

## Quick Start
```bash
bash commands.sh
python3 exfil_ratio_hunter.py lesson36_exfiltration_flows.pcapng
```

---
*Emmanuel Corels Academy — www.emmanuelcorels.com*
