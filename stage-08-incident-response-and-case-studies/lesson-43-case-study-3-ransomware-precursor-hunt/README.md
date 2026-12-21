# Stage 8 · Lesson 43: Case Study 3 — Ransomware Precursor Hunt (Recon, SMB Pivot & Exfiltration)

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy · www.emmanuelcorels.com)

## Scenario Overview
This 100% synthetic RFC 1918 / RFC 5737 enterprise capture (`lesson43_ransomware_precursor.pcapng`, 111 packets, 0 malformed frames, 81.52s UTC window) simulates a real-world ransomware precursor intrusion caught inside the pre-encryption containment window:

- **Patient Zero:** `10.40.10.22` (`FIN-WKS-22`)
- **Benign Baseline Workstation:** `10.40.10.14` (`HR-WKS-14`)
- **Domain Controller / DNS:** `10.40.1.10` (`dc01.corp.local`)
- **Enterprise File Servers:** `10.40.20.11` (`FS01`, `ADMIN$`), `10.40.20.12` (`FS02`, `Finance_Vault`)
- **Closed / Firewalled SMB Targets:** `10.40.20.15` (`BKUP01`), `10.40.20.18` (`APP03`)
- **External Staging Drop Server:** `198.51.100.77:8080` (`sync-cdn.drop-node.example`)

## Included Files
- `lesson43_ransomware_precursor.pcapng` — Clean 111-packet PCAPNG capture (0 malformed frames)
- `hunt_ransomware_precursors.py` — Automated Python/tshark precursor detector generating a chronological SIEM JSON alert report
- `commands.sh` — Executable script containing every Lab 1–3 `capinfos` and `tshark` command
- `cs3_ransomware_precursor_report.json` — Verified 16-event JSON alert output
- `ground_truth_outputs.txt` — Literal command outputs verified against the capture

## Quick Start
```bash
bash commands.sh
```
