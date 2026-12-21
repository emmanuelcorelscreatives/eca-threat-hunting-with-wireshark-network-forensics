# Stage 8 · Lesson 44 (Capstone): Multi-Stage Enterprise Breach Investigation

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy — www.emmanuelcorels.com)

## Scenario Overview
This capstone lab ties together every skill from Stages 1-8 on a single 130-packet (0 malformed frames, 99.76s UTC window) synthetic enterprise breach capture (`lesson44_capstone_enterprise_breach.pcapng`):
1. **Evidence Integrity & Triage:** `sha256sum` (`d59bddab81ac0283...`), `capinfos`, `conv,ip`, and `io,phs`.
2. **Initial Access & C2 Beacons:** Patient zero `10.60.15.44` (`EXEC-WKS-44`) downloads `q4_invoice_loader.ps1` (312 bytes) from `203.0.113.140:80`, then beacons every 15s to `198.51.100.210:8080` (`TelemetryAgent/1.0`) and receives JSON tasking (`enum_ad_smb` targeting `10.60.30.0/24`).
3. **AD Discovery & SMB2 Lateral Movement:** LDAP `389` / Kerberos `88` queries to `10.60.2.10`, closed-port `RST-ACK` probes against `10.60.30.51:445` and `10.60.30.52:445,3389`, and SMB2 lateral pivot to `10.60.30.50` (`ADMIN$` staging `win_audit_svc.exe` + `Exec_Reports` access to `Q4_Board_Financials.csv` and `M_and_A_Targets_2027.txt`).
4. **Exfiltration Carving & Automated IR Report:** Outbound HTTP `POST /v2/backup/exec_q4_bundle.tar.gz` (681 bytes, `X-Session-Token: cap-44-exfil-9921`), HTTP object carving with SHA-256 verification, and automated SIEM JSON + Executive Markdown IR report generation (`ECA-IR-2026-044`).

## Files Included
- `lesson44_capstone_enterprise_breach.pcapng` — Synthetic 130-packet enterprise breach PCAP (0 malformed frames)
- `generate_capstone_ir_report.py` — Automated Python + tshark Capstone IR Report Generator
- `commands.sh` — Complete reproducible lab commands for Labs 1-3
- `capstone_ir_report.json` — Sample generated SIEM JSON incident report (`ECA-IR-2026-044`)
- `capstone_ir_report.md` — Sample generated Executive Markdown IR dossier (`ECA-IR-2026-044`)
- `ground_truth_outputs.txt` — Verified literal stdout for every command demonstrated in the lesson

## Security Note
All IP addresses (RFC 1918 / RFC 5737), domains (`.example` / `.local`), shares, and payloads are 100% synthetic and built solely for authorized defensive threat hunting and incident response training.
