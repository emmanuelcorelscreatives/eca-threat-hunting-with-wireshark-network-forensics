# Lesson 40: SOC Incident Response Workflow — Triage, Timeline Reconstruction & Reporting

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  
**Stage:** Stage 8 — Incident Response & Real-World Case Studies  

## Lab Overview
This lab pack provides a clean, synthetic enterprise incident capture (`lesson40_soc_ir_incident.pcapng`, 110 packets, 0 malformed frames) on subnet `10.80.10.0/24` containing benign background traffic alongside a four-stage compromise of workstation `FIN-WKSTN-04` (`10.80.10.42`).

### Included Files
- `lesson40_soc_ir_incident.pcapng` — Raw synthetic enterprise incident capture (SHA-256: `9323b5c05ee552c4841a97fb2dbe6966cf41363d19118b5f8640731cdd639914`)
- `soc_ir_report_builder.py` — Automated Python + TShark SOC IR timeline, MITRE ATT&CK mapper, IOC extractor, and report generator
- `commands.sh` — Exact commands from Labs 1, 2, and 3
- `soc_ir_report.json` — Sample SIEM-ready JSON incident report & IOC bundle
- `soc_ir_executive_report.md` — Sample Executive & Technical Markdown IR report
- `ground_truth_outputs.txt` — Verified ground-truth command outputs

### Three-Phase Workflow
1. **Phase 1 — Rapid Triage, Chain of Custody & Scoping:** Hash the raw capture, inspect UTC capture bounds with `capinfos`, and run `io,phs` and `conv,ip` to isolate `10.80.10.42`, internal target `10.80.10.15`, and external C2 `198.51.100.88`.
2. **Phase 2 — Chronological UTC Timeline & Evidence Preservation:** Reconstruct all 4 stages in UTC (`09:14:12` to `09:17:15 UTC`), slice a 62-packet incident-only sub-capture (`ir_evidence_10_80_10_42.pcapng`), carve 10 HTTP objects, and prove exfiltration via identical 398-byte SHA-256 digests (`716160e0...`) on `q4_ledger.csv` and `upload`.
3. **Phase 3 — Automated IR Reporting:** Run `python3 soc_ir_report_builder.py` to generate structured JSON and Markdown reports mapped to MITRE ATT&CK (`T1189`, `T1105`, `T1005`, `T1071.001`, `T1041`).

*All IP addresses (`10.80.10.0/24`, RFC 5737 `198.51.100.88`), domains, and payloads (`ECA-IR-LAB-2026`) are 100% synthetic and safe for offline educational analysis.*
