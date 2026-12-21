# Lesson 37: Exfiltration Over DNS, ICMP & Cloud Storage APIs: Spotting Disguised Uploads

**Course:** Wireshark Threat Hunting & Network Forensics — Emmanuel Corels Academy  
**Instructor:** Emmanuel Corels  
**Stage:** Stage 7 — Exfiltration, Carving & Automation

## Included Lab Files
- `lesson37_covert_exfil.pcapng` — Clean synthetic capture (610 packets, 0 malformed frames) containing benign baseline traffic plus three covert exfiltration channels.
- `covert_exfil_hunter.py` — Automated Python + `tshark` scanner flagging DNS tunneling, ICMP payload smuggling, and disguised Cloud Storage API uploads.
- `commands.sh` — Exact lab commands demonstrated in Lesson 37.
- `ground_truth_outputs.txt` — Verified verbatim terminal outputs from every lab command.

## Verified Findings Summary
1. **DNS Subdomain Tunneling (UDP 53):** `10.60.10.45 -> 10.60.10.53` sends 8 hex-encoded queries to `cdn-telemetry-sync.net` (avg length 47.5 chars, Shannon entropy 3.53), leaking an 86-byte secret:
   `ECA-EXFIL|PAYROLL_Q4_2026|DB_PASS=Pr0dVault9912!|API_KEY=sk-live-8841-prod|STATUS=DONE`
2. **ICMP Echo Request Payload Smuggling (Type 8):** `10.60.10.62 -> 203.0.113.77` sends 6 oversized 192-byte Type 8 Echo Requests (1,152 bytes) receiving tiny 8-byte Type 0 replies (48 bytes) — a **24.0x** asymmetry ratio containing 6 staged credential/export chunks.
3. **Disguised Cloud Storage API Upload (TLS 443):** `10.60.10.88 -> 198.51.100.91:443` connects to unauthorized S3 bucket `personal-drop-backup.s3.amazonaws.com` (Stream 2), pushing **249,400** outbound TCP payload bytes vs **1,259** inbound bytes (**198.1x** ratio; 260 kB out vs 11 kB in on `conv,tcp`).
