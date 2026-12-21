# Stage 5 · Lesson 24 — Hunting HTTP/HTTPS C2 Frameworks: Malleable Profiles, Cookie Abuse & Anomalous Headers

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Included Lab Files
- `lesson24_http_c2_malleable.pcapng` — 170-packet local HTTP capture (17 HTTP streams from workstation `10.10.20.45`) containing benign enterprise intranet browsing (`192.0.2.50`, `intranet.ecacademy-lab.test`) alongside Cobalt Strike-style malleable HTTP C2 check-ins and POST exfiltration (`198.51.100.91`, `cdn-assets.analytics-sync.test`).
- `http_c2_hunter.py` — Reusable SOC Python 3 detection script calculating Cookie Shannon entropy, header completeness (`Accept-Language`, `Referer`, legacy `MSIE 9.0` User-Agent), and MIME-type vs. payload mismatches.
- `commands.sh` — Exact Lab 1, Lab 2, and Lab 3 commands demonstrated on screen.
- `ground_truth_outputs.txt` — Verified literal stdout for every command in the lesson.

## Quick Start
```bash
bash commands.sh
python3 http_c2_hunter.py lesson24_http_c2_malleable.pcapng
```
