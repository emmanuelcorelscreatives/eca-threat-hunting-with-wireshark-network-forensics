# Stage 5 · Lesson 25 Lab Walkthrough

**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab 1 — Capture Triage & Query Spikes
1. Run `capinfos -c -s -u -a -e lesson25_dns_tunneling_c2.pcapng` -> **128 packets**, **22 kB**, **123.51 seconds**.
2. Inspect outbound DNS query types -> **Type 16 (TXT): 35**, **Type 1 (A): 20**, **Type 28 (AAAA): 7**, **Type 5 (CNAME): 2**.
3. Group outbound queries by `(ip.src, root_domain)` -> `10.10.25.44` issued **36 queries** to `sync-telemetry-cdn.xyz` while all legitimate domains stayed at 1–4 queries per host.

## Lab 2 — 4-Signal Entropy & TXT Scoring
Run `python3 dns_tunnel_hunter.py lesson25_dns_tunneling_c2.pcapng`:
- `sync-telemetry-cdn.xyz`: **36 queries**, **36 unique subdomains (100%)**, **34.9 avg chars**, **3.41 bits/char Shannon entropy**, **32 TXT responses (max 136 chars)**, **2 NXDOMAINs** -> `ALERT: DNS_C2 (score=8/8)`.
- `emmanuelcorels.com`: **6 queries**, **2 unique subdomains**, **6.8 avg chars**, **2.75 entropy**, **3 legitimate SPF/DMARC TXT responses (max 53 chars)** -> `CLEAN`.

## Lab 3 — Payload Reconstruction & Decoding
1. Frames 29 & 31 show Type 1 bootstrap probes (`init`, `keyx` -> `NXDOMAIN`); Frames 33 & 35 show Type 5 `CNAME` edge probes (`cfg1`, `cfg2`); Frame 37 begins 32 hex-encoded `TXT` exfil queries (`s01`–`s32`).
2. Decoding the 32 outbound hex chunks recovers **512 bytes** of synthetic reconnaissance data from `FIN-WKS-09` (`10.10.25.44`), referencing `\\FIN-SRV01\Q4_Payroll`, `payroll_summary_2026_lab.csv` (1,482 rows), `FIN-DB02.ecacademy.local`, and `\\NAS-01\Vault_Q4`.
3. Decoding inbound `TXT` responses longer than 80 characters recovers all **6 Base64 C2 commands** (`TASK=01` through `TASK=06`).

## SOC Containment Checklist
- Block direct endpoint outbound UDP/TCP port 53 at the perimeter firewall.
- Mandate resolution through internal recursive resolvers (`10.10.25.10`) with full query/response logging.
- Apply RPZ / DNS sinkholing to `sync-telemetry-cdn.xyz`.
- Isolate compromised endpoint `10.10.25.44` for memory and disk forensics.
