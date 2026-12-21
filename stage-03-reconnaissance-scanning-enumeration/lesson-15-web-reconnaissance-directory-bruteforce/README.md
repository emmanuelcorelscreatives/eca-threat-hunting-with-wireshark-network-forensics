# Lesson 15: Web Reconnaissance & Directory Brute-Forcing (HTTP Status Patterns, User-Agents & Timing)

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — Stage 3: Reconnaissance, Scanning & Enumeration Detection  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab Overview
This hands-on lab uses a deterministic, 100% synthetic RFC 1918 capture (`lesson15_web_recon_bruteforce.pcap`, 352 packets, 17.659s) targeting internal web server `192.168.50.10:80` with three distinct HTTP clients:
1. **`192.168.50.15` (Normal Workstation Baseline):** 4 clean `200 OK` requests spaced 2.45s–3.85s apart using `Mozilla/5.0 Chrome/126`.
2. **`192.168.50.99` (Gobuster Directory Brute-Force):** 28 rapid requests every `40ms` advertising `gobuster/3.6` (23 `404 Not Found`, 2 `403 Forbidden`, 1 `301 Moved Permanently`, and 2 critical `200 OK` hits on `/robots.txt` and `/backup-2026/db_dump.sql`).
3. **`192.168.50.108` (Chrome-Spoofed API Fuzzer):** 12 metronomic requests every `150ms` spoofing the exact same `Mozilla/5.0 Chrome/126` User-Agent as the normal workstation (10 `404 Not Found`, 1 `401 Unauthorized` on `/api/v1/users`, and 1 `200 OK` on `/api/v1/health`).

## Included Files
- `lesson15_web_recon_bruteforce.pcap` — Synthetic RFC 1918 lab capture (352 packets)
- `generate_lab_pcap.py` — Reproducible Scapy generator script
- `commands.sh` — Every `capinfos` and `tshark` command demonstrated in Lesson 15
- `wireshark_display_filters.txt` — Ready-to-paste Wireshark GUI display filters
- `ground_truth_outputs.txt` — Verified literal stdout for every command

## Key SOC Takeaways
- **Stack Status Codes by Client IP (`ip.dst`):** High 404/403/401 ratios immediately flag automated wordlist probing.
- **Never Rely on User-Agent Alone:** Skilled attackers spoof `Mozilla/5.0 Chrome`. Always combine User-Agent stacking with **inter-request timing deltas (`frame.time_delta_displayed`)**.
- **Always Strip 404 Noise (`http.response.code != 404`):** One buried `200 OK` (such as `/backup-2026/db_dump.sql` on TCP stream 29) can turn routine scanner noise into a confirmed data exposure incident.
