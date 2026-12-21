# Stage 4 · Lesson 19: Hunting Web Application Attacks (SQLi, XSS, OS Command Injection & Web Shells)

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy  

## Lab Overview
This 100% synthetic RFC 1918 / RFC 5737 lab capture (`lesson19_web_attacks.pcap`, 100 packets, 10 TCP streams, 29.99s) simulates an external attacker (`198.51.100.77`) exploiting an internal corporate portal (`192.168.90.20:80`, `portal.ecacademy-lab.test`) alongside benign employee browsing (`192.168.90.51`):

- **Streams 0–1 (Benign Baseline):** `GET /products?id=14` (200 OK, 104B) and `GET /search?q=routers` (200 OK, 129B).
- **Streams 2–3 (SQL Injection):** `GET /products?id=14%27` triggering `500 Internal Server Error` (`SQLSTATE[42000]`) followed by `UNION SELECT username,role,email FROM users--` inflating the `200 OK` response to `302B` and dumping 3 user accounts.
- **Stream 4 (Reflected XSS):** `GET /search?q=%3Cscript%3E...` reflected completely unencoded in the `200 OK` HTML response body (`172B`).
- **Stream 5 (OS Command Injection):** `POST /api/netdiag` with form body `host=127.0.0.1%3Bid%3Buname%20-a` leaking `uid=33(www-data)` and `Linux portal-web-01 6.12.0-lab`.
- **Streams 6–9 (Web Shell Upload & Interactive C2):** Multipart `POST /uploads/avatar.php` dropping 93B `sys_health.php` (`201 Created`) followed by 3 rapid `curl` commands (`whoami`, `hostname`, `cat /etc/os-release`).

## Included Files
- `lesson19_web_attacks.pcap` — Synthetic 100-packet lab capture
- `generate_lab_pcap.py` — Scapy script to regenerate the lab PCAP
- `commands.sh` — All `capinfos` and `tshark` hunting commands demonstrated in the lesson
- `ground_truth_outputs.txt` — Verified literal stdout for every command
