# Lesson 16 — Detecting Password Spraying & Brute-Force Attacks Over SSH, FTP & HTTP Auth

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery (Stage 3 Finale)
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy

## Lab Scenario Summary
All traffic in `lesson16_auth_attacks.pcap` (812 packets, 117.97 seconds, 776 bytes/s) is 100% synthetic RFC 1918 lab traffic targeting internal server `192.168.60.10`:

1. **Scenario A — FTP Cleartext Brute-Force + Compromise (`192.168.60.88` -> `192.168.60.10:21`):**
   - 15 failed `530 Login incorrect.` attempts against `USER admin` (streams 0–14)
   - 1 successful `230 Login successful.` on TCP stream 15 (frame 312) using `PASS OpsBackup#2026`
   - Post-login exfiltration: `PWD` (`/srv/ftp/backups`), `TYPE I`, `RETR payroll_export_q4.csv` (48,128 bytes)
2. **Scenario B — HTTP Form Password Spraying + Compromise (`192.168.60.95` -> `192.168.60.10:80`):**
   - 12 low-and-slow `POST /login` attempts spaced exactly `6.80s` apart (`User-Agent: python-requests/2.31.0`)
   - Single seasonal password `Winter2026!` sprayed across 12 distinct usernames (`alice` through `trent`)
   - 11 `401 Unauthorized` responses and 1 `200 OK` compromise on TCP stream 23 (`grace`, `finance_analyst`) issuing `Set-Cookie: session=eca_sess_9f82c41a7b0e; HttpOnly; Path=/`
3. **Scenario C — Encrypted SSH Brute-Force vs. Legitimate Admin Baseline (`192.168.60.112` & `192.168.60.15` -> `192.168.60.10:22`):**
   - Legitimate admin (`192.168.60.15`, stream 18): `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3`, 70 frames, 26 kB total, 45.533s duration
   - Attacker (`192.168.60.112`, streams 29–46): 18 robotic `SSH-2.0-paramiko_3.4.0` connections, each 16 frames, 1,836 bytes total, 0.312s duration, firing every 0.862s

## Files Included
- `lesson16_auth_attacks.pcap` — Synthetic RFC 1918 lab capture
- `commands.sh` — Exact `capinfos` and `tshark` investigation commands
- `wireshark_display_filters.txt` — Ready-to-paste Wireshark GUI display filters
- `ground_truth_outputs.txt` — Verified stdout for every command
- `generate_lab_pcap.py` — Reproducible Scapy capture generator
