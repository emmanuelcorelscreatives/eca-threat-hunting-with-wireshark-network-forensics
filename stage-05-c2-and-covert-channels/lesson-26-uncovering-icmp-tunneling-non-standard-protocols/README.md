# Stage 5 · Lesson 26: Uncovering ICMP Tunneling, Ping-Data Payloads & Non-Standard Protocol Abuse

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — **Emmanuel Corels Academy**  
**Instructor:** Emmanuel Corels

## Overview
This lab package accompanies Stage 5, Lesson 26. You will analyze `lesson26_icmp_tunnel_abuse.pcapng` (69 packets, 126.61s) to separate clean Windows (32B) and 64-bit Linux (56B / 40B `data.len`) ping baselines from an active bidirectional ICMP C2 tunnel (`10.10.26.66` -> `198.51.100.77`), automate Request/Reply payload asymmetry and Shannon entropy scoring with `icmp_tunnel_hunter.py`, Base64-decode 12 exfiltration chunks (1,616 bytes) and 12 C2 commands (1,077 bytes), and catch cleartext HTTP/JSON beacons masquerading on TCP port 443 (`203.0.113.88`).

## Files Included
- `lesson26_icmp_tunnel_abuse.pcapng` — 100% synthetic lab capture (69 packets, RFC 5737 test ranges)
- `icmp_tunnel_hunter.py` — Automated ICMP Echo Request/Reply pairing, asymmetry %, and Shannon entropy hunter
- `commands.sh` — Exact `capinfos`, `tshark`, and Python decoding commands demonstrated in the lesson
- `lab_walkthrough.md` — Step-by-step forensic walkthrough and verified expected outputs
