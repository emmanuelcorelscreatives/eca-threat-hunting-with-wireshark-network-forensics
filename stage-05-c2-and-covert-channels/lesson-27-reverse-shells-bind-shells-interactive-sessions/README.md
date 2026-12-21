# Stage 5 · Lesson 27 — Reverse Shells, Bind Shells & Interactive Attacker Sessions Over Cleartext & TLS

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — Emmanuel Corels Academy  
**Instructor:** Emmanuel Corels

## What You Will Hunt in This Lab
This synthetic lab capture (`lesson27_shells_interactive.pcapng`, 148 packets, 33 kB, 152.4 seconds) contains **4 distinct TCP streams** designed to teach side-by-side forensic triage of cleartext and encrypted interactive shells:

| Stream | SYN Initiator | Responder:Port | Direction | TLS / SNI | Duration | Interactive Turns | Verdict |
|---:|---|---|---|---|---:|---:|---|
| **0** | `10.10.27.18` | `93.184.216.34:443` | `OUTBOUND` | YES (`cdn.example.com`) | 1.0 s | 0 | `CLEAN` (Corporate HTTPS Baseline) |
| **1** | `10.10.27.50` | `198.51.100.44:4444` | `OUTBOUND` | NO | 64.8 s | 7 | `ALERT: REVERSE_SHELL_CLEARTEXT` |
| **2** | `10.10.27.50` | `10.10.27.90:5555` | `INTERNAL_INBOUND` | NO | 23.5 s | 4 | `ALERT: BIND_SHELL_CLEARTEXT` |
| **3** | `10.10.27.50` | `203.0.113.66:443` | `OUTBOUND` | YES (`NONE`) | 51.4 s | 8 | `ALERT: REVERSE_SHELL_TLS` |

## Files Included
- `lesson27_shells_interactive.pcapng` — 100% synthetic educational lab PCAP (RFC 1918 & RFC 5737 TEST-NET addresses)
- `shell_session_hunter.py` — Automated Python/Tshark detector for cleartext and TLS interactive shells
- `commands.sh` — Ready-to-run Tshark, Capinfos, and Python commands from Labs 1–3
- `lab_walkthrough.md` — Step-by-step analyst walkthrough with expected outputs and SOC detection rules

## Safety Note
All packet captures, IP addresses, hostnames, and shell transcripts in this repository are 100% synthetic educational lab artifacts created strictly for defensive network forensics training at Emmanuel Corels Academy.
