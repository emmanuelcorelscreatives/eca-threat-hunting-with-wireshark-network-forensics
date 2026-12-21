# Lesson 7 · Building a Custom SOC Forensics Profile: Columns, Coloring Rules & Filter Buttons

**Course:** Threat Hunting & Network Forensics with Wireshark  
**Stage:** Stage 2 · Building a Professional Threat Hunting Workbench  
**Instructor:** Emmanuel Corels | Emmanuel Corels Academy  

## What Is Included
- `SOC-ThreatHunting/` — Complete, portable Wireshark 4.x configuration profile ready to import:
  - `preferences` — 11 custom SOC forensics columns (UTC Time, Delta, Src/Dst Ports, unified `Host/SNI/DNS` custom column)
  - `colorfilters` — Priority top-down threat coloring rules (Crimson TCP RST & SYN scans, Amber DNS NXDOMAIN, Purple HTTP POST / Port 8080, Cyan TLS ClientHello SNI)
  - `dfilter_buttons` — 6 one-click toolbar filter buttons (`SYN-NoACK`, `DNS-Fail`, `HTTP-POST`, `TLS-SNI`, `Anomalies`, `No-Noise`)
- `generate_lab_pcap.py` — Pure-Python generator for the synthetic 41-packet enterprise lab capture
- `lesson07_soc_workbench_lab.pcap` — Ready-to-analyze 41-packet lab PCAP (normal baseline + DGA NXDOMAIN + suspicious TLS SNI + HTTP POST exfil on port 8080 + internal SYN scan)
- `commands.sh` — Exact terminal commands demonstrated in Lesson 7
- `soc_profile_cheatsheet.md` — Quick-reference guide for columns, coloring rules, and filter buttons
- `practice_lab.md` — Hands-on SOC workbench lab exercises with answer key

## Quick Install on Linux
```bash
mkdir -p ~/.config/wireshark/profiles/SOC-ThreatHunting
cp SOC-ThreatHunting/* ~/.config/wireshark/profiles/SOC-ThreatHunting/
tshark -C SOC-ThreatHunting -r lesson07_soc_workbench_lab.pcap | head -n 20
wireshark -C SOC-ThreatHunting lesson07_soc_workbench_lab.pcap &
```

> **Security Note:** All lab captures in this course are synthetic, self-contained datasets created strictly for authorized defensive security education.
