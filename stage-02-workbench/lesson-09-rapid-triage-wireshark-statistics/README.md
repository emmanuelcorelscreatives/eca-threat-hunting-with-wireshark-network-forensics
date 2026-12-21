# Lesson 9: Rapid Triage with Wireshark Statistics (Protocol Hierarchy, Conversations & Endpoints)

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** Stage 2 — Building a Professional Threat Hunting Workbench (Lesson 3 / Course Lecture #10)  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  

---

## Lesson Overview

Never start an incident investigation by scrolling blindly from Packet #1. In this lesson, Emmanuel Corels demonstrates the **60-Second 4-Panel Rapid Triage Playbook** using both **tshark CLI statistics** (`-q -z`) and the **Wireshark GUI Statistics** suite (`SOC-ThreatHunting` profile).

Using a realistic, self-contained 281-packet synthetic enterprise capture (`lesson09_rapid_triage_lab.pcap`), you will spot four distinct threats in under a minute:

1. **Massive Outbound Exfiltration (`10.20.5.33 -> 203.0.113.99:8443`):** 103 frames, 96 kB total — 94 kB outbound vs. 1.9 kB inbound, peaking between `15s` and `25s`.
2. **Cleartext Telnet Intrusion (`10.20.5.33 -> 10.20.5.10:23`):** 7 Telnet frames carrying cleartext credentials and an archive command (`tar -czf /tmp/finance_q4.tgz /srv/finance`).
3. **Oversized ICMP Tunneling (`10.20.5.33 <-> 198.51.100.44`):** 16 ICMP packets carrying 13,472 bytes (~842 bytes/packet instead of normal 64–98 byte pings).
4. **Lateral SYN Port Scanner (`10.20.5.77`):** 72 packets totaling just 3,888 bytes (~54 bytes/packet) sweeping 16 internal hosts on TCP ports 22, 445, and 3389.

---

## Files Included

| File | Description |
| --- | --- |
| `lesson09_rapid_triage_lab.pcap` | Synthetic 281-packet enterprise capture (33.23s span) with baseline traffic + 4 anomalies |
| `generate_lab_pcap.py` | Pure-Python generator (zero third-party dependencies) to rebuild the lab PCAP |
| `commands.sh` | Ready-to-run `tshark -q -z` rapid triage commands covered in the lesson |
| `triage_60sec_playbook.md` | 60-Second 4-Panel Triage Playbook & Red-Flag Reference Cheat Sheet |
| `practice_lab.md` | Step-by-step hands-on lab with verification questions and answer key |

---

## Quick Start

```bash
# Run all four CLI triage statistics in under 3 seconds
bash commands.sh lesson09_rapid_triage_lab.pcap

# Open in Wireshark using the SOC-ThreatHunting profile from Lesson 7
wireshark -C SOC-ThreatHunting lesson09_rapid_triage_lab.pcap
```

> **Security Note:** All captures and payloads in this repository are 100% synthetic and self-contained, created strictly for authorized defensive cybersecurity education.

— **Emmanuel Corels** | [Emmanuel Corels Academy](https://www.emmanuelcorels.com)
