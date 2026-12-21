# Lesson 8: Hypothesis-Driven Threat Hunting Methodologies & Mapping Network Traffic to MITRE ATT&CK

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage 2 · Lesson 2 (Course Lecture #9)**  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  

## Overview
This lab pack accompanies Lesson 8 and teaches you how to replace reactive alert-watching with structured, **hypothesis-driven threat hunting** mapped directly to the **MITRE ATT&CK** framework using both `tshark -C SOC-ThreatHunting` and the Wireshark GUI.

## Included Files
| File | Description |
|------|-------------|
| `lesson08_mitre_hunt_lab.pcap` | Self-contained 70-packet synthetic enterprise capture containing benign baseline traffic plus 4 traceable MITRE ATT&CK intrusion stages |
| `generate_lab_pcap.py` | Pure-Python deterministic script that regenerates `lesson08_mitre_hunt_lab.pcap` with zero external dependencies |
| `commands.sh` | Complete copy-pasteable `tshark` and Wireshark hunt commands demonstrated in Lesson 8 |
| `mitre_evidence_table.sh` | Automated bash script that runs all 4 `tshark` hypothesis queries and prints a formatted MITRE ATT&CK Evidence Table |
| `mitre_network_mapping_cheatsheet.md` | Quick-reference matrix mapping `T1046`, `T1071.004`, `T1021.002`, and `T1567` to display filters, packet artifacts, and detection rules |
| `hunt_hypothesis_worksheet.md` | Reusable SOC Threat Hunt Hypothesis Worksheet template with Lesson 8 worked examples |
| `practice_lab.md` | Step-by-step hands-on practice exercises with self-check verification answers |

## Quick Start
```bash
chmod +x commands.sh mitre_evidence_table.sh
./mitre_evidence_table.sh lesson08_mitre_hunt_lab.pcap
wireshark -C SOC-ThreatHunting lesson08_mitre_hunt_lab.pcap &
```

> **Defensive Education Notice:** All IP addresses (`10.10.20.0/24`, `198.51.100.77`), domains (`*.evil-lab.test`, `*.corp.test`), and payloads in this capture are 100% synthetic and designed strictly for authorized defensive cybersecurity training.

---
*Emmanuel Corels | Emmanuel Corels Academy — https://www.emmanuelcorels.com*
