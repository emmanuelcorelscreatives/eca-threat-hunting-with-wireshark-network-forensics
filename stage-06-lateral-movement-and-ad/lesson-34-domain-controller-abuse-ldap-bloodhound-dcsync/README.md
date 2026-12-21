# Lesson 34: Hunting Domain Controller Abuse: LDAP Enumeration, BloodHound Noise & DCSync

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery (Stage 6 Finale)  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab Topology (`10.30.10.0/24`, Realm `CORP.LOCAL`)
- **`10.30.10.10`** — `DC01.corp.local` (Primary Domain Controller)
- **`10.30.10.11`** — `DC02.corp.local` (Authorized Secondary Domain Controller)
- **`10.30.10.25`** — `HR-APP-01.corp.local` (Legitimate HR / App Server)
- **`10.30.10.30`** — `FIN-SRV-30.corp.local` (Internal Finance Server)
- **`10.30.10.31`** — `ENG-WKS-31.corp.local` (Internal Engineering Workstation)
- **`10.30.10.88`** — `WKSTN-DEV-88.corp.local` (Compromised Attacker Workstation)

## Included Files
- `lesson34_dc_abuse_dcsync.pcapng` — 219-frame ground-truth PCAPNG (0 malformed frames in TShark 4.4.19)
- `commands.sh` — Exact TShark 4.4.19 hunting commands demonstrated in Labs 1 & 2
- `dc_abuse_hunter.py` — Automated Python 3 DC Abuse & DCSync Threat Hunter (scores `100/100 [CRITICAL]`)
- `generate_lesson34_pcap.py` — Pure Python standard-library generator to reproduce the lab capture

## Quick Start
```bash
bash commands.sh
python3 dc_abuse_hunter.py lesson34_dc_abuse_dcsync.pcapng
```
