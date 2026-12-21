# Lesson 29 — Detecting Internal MitM: ARP Spoofing, LLMNR/NBT-NS Poisoning & Rogue DHCP

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery (Stage 6 Kickoff)  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  

## Lab Overview
This hands-on lab investigates a **73-packet** (`9,376` bytes, `24.42s`) incident capture from corporate subnet `10.10.29.0/24` where a single rogue internal host (**`10.10.29.99`**, MAC **`de:ad:be:ef:29:99`**) executes three classic LAN Man-in-the-Middle attacks:

1. **Bidirectional ARP Spoofing:** Forges **16** duplicate-address ARP replies (Frames `25–48`) claiming both legitimate gateway `10.10.29.1` (`00:50:56:01:01:01`) and victim workstation `10.10.29.40` (`00:50:56:01:00:40`).
2. **LLMNR (UDP 5355) & NBT-NS (UDP 137) Poisoning + SMB 445 Traps:** Poisons mistyped internal share lookups (`FINANCE-SHR01`, `PAYROLL-SRV`, `BACKUP-NAS02`) within `4–6 ms` and lures victim `10.10.29.40` into opening two follow-on **SMB2 TCP/445** sessions (Frames `53–57` and `60–64`).
3. **Rogue DHCP Server Race (UDP 67/68):** Beats authorized DHCP server `10.10.29.1` by `35 ms` (answering in `8 ms`, Frame `68`) to assign newly booted laptop `00:50:56:01:00:60` IP `10.10.29.60` with malicious Router `10.10.29.99` and malicious DNS `10.10.29.99` (`3600s` lease).

## Files Included
- `lesson29_internal_mitm.pcapng` — 73-packet incident capture
- `mitm_lan_hunter.py` — Automated Python + `tshark` 3-vector internal MitM hunter
- `generate_lesson29_pcap.py` — Reproducible Scapy PCAP generator
- `commands.sh` — Exact commands demonstrated in Lesson 29

## Quick Start
```bash
bash commands.sh
python3 mitm_lan_hunter.py lesson29_internal_mitm.pcapng
```
