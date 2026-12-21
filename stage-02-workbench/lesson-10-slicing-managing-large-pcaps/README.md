# Lesson 10: Slicing & Managing Large PCAPs with capinfos, editcap, mergecap & Ring Buffers

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery (Stage 2, Lesson 4 — Lecture #11)  
**Instructor:** Emmanuel Corels | Emmanuel Corels Academy

## Overview
Opening a multi-gigabyte breach PCAP directly in the Wireshark GUI can freeze your workstation and waste critical incident-response minutes. In this lab, you master Wireshark's high-speed CLI management toolkit:

- **`capinfos`** — Inspect packet counts, file sizes, capture duration, timestamps, and SHA256/SHA1 chain-of-custody hashes without loading packets into memory.
- **`editcap`** — Carve exact incident time windows (`-A` / `-B`), split large captures into equal chunks (`-c` / `-i`), and strip SPAN-port mirror duplicates (`-d` / `-D`).
- **`mergecap`** — Interleave captures from multiple network sensors into one strict chronological timeline (`-w`, plus `-a` append mode).
- **Ring Buffers (`tshark` / `dumpcap`)** — Cap disk usage on 24/7 SOC sensors using circular rotating capture files (`-b filesize`, `-b duration`, `-b files`).

## Files Included
- `generate_lab_pcaps.py` — Pure-Python (stdlib only) generator creating `sensor_east.pcap` (1,400 packets, 15 min, 90s C2 burst + 180 SPAN duplicates) and `sensor_west.pcap` (420 packets, overlapping internal SMB/SSH lateral movement).
- `sensor_east.pcap` & `sensor_west.pcap` — Ready-to-analyze synthetic enterprise sensor captures.
- `commands.sh` — Exact commands demonstrated in Lesson 10.
- `large_pcap_cheatsheet.md` — Quick-reference command cheat sheet.
- `practice_lab.md` — Step-by-step hands-on SOC practice lab with verification answers.

---
*Emmanuel Corels Academy — https://www.emmanuelcorels.com*
