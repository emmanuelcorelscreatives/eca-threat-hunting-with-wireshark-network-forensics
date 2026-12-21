# Lesson 11 — Command-Line Threat Hunting with tshark: Field Extraction, Aggregations & Fast IOC Sweeps

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** Stage 2 — Building Your Threat Hunting Workbench (Stage 2 Finale)  
**Instructor:** Emmanuel Corels | Emmanuel Corels Academy  

## What You Will Practice
Turn `tshark` into a high-speed command-line threat hunting engine for large incident captures and automated IOC sweeps:
1. Inspect capture metadata first with `capinfos` (`215` packets, `21 kB`, `27.8 s`).
2. Extract structured DNS, HTTP, TLS SNI, and TCP SYN columns with `-Y` and `-T fields -e`.
3. Export spreadsheet- and SIEM-ready CSV files with `-E header=y -E separator=,`.
4. Rank high-frequency C2 beacons and anomalous User-Agents with `sort | uniq -c | sort -rn`.
5. Run an automated multi-protocol Fast IOC Sweep against `ioc_watchlist.txt` using `grep -F -f`.

## Included Files
- `lesson11_tshark_ioc_hunt.pcap` — Synthetic enterprise incident PCAP (215 packets, 100% lab-safe RFC 5737 / `.example` indicators)
- `ioc_watchlist.txt` — 7-entry threat intelligence watchlist (5 active hits, 2 non-matching controls)
- `generate_lab_pcap.py` — Pure Python script to regenerate the lab PCAP from scratch
- `commands.sh` — Ready-to-run shell script containing every command demonstrated in Lesson 11
- `tshark_hunting_cheatsheet.md` — Printable quick reference for `tshark` field extraction & IOC sweeps
- `practice_lab.md` — Guided hands-on SOC hunting exercises with verified answer key

---
*Emmanuel Corels Academy — https://www.emmanuelcorels.com*
