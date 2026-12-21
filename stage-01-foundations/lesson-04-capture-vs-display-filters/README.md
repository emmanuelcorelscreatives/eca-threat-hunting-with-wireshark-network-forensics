# Lesson 4: Capture Filters (BPF) vs. Display Filters — Cutting Noise Before and After Capture

**Course:** Threat Hunting & Network Forensics with Wireshark  
**Stage:** Stage 1 · Beginner Foundations  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Overview
This lab pack accompanies **Lesson 4 (Course Lecture #5)** and provides a synthetic enterprise PCAP (`lesson04_filters_lab.pcap`, 146 packets) containing:
- Routine SSH admin traffic (TCP/22), ARP broadcasts, ICMP health pings, and normal internal DNS + HTTP GET browsing
- A suspicious DNS lookup for `update-cdn-telemetry.example` resolving to `198.51.100.77`
- Two suspicious C2 HTTP POST check-ins (`/api/v1/checkin` and `/api/v1/result`) on non-standard TCP port `8080`
- A rapid 10-port TCP SYN scan burst from `10.10.1.40` against internal server `10.10.20.50`

## Files Included
- `lesson04_filters_lab.pcap` — Ready-to-analyze synthetic enterprise lab capture (146 packets)
- `generate_lab_pcap.py` — Deterministic Scapy script used to build the lab PCAP
- `commands.sh` — Exact `capinfos`, `tcpdump`, and `tshark` commands demonstrated in Lesson 4
- `bpf_vs_display_filters_cheatsheet.md` — Side-by-side BPF vs. Wireshark Display Filter reference
- `practice_lab.md` — Guided hands-on exercises and answer key

> **Lab Safety Note:** Analyze only captures from systems and networks you own or are explicitly authorized to monitor. All IPs, domains, and payloads in this lab are synthetic.
