# Lesson 12: Spotting Network Discovery: ARP Sweeps, ICMP Ping Sweeps & Local Subnet Mapping

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** Stage 3 · Reconnaissance, Scanning & Enumeration Detection  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## What You Will Practice
In this hands-on lab, you analyze `lesson12_network_discovery.pcap` (130 packets, 9,869 bytes, 26.9 seconds) to detect:
1. **Fast Layer 2 ARP Sweep** from rogue host `192.168.50.99` (`02:de:ad:be:ef:99`) — 45 sequential `arp.opcode == 1` probes spaced 0.03s (30 ms) apart across `192.168.50.1`–`.45`, with 8 live hosts replying (`arp.opcode == 2`) and 37 unanswered.
2. **Layer 3 ICMP Ping Sweep** across a routed server subnet (`10.20.30.1`–`.30`) — 30 uniform 74-byte `icmp.type == 8` probes spaced 0.05s (50 ms) apart from `192.168.50.99`, compared against 3 normal 98-byte diagnostic pings from `192.168.50.20`. Six live servers reply (`icmp.type == 0`), and gateway `192.168.50.1` returns 4 Host Unreachable errors (`icmp.type == 3`, `icmp.code == 1`).
3. **Low-and-Slow Stealth ARP Probing** from `192.168.50.88` (`02:ca:fe:ba:be:88`) — 6 sequential probes (`192.168.50.50`–`.55`) spaced exactly 3.0s apart with 0 replies.
4. **Benign Broadcast & Multicast Discovery Noise** — mDNS (UDP 5353), LLMNR (UDP 5355), and NBNS (UDP 137) separated from real reconnaissance.

## Files Included
- `lesson12_network_discovery.pcap` — Deterministic RFC 1918 / RFC 5737 synthetic lab capture (130 packets).
- `generate_lab_pcap.py` — Reproducible Scapy script used to generate the lab PCAP.
- `commands.sh` — All exact `capinfos` and `tshark` commands demonstrated in Lesson 12.
- `wireshark_display_filters.txt` — Copy-paste Wireshark display filters for network discovery hunting.
- `ground_truth_outputs.txt` — Verified literal terminal outputs for self-checking your lab work.
