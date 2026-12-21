# Lesson 13: Detecting Port Scans: TCP SYN, Connect, FIN/Xmas, NULL & UDP Scan Signatures

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** Stage 3 · Reconnaissance, Scanning & Enumeration Detection  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## What You Will Practice
In this hands-on lab, you analyze `lesson13_port_scans.pcap` (164 packets, 11 kB, 15.383 seconds) to detect all five classic port scanning techniques and contrast them against normal baseline traffic:
1. **Normal Baseline Traffic** from workstation `192.168.50.15` to server `192.168.50.10` — complete HTTP (port 80: 8 frames, 622 bytes, 0.1040s) and HTTPS (port 443: 8 frames, 674 bytes, 0.1160s) conversations plus normal DNS (UDP 53).
2. **TCP SYN ("Half-Open") Scan (`-sS`)** from `192.168.50.99` to `192.168.50.10` — 25 SYN probes (`0x002`), 4 open ports (22, 80, 443, 3306) replying `SYN-ACK` (`0x012`) and torn down by scanner bare `RST` (`0x004`), and 21 closed ports replying `RST-ACK` (`0x014`).
3. **TCP Connect ("Full Handshake") Scan (`-sT`)** from `192.168.50.101` to `192.168.50.20` — 15 SYN probes, 4 open ports (21, 22, 80, 8080) completing `SYN -> SYN-ACK -> ACK -> RST-ACK` with `tcp.len == 0` (identical 4-frame, 216-byte, 0.0060s conversations), and 11 closed ports replying `RST-ACK`.
4. **RFC 793 Stealth Flag Scans** from `192.168.50.99` to `192.168.50.10` — 8 FIN (`0x001`), 8 Xmas (`0x029`, FIN+PSH+URG), and 8 NULL (`0x000`) probes; 12 closed ports reply `RST-ACK` (`0x014`) while open ports (22, 80, 443, 3306) stay silent.
5. **UDP Port Scan (`-sU`)** from `192.168.50.99` to `192.168.50.10` — 10 empty 8-byte UDP probes across ports 53, 67, 69, 123, 161, 162, 500, 514, 1900, 5353; 7 closed ports return **ICMP Type 3 Code 3 (Port Unreachable)**, port 53 replies with a 20-byte DNS response, and ports 123 & 161 remain silent (open|filtered).

## Files Included
- `lesson13_port_scans.pcap` — Deterministic RFC 1918 synthetic lab capture (164 packets).
- `generate_lab_pcap.py` — Reproducible Scapy script used to generate the lab PCAP.
- `commands.sh` — All exact `capinfos` and `tshark` commands demonstrated in Lesson 13.
- `wireshark_display_filters.txt` — Copy-paste Wireshark display filters for port scan hunting.
- `ground_truth_outputs.txt` — Verified literal terminal outputs for self-checking your lab work.
