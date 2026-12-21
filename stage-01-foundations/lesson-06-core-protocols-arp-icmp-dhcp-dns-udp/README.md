# Lesson 6 — Core Protocols Every Analyst Must Know Cold: ARP, ICMP, DHCP, DNS & UDP

**Course:** Threat Hunting & Network Forensics with Wireshark
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy
**Stage:** Stage 1 · Beginner Foundations (Final Lesson of Stage 1)

## What You Will Master
- The **Office Building 5-Protocol Mental Model** for DHCP, ARP, DNS, ICMP, and UDP.
- Normal enterprise baselines vs. real-world **SOC threat-hunting red flags** for each protocol:
  - **DHCP (DORA):** Tying dynamic IP addresses (`10.10.1.45`) to workstation hostnames (`FIN-LAPTOP-09`) via Option 12, and spotting Rogue DHCP servers.
  - **ARP:** Normal Who-has / Is-at MAC resolution vs. spoofed duplicate ARP replies and gratuitous ARP floods (Man-in-the-Middle).
  - **DNS:** Normal A/AAAA lookups vs. long hex-encoded exfiltration subdomains (`414343545f504159524f4c4c.exfil-sync.example`) and `NXDOMAIN` (`rcode == 3`) DGA bursts.
  - **ICMP:** Normal 32-byte Echo Request/Reply pings vs. oversized covert ICMP tunnels (`data.len > 64`) carrying commands like `EXFIL_CMD:DUMP_SAM`.
  - **UDP:** Connectionless speed (DNS, DHCP, NTP) vs. unexpected high-port UDP C2 heartbeats (`udp.port == 5555`).

## Files Included
- `lesson06_core_protocols_lab.pcap` — 36-packet synthetic enterprise PCAP containing both clean baseline traffic and 4 distinct attacker behaviors.
- `generate_lab_pcap.py` — Pure-Python script (zero third-party dependencies) that regenerates the lab PCAP from scratch.
- `core_protocols_threat_hunting_cheatsheet.md` — Normal baseline vs. red flags, Wireshark filters, and `tshark` one-liners for all 5 protocols.
- `commands.sh` — Exact terminal commands demonstrated in Lesson 6.
- `practice_lab.md` — Hands-on SOC triage exercises with answer key.
