# 5-Protocol SOC Threat-Hunting Cheat Sheet (ARP, DHCP, DNS, ICMP & UDP)

*Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark (Lesson 6)*

| Protocol | Office Analogy | Normal Baseline | SOC Threat-Hunting Red Flags | Key Wireshark Display Filter |
| :--- | :--- | :--- | :--- | :--- |
| **DHCP** | Front Desk issuing visitor badge | 4-step **DORA** (Discover, Offer, Request, Ack) from authorized server; Option 12 logs workstation hostname | **Rogue DHCP server** offering an attacker gateway/DNS; rapid DHCP starvation requests | `dhcp` or `dhcp.option.hostname` |
| **ARP** | Shouting down the hallway for a desk | Who-has broadcast -> single legitimate Is-at unicast reply | **ARP spoofing / MitM**: duplicate IP-to-MAC replies, unsolicited gratuitous ARP floods | `arp` or `arp.duplicate-address-detected` |
| **DNS** | Corporate phonebook | Short readable A/AAAA lookups returning `rcode == 0` | **DNS tunneling/exfil** (long hex/Base32 subdomains) & **DGA beacons** (`NXDOMAIN` spikes) | `dns` or `dns.flags.rcode == 3` |
| **ICMP** | Building intercom | Type 8 (Echo Request) / Type 0 (Reply) with small standard 32-56 byte payloads | **ICMP tunneling** (oversized/non-standard payloads) & rapid host-discovery ping sweeps | `icmp` or `icmp.type == 8 && data.len > 64` |
| **UDP** | Postcard in the mail slot | Connectionless DNS (53), DHCP (67/68), NTP (123), QUIC (443) | **Covert C2 / exfil** over unexpected high ports (e.g., UDP 5555) with raw `data` payloads | `udp` or `udp.port == 5555` |

## Essential `tshark` Triage One-Liners
```bash
# 1. Instant 10,000-foot Protocol Hierarchy Statistics
tshark -r lesson06_core_protocols_lab.pcap -q -z io,phs

# 2. Tie assigned IPs directly to workstation hostnames via DHCP
tshark -r lesson06_core_protocols_lab.pcap -Y dhcp -T fields -e dhcp.option.hostname -e dhcp.ip.your

# 3. Hunt DNS exfiltration subdomains and NXDOMAIN (rcode == 3) failures
tshark -r lesson06_core_protocols_lab.pcap -Y dns -T fields -e dns.qry.name -e dns.flags.rcode

# 4. Catch oversized ICMP Echo Requests carrying covert data
tshark -r lesson06_core_protocols_lab.pcap -Y 'icmp.type == 8 && data.len > 64'
```
