#!/usr/bin/env bash
# Lesson 29 — Detecting Internal MitM: ARP Spoofing, LLMNR/NBT-NS Poisoning & Rogue DHCP
# Emmanuel Corels Academy
set -euo pipefail
PCAP="lesson29_internal_mitm.pcapng"

# 1. Capture summary
capinfos -c -s -u -a -e "$PCAP"

# 2. Protocol hierarchy overview
tshark -r "$PCAP" -q -z io,phs

# 3. Vector 1A: Wireshark native ARP duplicate-address-detected alerts (16 frames)
tshark -r "$PCAP" -Y 'arp.duplicate-address-detected' -T fields -e frame.number -e frame.time_relative -e eth.src -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4

# 4. Vector 1B: Compare legitimate vs spoofed ARP replies (opcode 2)
tshark -r "$PCAP" -Y 'arp.opcode == 2' -T fields -e frame.number -e arp.src.hw_mac -e arp.src.proto_ipv4 -e arp.dst.hw_mac -e arp.dst.proto_ipv4

# 5. Vector 2A: LLMNR (UDP 5355) & NBT-NS (UDP 137) name poisoning
tshark -r "$PCAP" -Y 'llmnr || nbns' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e udp.dstport -e dns.qry.name -e dns.a -e nbns.name -e nbns.addr

# 6. Vector 2B: Follow-on SMB TCP/445 traps to poisoner 10.10.29.99
tshark -r "$PCAP" -Y 'tcp.port == 445 && ip.addr == 10.10.29.99' -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.flags.str -e _ws.col.Info

# 7. Vector 3: Rogue DHCP Server Offer/ACK race vs authorized server 10.10.29.1
tshark -r "$PCAP" -Y 'dhcp' -T fields -e frame.number -e frame.time_relative -e eth.src -e ip.src -e dhcp.option.dhcp -e dhcp.ip.your -e dhcp.option.router -e dhcp.option.domain_name_server -e dhcp.option.ip_address_lease_time

# 8. Automated 3-vector Internal MitM Hunter
python3 mitm_lan_hunter.py "$PCAP"
