#!/usr/bin/env bash
# Lesson 6 — Core Protocols Every Analyst Must Know Cold
# Exact tshark commands demonstrated by Emmanuel Corels

PCAP="lesson06_core_protocols_lab.pcap"

echo "=== 1. Protocol Hierarchy Statistics ==="
tshark -r "$PCAP" -q -z io,phs

echo "=== 2. DHCP Hostname-to-IP Attribution ==="
tshark -r "$PCAP" -Y dhcp -T fields -e dhcp.option.hostname -e dhcp.ip.your

echo "=== 3. DNS Queries & Response Codes (Spot Exfil & NXDOMAIN) ==="
tshark -r "$PCAP" -Y dns -T fields -e dns.qry.name -e dns.flags.rcode

echo "=== 4. Oversized ICMP Echo Requests (Tunneling Hunt) ==="
tshark -r "$PCAP" -Y 'icmp.type == 8 && data.len > 64'

echo "=== 5. Covert High-Port UDP 5555 C2 Traffic ==="
tshark -r "$PCAP" -Y 'udp.port == 5555'
