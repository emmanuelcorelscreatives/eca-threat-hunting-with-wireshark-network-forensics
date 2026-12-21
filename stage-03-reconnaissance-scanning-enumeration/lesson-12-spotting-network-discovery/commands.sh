#!/usr/bin/env bash
# Lesson 12: Spotting Network Discovery — Exact Lab Commands
# Emmanuel Corels Academy | Instructor: Emmanuel Corels

# 1. Inspect lab file & baseline metadata
ls -lh
capinfos -c -s -u lesson12_network_discovery.pcap

# 2. Layer 2 ARP Sweep Hunting
tshark -r lesson12_network_discovery.pcap -Y "arp.opcode == 1" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort | uniq -c | sort -rn
tshark -r lesson12_network_discovery.pcap -Y "arp.opcode == 1 && arp.src.proto_ipv4 == 192.168.50.99" -T fields -e frame.number -e frame.time_relative -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 | head -n 10
tshark -r lesson12_network_discovery.pcap -Y "arp.opcode == 2 && arp.dst.proto_ipv4 == 192.168.50.99" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | sort -u

# 3. Layer 3 ICMP Ping Sweep Hunting
tshark -r lesson12_network_discovery.pcap -Y "icmp.type == 8 && icmp.type != 3" -T fields -e ip.src -e frame.len | sort | uniq -c | sort -rn
tshark -r lesson12_network_discovery.pcap -Y "icmp.type == 8 && icmp.type != 3 && ip.src == 192.168.50.99" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e frame.len | head -n 10
tshark -r lesson12_network_discovery.pcap -Y "(icmp.type == 0 || icmp.type == 3) && ip.dst == 192.168.50.99" -T fields -E occurrence=f -e frame.time_relative -e ip.src -e icmp.type -e icmp.code

# 4. Low-and-Slow Probing, Broadcast Noise & Protocol Hierarchy
tshark -r lesson12_network_discovery.pcap -Y "arp.opcode == 1 && arp.src.proto_ipv4 == 192.168.50.88" -T fields -e frame.number -e frame.time_relative -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4
tshark -r lesson12_network_discovery.pcap -Y "arp.opcode == 2 && arp.dst.proto_ipv4 == 192.168.50.88" | wc -l
tshark -r lesson12_network_discovery.pcap -Y "mdns || llmnr || nbns" -T fields -e ip.src -e ip.dst -e udp.dstport -e _ws.col.protocol | sort | uniq -c | sort -rn
tshark -r lesson12_network_discovery.pcap -q -z io,phs
