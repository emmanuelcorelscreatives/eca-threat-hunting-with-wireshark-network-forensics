#!/usr/bin/env bash
# Lesson 13: Detecting Port Scans — Verified Commands
# Instructor: Emmanuel Corels | Emmanuel Corels Academy
set -e
PCAP="lesson13_port_scans.pcap"

# 1. Capture summary
capinfos -c -s -u "$PCAP"

# 2. SYN fan-out triage (rank top SYN-only senders)
tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src -e ip.dst | sort | uniq -c | sort -rn

# 3. SYN scan open ports (SYN-ACK responses to 192.168.50.99)
tshark -r "$PCAP" -Y "tcp.flags == 0x012 && ip.dst == 192.168.50.99" -T fields -e frame.number -e ip.src -e tcp.srcport -e ip.dst

# 4. Half-open bare RST (0x0004) vs closed-port RST-ACK (0x0014)
tshark -r "$PCAP" -Y "tcp.flags.reset == 1 && (ip.src == 192.168.50.99 || ip.dst == 192.168.50.99)" -T fields -e ip.src -e ip.dst -e tcp.flags | sort | uniq -c | sort -rn

# 5. TCP Connect scan (-sT) zero-payload handshakes from 192.168.50.101
tshark -r "$PCAP" -Y "ip.addr == 192.168.50.101 && (tcp.flags == 0x012 || tcp.flags == 0x010 || tcp.flags == 0x014)" -T fields -e frame.number -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.flags -e tcp.len | head -n 16

# 6. Compare normal baseline vs Connect & SYN scan TCP conversations
tshark -r "$PCAP" -q -z conv,tcp | head -n 12

# 7. One-line stealth flag sweep: FIN (0x001), Xmas (0x029), NULL (0x000)
tshark -r "$PCAP" -Y "tcp.flags == 0x001 || tcp.flags == 0x029 || tcp.flags == 0x000" -T fields -e ip.src -e ip.dst -e tcp.flags | sort | uniq -c | sort -rn

# 8. Xmas scan (0x029) probe timeline
tshark -r "$PCAP" -Y "tcp.flags == 0x029" -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.dstport -e tcp.flags

# 9. Stealth flag scan closed-port RST-ACK replies
tshark -r "$PCAP" -Y "frame.time_relative >= 9.0 && tcp.flags == 0x014 && ip.src == 192.168.50.10 && ip.dst == 192.168.50.99" -T fields -e frame.number -e frame.time_relative -e tcp.srcport -e tcp.flags

# 10. UDP port scan probes (empty 8-byte UDP packets)
tshark -r "$PCAP" -Y 'udp && ip.src == 192.168.50.99 && !icmp' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e udp.dstport -e udp.length

# 11. ICMP Type 3 Code 3 (Port Unreachable) responses with embedded closed UDP port
tshark -r "$PCAP" -Y "icmp.type == 3 && icmp.code == 3" -T fields -E occurrence=f -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e icmp.type -e icmp.code -e udp.dstport

# 12. Direct UDP replies from open ports (DNS port 53)
tshark -r "$PCAP" -Y 'udp && ip.src == 192.168.50.10 && ip.dst == 192.168.50.99 && !icmp' -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.srcport -e udp.length
