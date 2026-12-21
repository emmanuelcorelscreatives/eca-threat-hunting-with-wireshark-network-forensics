#!/usr/bin/env bash
# Lesson 23: Identifying Beaconing Behavior - Exact Commands
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
set +H

PCAP="lesson23_c2_beaconing_hunt.pcapng"

# Lab 1: Profile capture & extract outbound TCP SYN inter-arrival deltas
capinfos -c -s -u "$PCAP"

tshark -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn

tshark -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 198.51.100.77' -T fields -E header=y -e frame.number -e frame.time_relative -e frame.time_delta_displayed | head -n 9

tshark -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 203.0.113.88' -T fields -E header=y -e frame.number -e frame.time_relative -e frame.time_delta_displayed | head -n 9

tshark -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 172.217.14.206' -T fields -E header=y -e frame.number -e frame.time_relative -e frame.time_delta_displayed | head -n 9

# Lab 2: Statistical beacon scoring (Mean, Jitter %, Interval CV, Payload CV, 0-100 Score)
python3 beacon_hunter.py "$PCAP"

# Lab 3: CLI I/O Graph (30-second buckets) & beacon-only payload inspection
tshark -r "$PCAP" -q -z io,stat,30,"ip.dst == 198.51.100.77","ip.dst == 203.0.113.88","ip.dst == 172.217.14.206"

tshark -r "$PCAP" -Y '(ip.dst == 198.51.100.77 || ip.dst == 203.0.113.88) && tcp.len > 0' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.dst -e tcp.dstport -e tcp.len | head -n 13
