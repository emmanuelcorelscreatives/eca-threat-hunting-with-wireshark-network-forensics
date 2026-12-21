#!/usr/bin/env bash
# Lesson 4: Capture Filters (BPF) vs. Display Filters — Lab Commands
# Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark

# 1. Inspect total packet count in the lab PCAP (146 packets)
capinfos -c lesson04_filters_lab.pcap

# 2. Apply a BPF filter with tcpdump to inspect port 8080 traffic (first 6 packets)
tcpdump -nn -r lesson04_filters_lab.pcap 'port 8080' -c 6

# 3. Common beginner trap: Display Filter syntax in tcpdump fails with a syntax error
# tcpdump -r lesson04_filters_lab.pcap 'tcp.port == 8080'

# 4. Permanently trim noise into a new subset PCAP using a BPF filter (146 -> 54 packets)
tcpdump -r lesson04_filters_lab.pcap -w filtered_no_noise.pcap 'not port 22 and not arp and not icmp'
capinfos -c filtered_no_noise.pcap

# 5. Non-destructive Display Filter hunting with tshark -Y
tshark -r lesson04_filters_lab.pcap -Y 'http.request'
tshark -r lesson04_filters_lab.pcap -Y 'dns.qry.name contains "telemetry"'
tshark -r lesson04_filters_lab.pcap -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0'
tshark -r lesson04_filters_lab.pcap -Y '!(arp || icmp || tcp.port == 22)' | wc -l

# 6. Open the lab capture in Wireshark GUI (use Ctrl+/ to focus the Display Filter bar)
# wireshark lesson04_filters_lab.pcap &
