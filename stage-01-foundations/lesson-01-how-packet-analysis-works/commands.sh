#!/usr/bin/env bash
# Lesson 1 Commands — How Packet Analysis Works: OSI & TCP/IP Layers, Encapsulation & SOC Visibility
# Emmanuel Corels Academy

# 1. Generate the synthetic enterprise + suspicious beacon lab PCAP
python3 generate_lab_pcap.py

# 2. View high-level capture metadata
capinfos lesson01_encapsulation_soc.pcap

# 3. Open the PCAP in Wireshark GUI
wireshark lesson01_encapsulation_soc.pcap &

# 4. List all packets in one-line summary format with tshark
tshark -r lesson01_encapsulation_soc.pcap

# 5. Extract HTTP request metadata to spot anomalous beacons quickly
tshark -r lesson01_encapsulation_soc.pcap -Y "http.request" \
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport \
  -e http.request.method -e http.request.uri -e http.user_agent

# 6. Inspect full OSI/TCP-IP layer encapsulation for the suspicious HTTP POST (Frame 16)
tshark -r lesson01_encapsulation_soc.pcap -Y "frame.number == 16" -V
