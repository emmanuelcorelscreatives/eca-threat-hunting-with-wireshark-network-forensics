#!/usr/bin/env bash
# Lesson 3 commands: Mastering the Wireshark Workspace
# Emmanuel Corels Academy - Threat Hunting and Network Forensics with Wireshark

# (Optional) regenerate the synthetic lab capture
python3 generate_lab_pcap.py

# Inspect the lab file
ls -l
capinfos lesson03_workspace_timeline.pcap

# Default Time column: seconds since the beginning of the capture
tshark -r lesson03_workspace_timeline.pcap

# Open the capture in the Wireshark GUI as an unprivileged analyst (never with sudo)
wireshark lesson03_workspace_timeline.pcap &

# UTC date and time of day: first ten packets
tshark -r lesson03_workspace_timeline.pcap -t ud -c 10

# Seconds since the previous displayed packet (delta time): reveals the 30-second beacon
tshark -r lesson03_workspace_timeline.pcap -t dd
