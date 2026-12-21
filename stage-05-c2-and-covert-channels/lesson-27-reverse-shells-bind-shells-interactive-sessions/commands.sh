#!/usr/bin/env bash
# Emmanuel Corels Academy — Stage 5 · Lesson 27
# Reverse Shells, Bind Shells & Interactive Attacker Sessions Over Cleartext & TLS
set +H

PCAP="lesson27_shells_interactive.pcapng"

# Lab 1: Capture Triage, TCP Conversations & SYN Direction Sweep
capinfos -c -s -u -a -e "$PCAP"
tshark -r "$PCAP" -q -z conv,tcp
tshark -r "$PCAP" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -E header=y -e frame.number -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport

# Lab 2: Reconstructing Cleartext Reverse Shell (Stream 1) & Bind Shell (Stream 2)
tshark -r "$PCAP" -q -z follow,tcp,ascii,1
tshark -r "$PCAP" -q -z follow,tcp,ascii,2

# Lab 3: Hunting Encrypted TLS Reverse Shell (Stream 3) Without Decryption
tshark -r "$PCAP" -Y 'tls.handshake.type == 1' -T fields -E header=y -e frame.number -e tcp.stream -e ip.src -e ip.dst -e tcp.dstport -e tls.handshake.extensions_server_name
tshark -r "$PCAP" -Y 'tcp.stream == 3 && tls.record.content_type == 23' -T fields -E header=y -e frame.number -e frame.time_delta_displayed -e ip.src -e ip.dst -e tcp.len
python3 shell_session_hunter.py "$PCAP"
