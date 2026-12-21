#!/usr/bin/env bash
# Lesson 5 — Reading TCP Like a Pro (Emmanuel Corels Academy)
# Exact tshark commands demonstrated in the terminal lab

PCAP="lesson05_tcp_anatomy_lab.pcap"

# 1. Map all TCP conversations (streams, frames, bytes, duration)
tshark -r "$PCAP" -q -z conv,tcp

# 2. Hunt abrupt TCP resets (closed ports, firewall rejects, IPS kills)
tshark -r "$PCAP" -Y 'tcp.flags.reset == 1'

# 3. Hunt packet loss: TCP retransmissions and duplicate ACKs
tshark -r "$PCAP" -Y 'tcp.analysis.retransmission || tcp.analysis.duplicate_ack'

# 4. Reassemble suspicious external Stream 3 in cleartext ASCII
tshark -r "$PCAP" -q -z follow,tcp,ascii,3
