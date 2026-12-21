#!/usr/bin/env bash
# Stage 5 · Lesson 26 — Uncovering ICMP Tunneling, Ping-Data Payloads & Non-Standard Protocol Abuse
# Emmanuel Corels Academy (Instructor: Emmanuel Corels)
set -euo pipefail

PCAP="lesson26_icmp_tunnel_abuse.pcapng"

# 1. Capture triage
capinfos -c -s -u -a -e "$PCAP"

# 2. ICMP Type/Code & payload length profiling
tshark -r "$PCAP" -Y 'icmp' -T fields -e ip.src -e ip.dst -e icmp.type -e icmp.code -e data.len 2>/dev/null | sort | uniq -c | sort -rn

# 3. Non-standard protocol-port mismatch (cleartext HTTP masquerading on TCP 443)
tshark -r "$PCAP" -Y 'tcp.port == 443 && http' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e _ws.col.protocol -e _ws.col.info 2>/dev/null

# 4. Automated ICMP Echo pair asymmetry & Shannon entropy hunter
python3 icmp_tunnel_hunter.py "$PCAP"

# 5. Extract & Base64-decode Type 8 Echo Request exfiltration chunks (12 chunks, 1,616 bytes)
tshark -r "$PCAP" -Y 'icmp.type == 8 && ip.dst == 198.51.100.77' -T fields -e icmp.seq -e data.data 2>/dev/null | python3 -c "import sys,base64; [print(f'SEQ {int(s):02d} [EXFIL] -> {base64.b64decode(bytes.fromhex(h)).decode()}') for s,h in (l.split() for l in sys.stdin if l.strip())]"

# 6. Extract & Base64-decode Type 0 Echo Reply C2 tasks (12 tasks, 1,077 bytes)
tshark -r "$PCAP" -Y 'icmp.type == 0 && ip.src == 198.51.100.77' -T fields -e icmp.seq -e data.data 2>/dev/null | python3 -c "import sys,base64; [print(f'SEQ {int(s):02d} [C2]    -> {base64.b64decode(bytes.fromhex(h)).decode()}') for s,h in (l.split() for l in sys.stdin if l.strip())]"
