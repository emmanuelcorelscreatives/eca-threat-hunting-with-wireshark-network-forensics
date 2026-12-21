#!/usr/bin/env bash
# Emmanuel Corels Academy — Wireshark Threat Hunting Course
# Stage 7 · Lesson 37: Exfiltration Over DNS, ICMP & Cloud Storage APIs

# 0. Verify PCAP integrity (0 malformed frames, 610 total packets)
tshark -r lesson37_covert_exfil.pcapng -Y '_ws.malformed' | wc -l
tshark -r lesson37_covert_exfil.pcapng | wc -l

# 1A. Hunt DNS Subdomain Tunneling (UDP 53 outbound queries)
tshark -r lesson37_covert_exfil.pcapng -Y 'dns.flags.response == 0' -T fields -e frame.number -e ip.src -e dns.qry.name

# 1B. Extract & Decode Ordered Hex DNS Tunnel Payload (86 bytes)
tshark -r lesson37_covert_exfil.pcapng -Y 'dns.flags.response == 0 && dns.qry.name contains "cdn-telemetry-sync.net"' -T fields -e dns.qry.name \
  | sort -t. -k1,1n \
  | awk -F. '{printf "%s", $2}' \
  | python3 -c 'import sys; print(bytes.fromhex(sys.stdin.read().strip()).decode())'

# 2A. Hunt ICMP Echo Request vs Reply Payload Size Asymmetry
tshark -r lesson37_covert_exfil.pcapng -Y 'icmp.type == 8 || icmp.type == 0' -T fields -e frame.number -e ip.src -e ip.dst -e icmp.type -e icmp.seq -e data.len

# 2B. Filter Oversized ICMP Type 8 Requests (> 100 bytes) & Reconstruct Staged Secret (1,152 bytes)
tshark -r lesson37_covert_exfil.pcapng -Y 'icmp.type == 8 && data.len > 100' -T fields -e icmp.seq -e data.data \
  | sort -n \
  | python3 -c 'import sys; [print(bytes.fromhex(l.split()[1]).decode().strip()) for l in sys.stdin]'

# 3A. Extract TLS ClientHello Server Name Indication (SNI)
tshark -r lesson37_covert_exfil.pcapng -Y 'tls.handshake.extensions_server_name' -T fields -e tcp.stream -e ip.src -e ip.dst -e tcp.dstport -e tls.handshake.extensions_server_name

# 3B. Inspect TCP Conversation Outbound vs Inbound Asymmetry
tshark -r lesson37_covert_exfil.pcapng -q -z conv,tcp

# 3C. Run Automated Multi-Channel Covert Exfiltration Hunter
python3 covert_exfil_hunter.py lesson37_covert_exfil.pcapng
