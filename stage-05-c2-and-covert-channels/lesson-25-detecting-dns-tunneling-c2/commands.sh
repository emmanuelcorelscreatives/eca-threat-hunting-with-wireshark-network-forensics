#!/usr/bin/env bash
# Stage 5 · Lesson 25 — Detecting DNS Tunneling & DNS C2 (Emmanuel Corels Academy)
set -euo pipefail
PCAP="lesson25_dns_tunneling_c2.pcapng"

# Lab 1: Capture triage, DNS record-type distribution & host-domain spikes
capinfos -c -s -u -a -e "$PCAP"

tshark -r "$PCAP" -Y 'dns.flags.response == 0' -T fields -e dns.qry.type | sort | uniq -c | sort -rn

tshark -r "$PCAP" -Y 'dns.flags.response == 0' -T fields -e ip.src -e dns.qry.name \
  | awk -F'\t' '{n=split($2,a,"."); print $1"\t"a[n-1]"."a[n]}' \
  | sort | uniq -c | sort -rn

# Lab 2: 4-signal automated DNS tunneling & entropy scoring
python3 dns_tunnel_hunter.py "$PCAP"

# Lab 3: Packet inspection & bidirectional payload reconstruction
tshark -r "$PCAP" -Y 'dns.qry.name contains "sync-telemetry-cdn.xyz" && dns.flags.response == 0' \
  -T fields -e frame.number -e ip.src -e dns.qry.type -e dns.qry.name | head -n 10

tshark -r "$PCAP" -Y 'dns.qry.name contains "sync-telemetry-cdn.xyz" && dns.flags.response == 1 && dns.txt' \
  -T fields -e frame.number -e dns.qry.name -e dns.txt | head -n 8

# Decode 32 outbound hex-encoded exfiltration chunks (512 bytes)
tshark -r "$PCAP" -Y 'dns.qry.name contains "sync-telemetry-cdn.xyz" && dns.flags.response == 0 && dns.qry.type == 16' \
  -T fields -e dns.qry.name \
  | python3 -c 'import sys; chunks=[bytes.fromhex(l.strip().split(".")[0]) for l in sys.stdin if l.strip()]; print(b"".join(chunks).decode("ascii"))'

# Decode 6 inbound Base64-encoded C2 TXT tasking commands
tshark -r "$PCAP" -Y 'dns.qry.name contains "sync-telemetry-cdn.xyz" && dns.flags.response == 1 && dns.txt' \
  -T fields -e dns.txt \
  | python3 -c 'import sys,base64; [print(base64.b64decode(l.strip()).decode("ascii")) for l in sys.stdin if len(l.strip()) > 80]'
