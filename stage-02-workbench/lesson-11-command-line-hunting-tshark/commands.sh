#!/usr/bin/env bash
# Lesson 11: Command-Line Threat Hunting with tshark
# Threat Hunting & Network Forensics with Wireshark Mastery — Emmanuel Corels Academy
set -euo pipefail

PCAP="lesson11_tshark_ioc_hunt.pcap"
WATCHLIST="ioc_watchlist.txt"

echo "=== 1. File & Capture Metadata ==="
ls -lh "$PCAP" "$WATCHLIST"
capinfos -c -s -u "$PCAP"

echo ""
echo "=== 2. Raw DNS Query Field Extraction (first 12 lines) ==="
tshark -r "$PCAP" -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name 2>/dev/null | head -n 12

echo ""
echo "=== 3. DNS Frequency Stacking ==="
tshark -r "$PCAP" -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 4. Structured HTTP CSV Export (http_hunt.csv) ==="
tshark -r "$PCAP" -Y "http.request" -T fields -E header=y -E separator=, \
  -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport \
  -e http.host -e http.request.uri -e http.user_agent 2>/dev/null > http_hunt.csv
cat http_hunt.csv

echo ""
echo "=== 5. HTTP User-Agent Frequency Stacking ==="
tshark -r "$PCAP" -Y "http.request" -T fields -e ip.src -e http.user_agent 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 6. TLS ClientHello SNI Hunting (No Decryption Required) ==="
tshark -r "$PCAP" -Y "tls.handshake.type == 1" -T fields \
  -e ip.src -e ip.dst -e tls.handshake.extensions_server_name 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 7. Outbound TCP SYN Frequency Stacking ==="
tshark -r "$PCAP" -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields \
  -e ip.src -e ip.dst -e tcp.dstport 2>/dev/null | sort | uniq -c | sort -rn

echo ""
echo "=== 8. Threat-Intel Watchlist ==="
cat "$WATCHLIST"

echo ""
echo "=== 9. Automated Multi-Field Fast IOC Sweep ==="
tshark -r "$PCAP" -Y "dns.flags.response == 0 || http.request || tls.handshake.type == 1" -T fields \
  -e ip.src -e ip.dst -e dns.qry.name -e http.host -e tls.handshake.extensions_server_name 2>/dev/null \
  | grep -F -f "$WATCHLIST" | sort | uniq -c | sort -rn
