#!/usr/bin/env bash
# Lesson 9: Rapid Triage with tshark Statistics (-q -z)
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark Mastery
set -euo pipefail

PCAP="${1:-lesson09_rapid_triage_lab.pcap}"

echo "=== [1/4] Protocol Hierarchy Statistics (io,phs) ==="
tshark -r "$PCAP" -q -z io,phs

echo ""
echo "=== [2/4] TCP Conversations (conv,tcp) — Top 15 ==="
tshark -r "$PCAP" -q -z conv,tcp | head -n 20

echo ""
echo "=== [3/4] IPv4 Endpoints (endpoints,ip) ==="
tshark -r "$PCAP" -q -z endpoints,ip

echo ""
echo "=== [4/4] 5-Second I/O Statistics Timeline (io,stat,5) ==="
tshark -r "$PCAP" -q -z io,stat,5
