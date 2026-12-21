#!/usr/bin/env bash
# Stage 8 · Lesson 42 — Case Study 2: Web Shell Compromise, Internal Pivot & Credential Harvesting
# Instructor: Emmanuel Corels (Emmanuel Corels Academy)
set -euo pipefail
export TZ=UTC

PCAP="lesson42_webshell_pivot_creds.pcapng"

# Lab 1: Evidence Integrity, Conversations, HTTP Timeline & Web Shell Commands
sha256sum "$PCAP"
capinfos -c -s -u -a -e "$PCAP"
tshark -r "$PCAP" -q -z conv,ip
tshark -r "$PCAP" -t ud -Y 'http.request' -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e http.request.method -e http.request.uri
tshark -r "$PCAP" -Y 'http.request.uri contains health_check.php and http.request.method == POST' -T fields -e frame.number -e tcp.stream -e ip.src -e urlencoded-form.key -e urlencoded-form.value
tshark -r "$PCAP" -q -z follow,tcp,ascii,8

# Lab 2: East-West DMZ-to-Internal Port Probes & Basic Auth Credential Harvesting
tshark -r "$PCAP" -t ud -Y 'ip.addr == 172.16.50.10 and ip.addr == 10.50.20.25 and (tcp.flags.syn == 1 or tcp.flags.reset == 1)' -T fields -e frame.number -e frame.time -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.flags.str
tshark -r "$PCAP" -Y 'http.authorization' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e http.request.uri -e http.authorization
tshark -r "$PCAP" -Y 'http.authorization' -T fields -e http.authorization | awk '{print $2}' | base64 -d; echo ""
tshark -r "$PCAP" -q -z follow,tcp,ascii,13

# Lab 3: HTTP Object Carving, SHA-256 Exfiltration Proof & Automated Kill-Chain Reconstruction
mkdir -p carved_webshell
tshark -q -r "$PCAP" --export-objects http,carved_webshell/
ls -lh carved_webshell/
sha256sum carved_webshell/upload.php carved_webshell/export_creds carved_webshell/health_check.php*
python3 reconstruct_webshell_pivot.py "$PCAP"
