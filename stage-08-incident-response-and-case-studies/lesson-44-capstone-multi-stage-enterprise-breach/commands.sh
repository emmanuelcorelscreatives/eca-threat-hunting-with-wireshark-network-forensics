#!/usr/bin/env bash
# Stage 8 · Lesson 44 (Capstone): Multi-Stage Enterprise Breach Investigation
# Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark Mastery
set +H
export TZ=UTC

PCAP="lesson44_capstone_enterprise_breach.pcapng"

# --- Lab 1: Evidence Integrity, Conversation Triage, Phishing Dropper & C2 Beacons ---
sha256sum "$PCAP"
capinfos -c -d -u -s -y "$PCAP"
tshark -r "$PCAP" -q -z conv,ip
tshark -r "$PCAP" -q -z io,phs
tshark -r "$PCAP" -Y 'dns.flags.response == 0' -T fields -e frame.number -e frame.time_relative -e ip.src -e dns.qry.name
tshark -r "$PCAP" -Y 'http.request' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.host -e http.request.uri -e http.user_agent
tshark -r "$PCAP" -q -z follow,tcp,ascii,1
tshark -r "$PCAP" -q -z follow,tcp,ascii,3

# --- Lab 2: AD Discovery, Closed-Port Sweep & SMB2 Lateral Movement ---
tshark -r "$PCAP" -Y 'tcp.port == 389 || tcp.port == 88 || (tcp.flags.reset == 1 && tcp.flags.ack == 1)' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e tcp.flags.str
tshark -r "$PCAP" -Y 'smb2' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e smb2.cmd -e smb2.tree -e smb2.filename
tshark -r "$PCAP" -Y '(smb2.cmd == 3 || smb2.cmd == 5) && smb2.flags.response == 0' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e smb2.cmd -e smb2.tree -e smb2.filename

# --- Lab 3: Exfiltration Carving, SHA-256 Proof & Automated Capstone IR Report ---
tshark -r "$PCAP" -Y 'http.request.method == "POST"' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e http.request.uri -e http.content_length
tshark -r "$PCAP" -q -z follow,tcp,ascii,11 | head -n 16
tshark -r "$PCAP" -q --export-objects http,carved_capstone
ls -la carved_capstone/
sha256sum carved_capstone/q4_invoice_loader.ps1 carved_capstone/exec_q4_bundle.tar.gz
tar -tzvf carved_capstone/exec_q4_bundle.tar.gz
python3 generate_capstone_ir_report.py "$PCAP"
cat capstone_ir_report.md
