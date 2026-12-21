#!/usr/bin/env bash
# Stage 6, Lesson 30: Hunting SMB Enumeration, Admin Shares (ADMIN$, C$, IPC$) & PsExec Execution
# Instructor: Emmanuel Corels | Emmanuel Corels Academy
set -euo pipefail

PCAP="lesson30_smb_psexec.pcapng"

echo "=== Lab 1.1: Baseline Triage (capinfos) ==="
capinfos -c -s -u -a -e "$PCAP"

echo "=== Lab 1.2: Protocol Hierarchy ==="
tshark -r "$PCAP" -q -z io,phs

echo "=== Lab 1.3: SMB2 Tree Connects (Benign SharedDocs vs Admin Shares) ==="
tshark -r "$PCAP" -Y 'smb2.cmd == 3 && smb2.flags.response == 0' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e smb2.tree

echo "=== Lab 1.4: SMB2 Recon Named Pipes (srvsvc, samr, lsarpc) & C$ SAM Probe ==="
tshark -r "$PCAP" -Y 'smb2.cmd == 5 && smb2.flags.response == 0 && frame.number <= 50' -T fields -e frame.number -e ip.src -e smb2.tree -e smb2.filename -e smb2.create.disposition

echo "=== Lab 2.1: PSEXESVC.exe Drop, Write & Anti-Forensic Delete on ADMIN$ ==="
tshark -r "$PCAP" -Y 'smb2.flags.response == 0 && (frame.number == 52 || frame.number == 54 || frame.number == 88 || frame.number == 90)' -T fields -e frame.number -e frame.time_relative -e ip.src -e smb2.tree -e _ws.col.info

echo "=== Lab 2.2: svcctl Pipe & DCE-RPC CreateServiceW (12) / StartServiceW (19) ==="
tshark -r "$PCAP" -Y 'smb2.flags.response == 0 && (smb2.filename == "svcctl" || dcerpc.opnum || (dcerpc.pkt_type == 11 && frame.number >= 58))' -T fields -e frame.number -e frame.time_relative -e ip.src -e dcerpc.opnum -e _ws.col.info

echo "=== Lab 2.3: PSEXESVC Interactive stdin/stdout/stderr Named Pipes ==="
tshark -r "$PCAP" -Y 'smb2.cmd == 5 && smb2.flags.response == 0 && smb2.filename contains "PSEXESVC-"' -T fields -e frame.number -e frame.time_relative -e ip.src -e smb2.tree -e smb2.filename

echo "=== Lab 2.4: Decode Interactive Attacker Commands & SYSTEM Output ==="
tshark -r "$PCAP" -o data.show_as_text:TRUE -Y 'frame.number == 74 || frame.number == 77 || frame.number == 78 || frame.number == 81' -T fields -e frame.number -e ip.src -e ip.dst -e data.text

echo "=== Lab 3.1: SMB2 Signing Posture Audit ==="
tshark -r "$PCAP" -Y 'smb2.cmd == 0' -T fields -e frame.number -e ip.src -e ip.dst -e smb2.sec_mode.sign_enabled -e smb2.sec_mode.sign_required

echo "=== Lab 3.2: Automated Python SMB/PsExec Lateral-Movement Hunter ==="
python3 smb_psexec_hunter.py "$PCAP"
