#!/usr/bin/env bash
# Stage 6, Lesson 32: Kerberos Forensics - Exact TShark & Python Commands
# Emmanuel Corels Academy (www.emmanuelcorels.com)
set -euo pipefail
PCAP="lesson32_kerberos_forensics.pcapng"

# 0. Verify capture integrity (0 malformed Kerberos v5 frames)
ls -lh "$PCAP"
tshark -r "$PCAP" -Y '_ws.malformed' | wc -l

# 1. Full Kerberos v5 traffic overview
tshark -r "$PCAP" -Y 'kerberos' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e kerberos.msg_type -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype

# 2. Lab 1a: Separate healthy AS-REQ (padata_type 2) from AS-REP Roasting probes
tshark -r "$PCAP" -Y 'kerberos.msg_type == 10' -T fields -e frame.number -e ip.src -e kerberos.CNameString -e kerberos.padata_type -e kerberos.ENCTYPE

# 3. Lab 1b: Inspect KDC responses (AS-REP msg_type 11 vs. PREAUTH_REQUIRED error_code 25)
tshark -r "$PCAP" -Y 'kerberos.msg_type == 11 || kerberos.error_code == 25' -T fields -e frame.number -e ip.dst -e kerberos.msg_type -e kerberos.CNameString -e kerberos.etype -e kerberos.error_code

# 4. Lab 1c: Isolate exact AS-REP Roasted accounts (msg_type 11 + RC4 etype 23)
tshark -r "$PCAP" -Y 'kerberos.msg_type == 11 && kerberos.etype == 23' -T fields -e frame.number -e frame.time_relative -e ip.dst -e kerberos.CNameString -e kerberos.etype

# 5. Lab 2a: Detect Kerberoasting RC4 downgrade burst (TGS-REP msg_type 13 + RC4 etype 23)
tshark -r "$PCAP" -Y 'kerberos.msg_type == 13 && kerberos.etype == 23' -T fields -e frame.number -e frame.time_relative -e ip.dst -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype

# 6. Lab 2b: Detect Golden Ticket / Forged TGT lifetime (2036) & RC4 TGT anomaly
tshark -r "$PCAP" -Y 'kerberos.msg_type == 12' -T fields -e frame.number -e frame.time_relative -e ip.src -e kerberos.SNameString -e kerberos.etype -e kerberos.till

# 7. Lab 2c: Verify zero preceding AS-REQ/AS-REP frames for Administrator
tshark -r "$PCAP" -Y '(kerberos.msg_type == 10 || kerberos.msg_type == 11) && kerberos.CNameString == "Administrator"' | wc -l

# 8. Lab 3: Run automated Python Kerberos v5 Threat Hunter
python3 kerberos_hunter.py "$PCAP"
