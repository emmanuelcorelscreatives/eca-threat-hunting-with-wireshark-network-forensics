#!/usr/bin/env bash
# Stage 8 · Lesson 43: Case Study 3 — Ransomware Precursor Hunt
# Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark Mastery
set -euo pipefail
export TZ=UTC

PCAP="lesson43_ransomware_precursor.pcapng"

# Lab 1: Evidence integrity, baseline stats, zero-malformed check & IP conversations
sha256sum "$PCAP" && capinfos -c -s -u -a -e "$PCAP"
tshark -r "$PCAP" -Y '_ws.malformed' | wc -l && tshark -r "$PCAP" -q -z conv,ip

# Lab 1: Internal DNS discovery & AD (LDAP 389 / Kerberos 88) + SMB 445 sweep
tshark -r "$PCAP" -t ud -Y 'dns.flags.response == 0' -T fields -e frame.number -e frame.time -e ip.src -e dns.qry.name
tshark -r "$PCAP" -t ud -Y '(tcp.port == 88 || tcp.port == 389 || tcp.port == 445) && (tcp.flags.syn == 1 || tcp.flags.reset == 1)' -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e tcp.flags.str

# Lab 2: SMB2 Lateral Movement & ADMIN$ / Finance_Vault share access
tshark -r "$PCAP" -t ud -Y 'smb2.cmd == 0 || smb2.cmd == 3 || smb2.cmd == 5' -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e smb2.cmd -e smb2.tree -e smb2.filename
tshark -r "$PCAP" -Y 'ip.src == 10.40.10.22 && (smb2.cmd == 3 || smb2.cmd == 5)' -T fields -e frame.number -e ip.dst -e smb2.tree -e smb2.filename

# Lab 3: Outbound HTTP staging upload, Stream 9 headers/receipt, carving & Python detector
tshark -r "$PCAP" -t ud -Y 'http.request || http.response' -T fields -e frame.number -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri -e http.response.code -e http.content_length
tshark -r "$PCAP" -q -z follow,tcp,ascii,9 | grep -E 'POST|Host:|X-|Content-|HTTP/1.1 200|status'
rm -rf carved_exfil && mkdir -p carved_exfil && tshark -r "$PCAP" -q --export-objects http,carved_exfil && sha256sum carved_exfil/finance_q4_archive.tar.gz && tar -tzvf carved_exfil/finance_q4_archive.tar.gz && tar -xOzf carved_exfil/finance_q4_archive.tar.gz exfil_manifest.txt
python3 hunt_ransomware_precursors.py "$PCAP" cs3_ransomware_precursor_report.json
