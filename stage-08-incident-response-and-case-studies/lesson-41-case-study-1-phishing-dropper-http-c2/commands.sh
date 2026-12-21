#!/usr/bin/env bash
# Lesson 41 — Case Study 1: Phishing Link to Malware Dropper & HTTP C2 Takeover
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark Mastery
set -euo pipefail
export TZ=UTC

# Lab 1: Evidence Integrity, Capinfos & Malformed Frame Check
sha256sum lesson41_phishing_http_c2.pcapng
TZ=UTC capinfos -c -s -u -a -e lesson41_phishing_http_c2.pcapng
tshark -r lesson41_phishing_http_c2.pcapng -Y '_ws.malformed' | wc -l

# Lab 1: DNS Trail & HTTP 302 Redirect / Referer / User-Agent Pivot
tshark -r lesson41_phishing_http_c2.pcapng -t ud -Y 'dns' -T fields -e frame.number -e frame.time -e ip.src -e dns.qry.name -e dns.a
tshark -r lesson41_phishing_http_c2.pcapng -t ud -Y 'http' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri -e http.response.code -e http.location -e http.referer -e http.user_agent

# Lab 2: Carve HTTP Dropper Payload & Deobfuscate Base64 C2 Config
rm -rf carved_dropper
tshark -q -r lesson41_phishing_http_c2.pcapng --export-objects http,carved_dropper/
ls -lh carved_dropper/
sha256sum carved_dropper/benefits_update_2026.ps1
cat carved_dropper/benefits_update_2026.ps1
grep 'EncodedConfig =' carved_dropper/benefits_update_2026.ps1 | cut -d'"' -f2 | base64 -d && echo ""

# Lab 3: Reconstruct Full HTTP C2 Takeover Transcript & Beacon Timing
python3 decode_http_c2.py lesson41_phishing_http_c2.pcapng
head -n 26 cs1_iocs_and_transcript.json
