#!/usr/bin/env bash
# Lesson 14: Service Fingerprinting, Banner Grabbing & Automated Vulnerability Scanner Noise
# Instructor: Emmanuel Corels | Emmanuel Corels Academy
set +H
PCAP="${1:-lesson14_service_fingerprinting.pcap}"

echo "=== 1. Capture Summary ==="
capinfos -c -u -e -y "$PCAP"

echo "=== 2. SSH Protocol Banners ==="
tshark -r "$PCAP" -Y 'ssh.protocol' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream -e ssh.protocol

echo "=== 3. Follow TCP Stream 2 (SSH-2.0-Nmap Banner Grab) ==="
tshark -r "$PCAP" -q -z follow,tcp,ascii,2

echo "=== 4. FTP Banners & Enumeration Probes ==="
tshark -r "$PCAP" -Y 'ftp.response.code || ftp.request.command' -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.stream -e ftp.request.command -e ftp.response.code -e ftp.response.arg

echo "=== 5. SMTP Banners & EHLO Probes ==="
tshark -r "$PCAP" -Y 'smtp' -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.stream -e smtp.req.command -e smtp.req.parameter -e smtp.response.code -e smtp.rsp.parameter

echo "=== 6. Abrupt RST-ACK (0x0014) Scanner Teardowns ==="
tshark -r "$PCAP" -Y 'tcp.flags.reset == 1' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e tcp.stream -e tcp.flags

echo "=== 7. HTTP User-Agent Frequency Ranking ==="
tshark -r "$PCAP" -Y 'http.user_agent' -T fields -e ip.src -e http.user_agent | sort | uniq -c | sort -rn

echo "=== 8. HTTP Server Header Leakage ==="
tshark -r "$PCAP" -Y 'http.server' -T fields -e ip.src -e http.server | sort | uniq -c | sort -rn

echo "=== 9. Follow TCP Streams 5 & 6 (Nmap HTTP/1.0 GET & OPTIONS) ==="
tshark -r "$PCAP" -q -z follow,tcp,ascii,5
tshark -r "$PCAP" -q -z follow,tcp,ascii,6

echo "=== 10. HTTP Response Codes by Client IP ==="
tshark -r "$PCAP" -Y 'http.response.code' -T fields -e ip.dst -e http.response.code -e http.response.phrase | sort | uniq -c | sort -rn

echo "=== 11. Vulnerability Scanner Burst Timeline (192.168.50.105) ==="
tshark -r "$PCAP" -Y 'ip.src == 192.168.50.105 && http.request' -T fields -e frame.number -e frame.time_relative -e http.request.method -e http.request.uri -e http.user_agent

echo "=== 12. Isolate Buried HTTP 200 OK Inside Scanner Noise ==="
tshark -r "$PCAP" -Y 'ip.dst == 192.168.50.105 && http.response.code == 200' -T fields -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e http.response.code -e http.response.phrase

echo "=== 13. Follow TCP Stream 11 (Exposed /server-status) ==="
tshark -r "$PCAP" -q -z follow,tcp,ascii,11
