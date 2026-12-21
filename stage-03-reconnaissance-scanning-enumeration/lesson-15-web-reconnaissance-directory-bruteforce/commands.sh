#!/usr/bin/env bash
# Lesson 15: Web Reconnaissance & Directory Brute-Forcing — Emmanuel Corels Academy
set +H
PCAP="lesson15_web_recon_bruteforce.pcap"

# 1. Capture summary
capinfos -c -u -e -y "$PCAP"

# 2. Stack HTTP response status codes by client IP (ip.dst)
tshark -r "$PCAP" -Y 'http.response.code' -T fields -e ip.dst -e http.response.code -e http.response.phrase | sort | uniq -c | sort -rn

# 3. Stack HTTP User-Agents by source IP (ip.src)
tshark -r "$PCAP" -Y 'http.user_agent' -T fields -e ip.src -e http.user_agent | sort | uniq -c | sort -rn

# 4. Measure inter-request timing deltas: Normal baseline vs Gobuster vs Chrome-spoofed API fuzzer
tshark -r "$PCAP" -Y 'ip.src == 192.168.50.15 && http.request' -T fields -e frame.number -e frame.time_relative -e frame.time_delta_displayed -e http.request.method -e http.request.uri
tshark -r "$PCAP" -Y 'ip.src == 192.168.50.99 && http.request' -T fields -e frame.number -e frame.time_relative -e frame.time_delta_displayed -e http.request.method -e http.request.uri | head -n 12
tshark -r "$PCAP" -Y 'ip.src == 192.168.50.108 && http.request' -T fields -e frame.number -e frame.time_relative -e frame.time_delta_displayed -e http.request.method -e http.request.uri

# 5. Strip 404 noise to isolate buried 200/301/401/403 hits
tshark -r "$PCAP" -Y 'ip.dst == 192.168.50.108 && http.response.code != 404' -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.response.code -e http.response.phrase -e http.content_length
tshark -r "$PCAP" -Y 'ip.dst == 192.168.50.99 && http.response.code != 404' -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.response.code -e http.response.phrase -e http.content_length
tshark -r "$PCAP" -Y 'ip.src == 192.168.50.99 && http.request.uri matches "(robots|admin|config|htaccess|backup)"' -T fields -e frame.number -e tcp.stream -e http.request.method -e http.request.uri

# 6. Reconstruct exposed streams (/robots.txt, /backup-2026/db_dump.sql, /api/v1/health)
tshark -r "$PCAP" -q -z follow,tcp,ascii,9
tshark -r "$PCAP" -q -z follow,tcp,ascii,29
tshark -r "$PCAP" -q -z follow,tcp,ascii,39
