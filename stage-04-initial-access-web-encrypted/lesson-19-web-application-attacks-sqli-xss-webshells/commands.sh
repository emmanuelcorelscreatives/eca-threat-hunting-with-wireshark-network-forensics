#!/usr/bin/env bash
# Stage 4 · Lesson 19 — Hunting Web Application Attacks in Wireshark / tshark
# Instructor: Emmanuel Corels · Emmanuel Corels Academy
set +H

PCAP="${1:-lesson19_web_attacks.pcap}"

# 1. Profile the capture file
capinfos -c -s -u -a -e "$PCAP"

# 2. Survey all HTTP requests
tshark -r "$PCAP" -Y 'http.request' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.src -e http.request.method -e http.request.uri -e http.user_agent

# 3. Survey all HTTP responses (status codes & Content-Length spikes)
tshark -r "$PCAP" -Y 'http.response' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.dst -e http.response.code -e http.content_type -e http.content_length

# 4. Hunt SQL Injection URIs
tshark -r "$PCAP" -Y 'http.request && http.request.uri matches "(?i)(%27$|union|select|--)"' \
  -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e ip.src -e http.request.uri

# 5. Reassemble SQLi Probe (Stream 2) & UNION SELECT Dump (Stream 3)
tshark -r "$PCAP" -q -z follow,tcp,ascii,2
tshark -r "$PCAP" -q -z follow,tcp,ascii,3

# 6. Hunt Reflected XSS URIs & inspect HTML response reflection (Stream 4)
tshark -r "$PCAP" -Y 'http.request && http.request.uri matches "(?i)(%3c|script|cookie|onerror)"' \
  -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e ip.src -e http.request.uri
tshark -r "$PCAP" -q -z follow,tcp,ascii,4

# 7. Filter HTTP POST requests & inspect OS Command Injection (Stream 5)
tshark -r "$PCAP" -Y 'http.request.method == "POST"' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.src -e http.request.uri -e http.content_type -e http.content_length
tshark -r "$PCAP" -q -z follow,tcp,ascii,5

# 8. Inspect Web Shell Upload (Stream 6) & Interactive C2 Timeline (Streams 7-9)
tshark -r "$PCAP" -q -z follow,tcp,ascii,6
tshark -r "$PCAP" -Y 'http.request && http.request.uri contains "sys_health.php"' \
  -T fields -E header=y -E separator='|' -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e http.request.uri -e http.user_agent
for s in 7 8 9; do
  echo "--- TCP Stream $s ---"
  tshark -r "$PCAP" -q -z follow,tcp,ascii,$s | grep -E '^(GET |HTTP/1\.1|www-data|portal-web-01|PRETTY_NAME|NAME=|VERSION_ID)'
done
