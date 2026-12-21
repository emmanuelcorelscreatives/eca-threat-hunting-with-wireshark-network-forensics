#!/usr/bin/env bash
# Stage 5 · Lesson 24 — Hunting HTTP/HTTPS C2 Frameworks
# Emmanuel Corels Academy
set +H

# Lab 1: Profile capture and sweep HTTP requests & browser headers
capinfos -c -s -u lesson24_http_c2_malleable.pcapng

tshark -r lesson24_http_c2_malleable.pcapng -Y 'http.request' -T fields -E header=y -e tcp.stream -e ip.dst -e http.request.method -e http.host -e http.request.uri

tshark -r lesson24_http_c2_malleable.pcapng -Y 'http.request' -T fields -e ip.dst -e http.user_agent -e http.accept_language -e http.referer | sort | uniq -c | sort -rn

# Lab 2: Inspect HTTP cookie lengths & run http_c2_hunter.py SOC scorer
tshark -r lesson24_http_c2_malleable.pcapng -Y 'http.cookie' -T fields -e tcp.stream -e ip.dst -e http.cookie | awk -F'\t' '{printf "stream=%-2s dst=%-14s len=%-3d cookie=%s...\n", $1, $2, length($3), substr($3,1,46)}'

python3 http_c2_hunter.py lesson24_http_c2_malleable.pcapng

# Lab 3: Follow HTTP streams 3 & 5 and decode hidden Base64 C2 artifacts
tshark -r lesson24_http_c2_malleable.pcapng -q -z follow,http,ascii,3

tshark -r lesson24_http_c2_malleable.pcapng -Y 'tcp.stream == 3 && http.cookie' -T fields -e http.cookie | cut -d= -f2- | base64 -d; echo ""

tshark -r lesson24_http_c2_malleable.pcapng -Y 'tcp.stream == 3 && http.response' -T fields -e http.file_data | python3 -c 'import sys,base64; print(base64.b64decode(bytes.fromhex(sys.stdin.read().strip())).decode())'

tshark -r lesson24_http_c2_malleable.pcapng -q -z follow,http,ascii,5

tshark -r lesson24_http_c2_malleable.pcapng -Y 'tcp.stream == 5 && http.request' -T fields -e http.file_data | python3 -c 'import sys,base64; raw=bytes.fromhex(sys.stdin.read().strip()); print(base64.b64decode(raw[6:]).decode())'
