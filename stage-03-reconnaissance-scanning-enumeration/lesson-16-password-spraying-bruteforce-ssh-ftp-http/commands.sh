#!/usr/bin/env bash
# Lesson 16 — Detecting Password Spraying & Brute-Force Over SSH, FTP & HTTP Auth
# Instructor: Emmanuel Corels — Emmanuel Corels Academy
set +H
PCAP="lesson16_auth_attacks.pcap"

# 1. Capture overview
capinfos -c -u -e -y "$PCAP"

# 2. TCP SYN connection stacking by source IP and target port
tshark -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn

# 3. FTP response code stacking (530 vs 230)
tshark -r "$PCAP" -Y 'ftp.response.code == 530 || ftp.response.code == 230' -T fields -e ip.dst -e ftp.response.code -e ftp.response.arg | sort | uniq -c | sort -rn

# 4. Full cleartext FTP authentication timeline
tshark -r "$PCAP" -Y 'ftp.request.command == "USER" || ftp.request.command == "PASS" || ftp.response.code == 530 || ftp.response.code == 230' -T fields -e frame.number -e frame.time_relative -e tcp.stream -e ip.src -e ftp.request.command -e ftp.request.arg -e ftp.response.code -e ftp.response.arg

# 5. Follow winning FTP stream (stream 15) for post-login file exfiltration
tshark -r "$PCAP" -q -z follow,tcp,ascii,15

# 6. HTTP POST /login password spray requests, timing deltas, and form values
tshark -r "$PCAP" -Y 'http.request.method == "POST" && http.request.uri == "/login"' -T fields -e frame.number -e frame.time_relative -e frame.time_delta_displayed -e tcp.stream -e ip.src -e http.user_agent -e urlencoded-form.value

# 7. HTTP auth response codes (401 vs 200) and minted Set-Cookie session tokens
tshark -r "$PCAP" -Y 'http.response.code == 401 || http.response.code == 200' -T fields -e frame.number -e frame.time_relative -e tcp.stream -e ip.dst -e http.response.code -e http.response.phrase -e http.set_cookie

# 8. Follow winning HTTP stream (stream 23)
tshark -r "$PCAP" -q -z follow,tcp,ascii,23

# 9. Encrypted SSH cleartext client banner stacking
tshark -r "$PCAP" -Y 'ssh.protocol && ip.dst == 192.168.60.10' -T fields -e ip.src -e ssh.protocol | sort | uniq -c | sort -rn

# 10. Encrypted SSH TCP conversation geometry (duration & bytes)
tshark -r "$PCAP" -q -z conv,tcp,tcp.port==22

# 11. Encrypted SSH inter-connection timing cadence
tshark -r "$PCAP" -Y 'tcp.dstport == 22 && tcp.flags.syn == 1 && tcp.flags.ack == 0' -T fields -e frame.number -e frame.time_relative -e frame.time_delta_displayed -e tcp.stream -e ip.src
