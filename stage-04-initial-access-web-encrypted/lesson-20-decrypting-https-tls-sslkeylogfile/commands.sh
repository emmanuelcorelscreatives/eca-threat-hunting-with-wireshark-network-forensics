#!/usr/bin/env bash
# Stage 4 · Lesson 20: Decrypting HTTPS/TLS Traffic Legally with SSLKEYLOGFILE & Server Keys
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
set +H

# === Lab 1: Inspecting Encrypted TLS 1.3 Traffic & Proving Blindness Without Keys ===
capinfos -c -s -u -a -e lesson20_tls_decrypt.pcapng
tshark -r lesson20_tls_decrypt.pcapng -Y 'http' | wc -l
tshark -r lesson20_tls_decrypt.pcapng -Y 'tls' -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e tcp.dstport -e _ws.col.Protocol -e _ws.col.Info
tshark -r lesson20_tls_decrypt.pcapng -Y 'tls.handshake.type == 2' -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e tls.handshake.ciphersuite -e tls.handshake.extensions.supported_version
tshark -r lesson20_tls_decrypt.pcapng -q -z follow,tcp,ascii,1 | head -n 18

# === Lab 2: Decrypting HTTPS Live with SSLKEYLOGFILE & Reassembling Plaintext TLS Streams ===
wc -l tls_keys.log && head -n 6 tls_keys.log
tshark -r lesson20_tls_decrypt.pcapng -o tls.keylog_file:tls_keys.log -Y 'http' -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e http.request.method -e http.request.uri -e http.response.code -e http.content_length
tshark -r lesson20_tls_decrypt.pcapng -o tls.keylog_file:tls_keys.log -q -z follow,tls,ascii,0
tshark -r lesson20_tls_decrypt.pcapng -o tls.keylog_file:tls_keys.log -q -z follow,tls,ascii,1
tshark -r lesson20_tls_decrypt.pcapng -o tls.keylog_file:tls_keys.log -q -z follow,tls,ascii,2

# === Lab 3: Embedding TLS Secrets into Portable PCAPNGs with editcap --inject-secrets ===
editcap --inject-secrets tls,tls_keys.log lesson20_tls_decrypt.pcapng lesson20_tls_portable.pcapng && ls -lh lesson20_tls_*.pcapng
capinfos -c -s -u -a -e lesson20_tls_portable.pcapng
tshark -r lesson20_tls_portable.pcapng -Y 'http' -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e http.request.method -e http.request.uri -e http.response.code -e http.content_length
tshark -r lesson20_tls_portable.pcapng -Y 'http.request.line contains "X-C2-Task"' -T fields -E header=y -E separator='|' -e frame.number -e tcp.stream -e http.request.uri -e http.request.line
tshark -r lesson20_tls_portable.pcapng -q -z follow,tls,ascii,2
