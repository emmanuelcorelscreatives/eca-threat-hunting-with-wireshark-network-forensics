#!/usr/bin/env bash
# Lesson 28: Hunting Living-off-the-Land C2, Rogue SOCKS Proxies & Tor/VPN Evasion Traffic
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
PCAP="${1:-lesson28_lotl_socks_tor_vpn.pcapng}"

# 1. Capture metadata & protocol hierarchy
capinfos -c -s -u -a -e "$PCAP"
tshark -r "$PCAP" -q -z io,phs

# 2. TCP & UDP conversation inventory
tshark -r "$PCAP" -q -z conv,tcp -z conv,udp

# 3. Dissect RFC 1928 SOCKS5 handshake & follow relayed PostgreSQL stream
tshark -r "$PCAP" -Y 'socks && tcp.len <= 10' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e socks.version -e socks.command -e socks.dst -e socks.dstport -e tcp.payload
tshark -r "$PCAP" -q -z follow,tcp,ascii,1 | head -n 22

# 4. Hunt Tor relay certificate CN and 586-byte Tor-cell TLS records on :9001
tshark -r "$PCAP" -Y 'tcp.port == 9001 && (tls.handshake.certificate || tls.record.content_type == 23)' -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e x509sat.uTF8String -e tls.record.length

# 5. Inspect Rogue OpenVPN UDP handshake and encrypted data packets
tshark -r "$PCAP" -Y 'openvpn'

# 6. Fingerprint TLS ClientHello cipher suites & compare LotL C2 vs Benign HTTPS timing
tshark -r "$PCAP" -Y 'tls.handshake.type == 1' -T fields -e tcp.stream -e ip.src -e ip.dst -e tcp.dstport -e tls.handshake.extensions_server_name -e tls.handshake.ciphersuite
tshark -r "$PCAP" -Y 'tcp.stream == 4 && tls.record.content_type == 23 && ip.src == 10.10.28.40' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tls.record.length
tshark -r "$PCAP" -Y 'tcp.stream == 0 && tls.record.content_type == 23 && ip.src == 10.10.28.40' -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tls.record.length

# 7. Run automated Python Evasion Channel Hunter
python3 evasion_channel_hunter.py "$PCAP"
