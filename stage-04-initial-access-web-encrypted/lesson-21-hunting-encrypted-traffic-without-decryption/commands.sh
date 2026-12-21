#!/usr/bin/env bash
# Stage 4 · Lesson 21 — Hunting Inside Encrypted Traffic Without Decryption
# Emmanuel Corels Academy · Threat Hunting & Network Forensics with Wireshark Mastery
set +H
PCAP="lesson21_tls_metadata_hunt.pcapng"

# Lab 1: Profile capture, list TCP conversations, sweep ClientHello SNI & catch Missing-SNI beacons
capinfos -c -s -u "$PCAP"
tshark -r "$PCAP" -q -z conv,tcp
tshark -r "$PCAP" -Y 'tls.handshake.type == 1' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.src -e ip.dst -e tcp.dstport -e tls.handshake.extensions_server_name
tshark -r "$PCAP" -Y 'tls.handshake.type == 1 && !tls.handshake.extensions_server_name' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.src -e ip.dst -e tcp.dstport

# Lab 2: Sweep TLS 1.2 X.509 certificates & prove Issuer == Subject on Streams 1 and 2
tshark -r "$PCAP" -Y 'tls.handshake.certificate' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e tcp.srcport -e x509sat.uTF8String -e x509ce.dNSName -e x509af.utcTime
tshark -r "$PCAP" -Y 'tcp.stream == 1 && tls.handshake.certificate' -V | grep -E 'issuer:|subject:|rdnSequence: 3|validity|utcTime:'
tshark -r "$PCAP" -Y 'tcp.stream == 2 && tls.handshake.certificate' -V | grep -E 'issuer:|subject:|rdnSequence: 3|validity|utcTime:'

# Lab 3: Compare TLS 1.2 vs TLS 1.3 ServerHello versions, cipher suites & handshake visibility
tshark -r "$PCAP" -Y 'tls.handshake.type == 2' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e tcp.srcport -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite
tshark -r "$PCAP" -Y 'tls.handshake.type' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e tcp.dstport -e tcp.srcport -e tls.handshake.type -e tls.handshake.extensions_server_name
