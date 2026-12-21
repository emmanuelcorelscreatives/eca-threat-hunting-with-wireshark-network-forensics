#!/usr/bin/env bash
# Lesson 22: JA3, JA3S & JA4 Fingerprinting — Emmanuel Corels Academy
set +H

# Lab 1: Extracting Raw ClientHello & ServerHello Handshake Fields
capinfos -c -s -u lesson22_ja3_ja4_lab.pcapng

tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1 || tls.handshake.type == 2' -T fields -E header=y -e frame.number -e tcp.stream -e tcp.dstport -e tls.handshake.type -e tls.handshake.version -e tls.handshake.extensions_server_name -e tls.handshake.extensions_alpn_str

tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1 && tcp.stream == 2' -T fields -E header=y -e tls.handshake.version -e tls.handshake.ciphersuite -e tls.handshake.extension.type -e tls.handshake.extensions_supported_group -e tls.handshake.extensions_ec_point_format

tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1 && (tcp.stream == 1 || tcp.stream == 2)' -T fields -E header=y -e tcp.stream -e tls.handshake.ja3_full

# Lab 2: Computing & Correlating JA3 + JA3S Pairs
tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1 || tls.handshake.type == 2' -T fields -E header=y -e tcp.stream -e tls.handshake.type -e tls.handshake.ja3 -e tls.handshake.ja3s

python3 compute_tls_fingerprints.py lesson22_ja3_ja4_lab.pcapng --mode ja3

# Lab 3: Upgrading to JA4 & Testing Extension Permutation Resilience
tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1' -T fields -E header=y -e tcp.stream -e tcp.dstport -e tls.handshake.extensions_server_name -e tls.handshake.ja4

python3 compute_tls_fingerprints.py lesson22_ja3_ja4_lab.pcapng --mode ja4

python3 compute_tls_fingerprints.py lesson22_ja3_ja4_lab.pcapng --mode permute
