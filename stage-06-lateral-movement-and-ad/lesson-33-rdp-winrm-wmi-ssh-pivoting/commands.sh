#!/usr/bin/env bash
# Stage 6, Lesson 33: Investigating RDP, WinRM, WMI & SSH Pivoting Across Internal Segments
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery

PCAP="lesson33_lateral_pivoting.pcapng"

# Lab 1A: Protocol Hierarchy Overview
ls -lh "$PCAP" && tshark -r "$PCAP" -q -z io,phs

# Lab 1B: Hunt RDP Handshakes & X.224 mstshash Cookies
tshark -r "$PCAP" -Y 'rdp || tpkt' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e rdp.rt_cookie -e rdp.negReq.requestedProtocols

# Lab 1C: Hunt WinRM HTTP POST /wsman Requests
tshark -r "$PCAP" -Y 'tcp.port == 5985 && http.request.uri == "/wsman"' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.user_agent

# Lab 1D: Inspect Plaintext WinRM SOAP XML Command Payloads
tshark -r "$PCAP" -Y 'tcp.port == 5985 && xml' -T fields -e frame.number -e xml.cdata

# Lab 2A: Hunt WMI / DCOM DCE/RPC (TCP 135 + Dynamic High-Port RPC)
tshark -r "$PCAP" -Y 'dcerpc' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e dcerpc.pkt_type -e dcerpc.cn_bind_to_uuid

# Lab 2B: Correlate TCP 135 & Dynamic RPC Conversations to Backup Server
tshark -r "$PCAP" -q -z conv,tcp,'ip.addr == 10.20.90.15'

# Lab 2C: Inspect SSHv2 Banners & KEX Negotiation
tshark -r "$PCAP" -Y 'ssh.protocol || ssh.message_code' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e ssh.protocol -e ssh.message_code

# Lab 2D: Measure Encrypted SSH Tunnel Conversation Volume
tshark -r "$PCAP" -q -z conv,tcp,'tcp.port == 22'

# Lab 3: Run Automated Multi-Protocol Lateral Pivot Grapher & Hunter
python3 pivot_hunter.py "$PCAP"
