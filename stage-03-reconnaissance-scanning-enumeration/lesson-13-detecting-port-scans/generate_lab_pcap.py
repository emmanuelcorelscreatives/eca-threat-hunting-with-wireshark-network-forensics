#!/usr/bin/env python3
"""Deterministic synthetic RFC 1918 lab PCAP for Lesson 13:
Detecting Port Scans: TCP SYN, Connect, FIN/Xmas, NULL & UDP Scan Signatures.
Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark Mastery.
"""
import os
from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw, wrpcap

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson13_port_scans.pcap")

MACS = {
    "192.168.50.10": "00:50:56:aa:10:10",  # Internal Linux App Server (target 1)
    "192.168.50.20": "00:50:56:aa:20:20",  # Internal Web/DB Server (target 2)
    "192.168.50.15": "00:50:56:bb:15:15",  # Normal Workstation
    "192.168.50.99": "02:de:ad:be:ef:99",  # Rogue Scanner 1 (SYN, FIN, Xmas, NULL, UDP)
    "192.168.50.101": "02:ba:ad:f0:0d:01", # Rogue Scanner 2 (TCP Connect -sT)
}

pkts = []
t = 0.0

def add(pkt, dt=0.0):
    global t
    t += dt
    pkt.time = round(t, 6)
    pkts.append(pkt)

def eth_ip(src, dst, ttl=64):
    return Ether(src=MACS[src], dst=MACS[dst]) / IP(src=src, dst=dst, ttl=ttl)

# =====================================================================
# 1. NORMAL BASELINE TRAFFIC (192.168.50.15 -> 192.168.50.10)
#    Legitimate TCP sessions on 80 & 443 + normal UDP DNS on 53
# =====================================================================
# Normal HTTP session (port 80)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51200, dport=80, flags="S", seq=1000), 0.000)
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=80, dport=51200, flags="SA", seq=2000, ack=1001), 0.004)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51200, dport=80, flags="A", seq=1001, ack=2001), 0.002)
req_http = b"GET /index.html HTTP/1.1\r\nHost: intranet.ecacademy.local\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51200, dport=80, flags="PA", seq=1001, ack=2001) / Raw(req_http), 0.015)
resp_http = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 42\r\n\r\n<html><body>Intranet Portal</body></html>"
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=80, dport=51200, flags="PA", seq=2001, ack=1001+len(req_http)) / Raw(resp_http), 0.025)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51200, dport=80, flags="FA", seq=1001+len(req_http), ack=2001+len(resp_http)), 0.050)
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=80, dport=51200, flags="FA", seq=2001+len(resp_http), ack=1002+len(req_http)), 0.005)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51200, dport=80, flags="A", seq=1002+len(req_http), ack=2002+len(resp_http)), 0.003)

# Normal HTTPS session (port 443)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51201, dport=443, flags="S", seq=3000), 0.400)
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=443, dport=51201, flags="SA", seq=4000, ack=3001), 0.004)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51201, dport=443, flags="A", seq=3001, ack=4001), 0.002)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51201, dport=443, flags="PA", seq=3001, ack=4001) / Raw(b"\x16\x03\x01" + b"A" * 96), 0.020)
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=443, dport=51201, flags="PA", seq=4001, ack=3100) / Raw(b"\x16\x03\x03" + b"B" * 140), 0.022)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51201, dport=443, flags="FA", seq=3100, ack=4143), 0.060)
add(eth_ip("192.168.50.10", "192.168.50.15") / TCP(sport=443, dport=51201, flags="FA", seq=4143, ack=3101), 0.005)
add(eth_ip("192.168.50.15", "192.168.50.10") / TCP(sport=51201, dport=443, flags="A", seq=3101, ack=4144), 0.003)

# Normal UDP DNS lookup (port 53)
add(eth_ip("192.168.50.15", "192.168.50.10") / UDP(sport=53100, dport=53) / Raw(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x08intranet\x05local\x00\x00\x01\x00\x01"), 0.500)
add(eth_ip("192.168.50.10", "192.168.50.15") / UDP(sport=53, dport=53100) / Raw(b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x08intranet\x05local\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\xa8\x32\x0a"), 0.005)

# =====================================================================
# 2. TCP SYN ("HALF-OPEN") SCAN (-sS)
#    Scanner 192.168.50.99 -> 192.168.50.10 across 25 ports
#    Open (4): 22, 80, 443, 3306 -> Target SYN-ACK (0x012), Scanner bare RST (0x004)
#    Closed (21): Target RST-ACK (0x014)
# =====================================================================
t = 3.000
syn_ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443]
syn_open = {22, 80, 443, 3306}
for idx, p in enumerate(syn_ports):
    sp = 44000 + idx
    seq = 10000 + idx * 10
    add(eth_ip("192.168.50.99", "192.168.50.10") / TCP(sport=sp, dport=p, flags="S", seq=seq, window=1024), 0.040 if idx > 0 else 0.0)
    if p in syn_open:
        add(eth_ip("192.168.50.10", "192.168.50.99") / TCP(sport=p, dport=sp, flags="SA", seq=50000+idx, ack=seq+1), 0.002)
        add(eth_ip("192.168.50.99", "192.168.50.10") / TCP(sport=sp, dport=p, flags="R", seq=seq+1, window=0), 0.001)
    else:
        add(eth_ip("192.168.50.10", "192.168.50.99") / TCP(sport=p, dport=sp, flags="RA", seq=0, ack=seq+1, window=0), 0.002)

# =====================================================================
# 3. TCP CONNECT ("FULL HANDSHAKE") SCAN (-sT)
#    Scanner 192.168.50.101 -> 192.168.50.20 across 15 ports
#    Open (4): 21, 22, 80, 8080 -> SYN -> SYN-ACK -> ACK -> immediate RST-ACK (0 payload)
#    Closed (11): Target RST-ACK (0x014)
# =====================================================================
t = 6.000
conn_ports = [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 3306, 3389, 5432, 8080, 8443]
conn_open = {21, 22, 80, 8080}
for idx, p in enumerate(conn_ports):
    sp = 46000 + idx
    seq = 20000 + idx * 10
    add(eth_ip("192.168.50.101", "192.168.50.20") / TCP(sport=sp, dport=p, flags="S", seq=seq, window=64240), 0.050 if idx > 0 else 0.0)
    if p in conn_open:
        add(eth_ip("192.168.50.20", "192.168.50.101") / TCP(sport=p, dport=sp, flags="SA", seq=60000+idx, ack=seq+1), 0.003)
        add(eth_ip("192.168.50.101", "192.168.50.20") / TCP(sport=sp, dport=p, flags="A", seq=seq+1, ack=60001+idx), 0.001)
        add(eth_ip("192.168.50.101", "192.168.50.20") / TCP(sport=sp, dport=p, flags="RA", seq=seq+1, ack=60001+idx, window=0), 0.002)
    else:
        add(eth_ip("192.168.50.20", "192.168.50.101") / TCP(sport=p, dport=sp, flags="RA", seq=0, ack=seq+1, window=0), 0.002)

# =====================================================================
# 4. STEALTH FLAG SCANS: FIN (-sF), XMAS (-sX), NULL (-sN)
#    Scanner 192.168.50.99 -> 192.168.50.10
#    RFC 793: Open/filtered ports stay SILENT; Closed ports reply RST-ACK (0x014)
# =====================================================================
# 4a. FIN Scan (-sF, tcp.flags == 0x001): 8 ports (4 open/silent, 4 closed/RST-ACK)
t = 9.000
fin_ports = [22, 23, 80, 110, 443, 445, 3306, 8080]
for idx, p in enumerate(fin_ports):
    sp = 47000 + idx
    add(eth_ip("192.168.50.99", "192.168.50.10") / TCP(sport=sp, dport=p, flags="F", seq=30000+idx, window=1024), 0.080 if idx > 0 else 0.0)
    if p not in syn_open:
        add(eth_ip("192.168.50.10", "192.168.50.99") / TCP(sport=p, dport=sp, flags="RA", seq=0, ack=30001+idx, window=0), 0.003)

# 4b. Xmas Scan (-sX, FIN+PSH+URG, tcp.flags == 0x029): 8 ports (4 open/silent, 4 closed/RST-ACK)
t = 10.500
xmas_ports = [22, 25, 80, 135, 443, 1433, 3306, 5900]
for idx, p in enumerate(xmas_ports):
    sp = 47100 + idx
    add(eth_ip("192.168.50.99", "192.168.50.10") / TCP(sport=sp, dport=p, flags="FPU", seq=31000+idx, window=1024), 0.080 if idx > 0 else 0.0)
    if p not in syn_open:
        add(eth_ip("192.168.50.10", "192.168.50.99") / TCP(sport=p, dport=sp, flags="RA", seq=0, ack=31001+idx, window=0), 0.003)

# 4c. NULL Scan (-sN, zero flags, tcp.flags == 0x000): 8 ports (4 open/silent, 4 closed/RST-ACK)
t = 12.000
null_ports = [21, 22, 80, 139, 443, 3306, 3389, 6379]
for idx, p in enumerate(null_ports):
    sp = 47200 + idx
    add(eth_ip("192.168.50.99", "192.168.50.10") / TCP(sport=sp, dport=p, flags=0, seq=32000+idx, window=1024), 0.080 if idx > 0 else 0.0)
    if p not in syn_open:
        add(eth_ip("192.168.50.10", "192.168.50.99") / TCP(sport=p, dport=sp, flags="RA", seq=0, ack=32001+idx, window=0), 0.003)

# =====================================================================
# 5. UDP PORT SCAN (-sU)
#    Scanner 192.168.50.99 -> 192.168.50.10 across 10 UDP ports
#    Port 53 replies with UDP DNS response; 123 & 161 stay silent (open|filtered)
#    7 Closed ports (67, 69, 162, 500, 514, 1900, 5353) reply ICMP Type 3 Code 3 (Port Unreachable)
# =====================================================================
t = 14.000
udp_ports = [53, 67, 69, 123, 161, 162, 500, 514, 1900, 5353]
udp_closed = {67, 69, 162, 500, 514, 1900, 5353}
for idx, p in enumerate(udp_ports):
    sp = 48000 + idx
    probe_ip = IP(src="192.168.50.99", dst="192.168.50.10", ttl=64) / UDP(sport=sp, dport=p)
    add(Ether(src=MACS["192.168.50.99"], dst=MACS["192.168.50.10"]) / probe_ip, 0.150 if idx > 0 else 0.0)
    if p == 53:
        add(eth_ip("192.168.50.10", "192.168.50.99") / UDP(sport=53, dport=sp) / Raw(b"\x00\x00\x81\x80\x00\x00\x00\x00\x00\x00\x00\x00"), 0.005)
    elif p in udp_closed:
        # ICMP Type 3 Code 3 embedding original IP header + 8 bytes of UDP header
        add(eth_ip("192.168.50.10", "192.168.50.99") / ICMP(type=3, code=3) / bytes(probe_ip)[:28], 0.004)

os.makedirs(os.path.dirname(OUT_PCAP), exist_ok=True)
wrpcap(OUT_PCAP, pkts)
print(f"WROTE {OUT_PCAP}: {len(pkts)} packets, {os.path.getsize(OUT_PCAP)} bytes")
