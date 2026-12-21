#!/usr/bin/env python3
"""Deterministic synthetic PCAP generator for Lesson 12:
Spotting Network Discovery: ARP Sweeps, ICMP Ping Sweeps & Local Subnet Mapping.
100% RFC 1918 / RFC 5737 safe lab data.
"""
import os
from scapy.all import (
    Ether, ARP, IP, ICMP, UDP, TCP, DNS, DNSQR, Raw, wrpcap
)

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson12_network_discovery.pcap")
BASE_TS = 1766217600.0  # 2025-12-20 08:00:00 UTC

GW_IP = "192.168.50.1"
GW_MAC = "00:1a:2b:3c:4d:01"

LIVE_LAN = {
    "192.168.50.1":  "00:1a:2b:3c:4d:01",
    "192.168.50.10": "00:1a:2b:3c:4d:10",
    "192.168.50.12": "00:1a:2b:3c:4d:12",
    "192.168.50.15": "00:1a:2b:3c:4d:15",
    "192.168.50.20": "00:1a:2b:3c:4d:20",
    "192.168.50.25": "00:1a:2b:3c:4d:25",
    "192.168.50.30": "00:1a:2b:3c:4d:30",
    "192.168.50.40": "00:1a:2b:3c:4d:40",
}

ROGUE_FAST_IP  = "192.168.50.99"
ROGUE_FAST_MAC = "02:de:ad:be:ef:99"

ROGUE_SLOW_IP  = "192.168.50.88"
ROGUE_SLOW_MAC = "02:ca:fe:ba:be:88"

LIVE_SERVERS = {"10.20.30.1", "10.20.30.5", "10.20.30.10", "10.20.30.14", "10.20.30.20", "10.20.30.25"}
UNREACH_SERVERS = {"10.20.30.12", "10.20.30.18", "10.20.30.22", "10.20.30.28"}

pkts = []

def add(p, offset):
    p.time = BASE_TS + offset
    pkts.append(p)

# --- Phase A: Normal Baseline LAN Chatter (0.00s -> 4.20s) ---
# 3 normal ARP lookups + replies
normal_arps = [
    ("192.168.50.10", "192.168.50.1",  0.10),
    ("192.168.50.15", "192.168.50.25", 0.85),
    ("192.168.50.20", "192.168.50.1",  1.60),
]
for src_ip, dst_ip, t in normal_arps:
    src_mac = LIVE_LAN[src_ip]
    dst_mac = LIVE_LAN[dst_ip]
    add(Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=src_mac, psrc=src_ip, hwdst="00:00:00:00:00:00", pdst=dst_ip), t)
    add(Ether(src=dst_mac, dst=src_mac) / ARP(op=2, hwsrc=dst_mac, psrc=dst_ip, hwdst=src_mac, pdst=src_ip), t + 0.004)

# 3 normal diagnostic ICMP pings from 192.168.50.20 -> 192.168.50.1 (56-byte Linux ping payload, 1.0s apart)
ping_payload_56 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrst"
for seq in range(1, 4):
    t = 1.00 + (seq - 1) * 1.00
    add(Ether(src=LIVE_LAN["192.168.50.20"], dst=GW_MAC) / IP(src="192.168.50.20", dst=GW_IP, ttl=64) / ICMP(type=8, code=0, id=0x1020, seq=seq) / Raw(load=ping_payload_56), t)
    add(Ether(src=GW_MAC, dst=LIVE_LAN["192.168.50.20"]) / IP(src=GW_IP, dst="192.168.50.20", ttl=64) / ICMP(type=0, code=0, id=0x1020, seq=seq) / Raw(load=ping_payload_56), t + 0.003)

# Normal DNS queries (4 packets)
for idx, (src_ip, qname, t) in enumerate([
    ("192.168.50.10", "intranet.corp.example", 0.45),
    ("192.168.50.15", "updates.corp.example",  2.35),
]):
    add(Ether(src=LIVE_LAN[src_ip], dst=GW_MAC) / IP(src=src_ip, dst=GW_IP) / UDP(sport=51000+idx, dport=53) / DNS(rd=1, qd=DNSQR(qname=qname)), t)
    add(Ether(src=GW_MAC, dst=LIVE_LAN[src_ip]) / IP(src=GW_IP, dst=src_ip) / UDP(sport=53, dport=51000+idx) / DNS(qr=1, rd=1, ra=1, qd=DNSQR(qname=qname)), t + 0.012)

# Normal HTTPS TCP handshake + keepalive (6 packets)
for idx, (src_ip, dst_ip, t) in enumerate([
    ("192.168.50.10", "198.51.100.44", 1.25),
    ("192.168.50.15", "203.0.113.80",  2.80),
]):
    sp = 54000 + idx
    add(Ether(src=LIVE_LAN[src_ip], dst=GW_MAC) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sp, dport=443, flags="S", seq=1000), t)
    add(Ether(src=GW_MAC, dst=LIVE_LAN[src_ip]) / IP(src=dst_ip, dst=src_ip) / TCP(sport=443, dport=sp, flags="SA", seq=2000, ack=1001), t + 0.018)
    add(Ether(src=LIVE_LAN[src_ip], dst=GW_MAC) / IP(src=src_ip, dst=dst_ip) / TCP(sport=sp, dport=443, flags="A", seq=1001, ack=2001), t + 0.020)

# Normal local broadcast/multicast discovery noise: mDNS (UDP 5353), LLMNR (UDP 5355), NBNS (UDP 137)
mdns_hosts = [("192.168.50.10", "printer._ipp._tcp.local", 0.60),
              ("192.168.50.12", "fileserver.local", 1.90),
              ("192.168.50.30", "_http._tcp.local", 3.10),
              ("192.168.50.10", "workstation10.local", 4.10)]
for src_ip, qname, t in mdns_hosts:
    add(Ether(src=LIVE_LAN[src_ip], dst="01:00:5e:00:00:fb") / IP(src=src_ip, dst="224.0.0.251", ttl=255) / UDP(sport=5353, dport=5353) / DNS(rd=0, qd=DNSQR(qname=qname)), t)

for src_ip, qname, t in [("192.168.50.12", "HR-SHARE", 2.15), ("192.168.50.12", "PAYROLL-SRV", 3.65)]:
    add(Ether(src=LIVE_LAN[src_ip], dst="01:00:5e:00:00:fc") / IP(src=src_ip, dst="224.0.0.252", ttl=1) / UDP(sport=53550, dport=5355) / DNS(rd=0, qd=DNSQR(qname=qname)), t)

for src_ip, t in [("192.168.50.15", 1.40), ("192.168.50.25", 2.60), ("192.168.50.15", 3.85)]:
    # Simple NBNS name query packet (UDP 137 broadcast)
    nbns_payload = b"\xab\xcd\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    add(Ether(src=LIVE_LAN[src_ip], dst="ff:ff:ff:ff:ff:ff") / IP(src=src_ip, dst="192.168.50.255", ttl=128) / UDP(sport=137, dport=137) / Raw(load=nbns_payload), t)

# --- Phase B: Fast Layer 2 ARP Sweep by Rogue Host 192.168.50.99 (5.00s -> 6.32s) ---
# Probes 192.168.50.1 through 192.168.50.45 (45 hosts, 0.03s spacing)
for host_id in range(1, 46):
    target_ip = f"192.168.50.{host_id}"
    t = 5.00 + (host_id - 1) * 0.03
    add(Ether(src=ROGUE_FAST_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=ROGUE_FAST_MAC, psrc=ROGUE_FAST_IP, hwdst="00:00:00:00:00:00", pdst=target_ip), t)
    if target_ip in LIVE_LAN:
        rmac = LIVE_LAN[target_ip]
        add(Ether(src=rmac, dst=ROGUE_FAST_MAC) / ARP(op=2, hwsrc=rmac, psrc=target_ip, hwdst=ROGUE_FAST_MAC, pdst=ROGUE_FAST_IP), t + 0.003)

# --- Phase C: Layer 3 ICMP Ping Sweep Across Routed Subnet 10.20.30.0/24 (8.00s -> 9.45s) ---
# 192.168.50.99 sweeps 10.20.30.1 through 10.20.30.30 (30 hosts, 0.05s spacing, 32-byte payload -> 74-byte frame)
sweep_payload_32 = b"abcdefghijklmnopqrstuvwabcdefghi"
for host_id in range(1, 31):
    target_ip = f"10.20.30.{host_id}"
    t = 8.00 + (host_id - 1) * 0.05
    req_ip = IP(src=ROGUE_FAST_IP, dst=target_ip, ttl=128) / ICMP(type=8, code=0, id=0x4444, seq=host_id) / Raw(load=sweep_payload_32)
    add(Ether(src=ROGUE_FAST_MAC, dst=GW_MAC) / req_ip, t)
    if target_ip in LIVE_SERVERS:
        add(Ether(src=GW_MAC, dst=ROGUE_FAST_MAC) / IP(src=target_ip, dst=ROGUE_FAST_IP, ttl=63) / ICMP(type=0, code=0, id=0x4444, seq=host_id) / Raw(load=sweep_payload_32), t + 0.008)
    elif target_ip in UNREACH_SERVERS:
        # Router returns ICMP Type 3 Code 1 (Host Unreachable)
        add(Ether(src=GW_MAC, dst=ROGUE_FAST_MAC) / IP(src=GW_IP, dst=ROGUE_FAST_IP, ttl=64) / ICMP(type=3, code=1) / req_ip, t + 0.015)

# --- Phase D: Low-and-Slow Stealthy ARP Probing by 192.168.50.88 (12.00s -> 27.00s) ---
# Probes 6 IPs (192.168.50.50 -> 192.168.50.55) spaced 3.0s apart, 0 replies
for idx, host_id in enumerate(range(50, 56)):
    target_ip = f"192.168.50.{host_id}"
    t = 12.00 + idx * 3.00
    add(Ether(src=ROGUE_SLOW_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=ROGUE_SLOW_MAC, psrc=ROGUE_SLOW_IP, hwdst="00:00:00:00:00:00", pdst=target_ip), t)

pkts.sort(key=lambda p: p.time)
wrpcap(OUT, pkts)
print(f"Wrote {len(pkts)} packets to {OUT}")
