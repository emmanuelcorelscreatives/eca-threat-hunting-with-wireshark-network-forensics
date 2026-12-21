#!/usr/bin/env python3
"""
Lesson 6 Lab PCAP Generator — Core Protocols Every Analyst Must Know Cold
Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark

Generates lesson06_core_protocols_lab.pcap using only the Python standard library:
  1. DHCP DORA lease (Discover, Offer, Request, Ack) assigning 10.10.1.45 to hostname FIN-LAPTOP-09
  2. Normal ARP Who-has / Is-at for gateway 10.10.1.1 + Spoofed Duplicate ARP reply (MitM red flag!)
  3. Normal DNS A queries (www.emmanuelcorels.com, intranet.corp.local)
     + Suspicious hex-encoded exfil subdomain (414343545f504159524f4c4c.exfil-sync.example)
     + NXDOMAIN (rcode=3) failures (DGA / beacon red flag)
  4. Normal ICMP Echo Request/Reply (32-byte payload)
     + Oversized ICMP Echo Request (128-byte payload) carrying cleartext EXFIL_CMD:DUMP_SAM
  5. Normal UDP NTP traffic (port 123)
     + Covert UDP port 5555 C2 heartbeat burst (BEACON|FIN-LAPTOP-09|READY)
"""
import os
import socket
import struct
import sys

# --- Network identities (synthetic lab) ---
MAC_CLIENT  = bytes.fromhex("001122334455")  # FIN-LAPTOP-09 (10.10.1.45)
MAC_GW      = bytes.fromhex("001a2b3c4d01")  # Corporate Gateway / DHCP / DNS (10.10.1.1)
MAC_ATTACK  = bytes.fromhex("deadbeef6666")  # Rogue / Attacker Host on LAN (10.10.1.99)
MAC_BCAST   = bytes.fromhex("ffffffffffff")
MAC_ZERO    = bytes.fromhex("000000000000")

IP_ZERO     = "0.0.0.0"
IP_BCAST    = "255.255.255.255"
IP_GW       = "10.10.1.1"
IP_DNS      = "10.10.1.10"
IP_CLIENT   = "10.10.1.45"
IP_ATTACK   = "10.10.1.99"
IP_NTP      = "198.51.100.123"
IP_C2       = "203.0.113.77"
IP_WEB      = "198.51.100.42"
IP_INTRANET = "10.10.1.20"

def ip_bytes(ip: str) -> bytes:
    return socket.inet_aton(ip)

def checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def eth_frame(dst_mac: bytes, src_mac: bytes, ethertype: int, payload: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype) + payload

def ipv4_packet(src_ip: str, dst_ip: str, proto: int, payload: bytes, ident: int = 1, ttl: int = 64) -> bytes:
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total_len, ident & 0xFFFF, 0x4000, ttl, proto, 0,
                      ip_bytes(src_ip), ip_bytes(dst_ip))
    csum = checksum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total_len, ident & 0xFFFF, 0x4000, ttl, proto, csum,
                      ip_bytes(src_ip), ip_bytes(dst_ip))
    return hdr + payload

def udp_segment(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    pseudo = struct.pack("!4s4sBBH", ip_bytes(src_ip), ip_bytes(dst_ip), 0, 17, length)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(pseudo + hdr + payload)
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload

def arp_packet(opcode: int, sha: bytes, spa: str, tha: bytes, tpa: str) -> bytes:
    # opcode: 1=request, 2=reply
    return struct.pack("!HHBBH6s4s6s4s",
                       1, 0x0800, 6, 4, opcode,
                       sha, ip_bytes(spa), tha, ip_bytes(tpa))

def dhcp_payload(op: int, xid: int, ciaddr: str, yiaddr: str, siaddr: str,
                 chaddr: bytes, msg_type: int, hostname: str = None,
                 req_ip: str = None, server_id: str = None,
                 router: str = None, dns: str = None, lease: int = None) -> bytes:
    hdr = struct.pack("!BBBBIHH4s4s4s4s",
                      op, 1, 6, 0, xid, 0, 0,
                      ip_bytes(ciaddr), ip_bytes(yiaddr), ip_bytes(siaddr), ip_bytes(IP_ZERO))
    hdr += chaddr + b"\x00" * 10
    hdr += b"\x00" * 64 + b"\x00" * 128
    magic = bytes([99, 130, 83, 99])
    opts = bytearray()
    opts += bytes([53, 1, msg_type])  # DHCP Message Type: 1=Disc, 2=Offer, 3=Req, 5=Ack
    if req_ip:
        opts += bytes([50, 4]) + ip_bytes(req_ip)
    if server_id:
        opts += bytes([54, 4]) + ip_bytes(server_id)
    if hostname:
        hb = hostname.encode("ascii")
        opts += bytes([12, len(hb)]) + hb
    if lease is not None:
        opts += bytes([51, 4]) + struct.pack("!I", lease)
    if router:
        opts += bytes([3, 4]) + ip_bytes(router)
    if dns:
        opts += bytes([6, 4]) + ip_bytes(dns)
    if msg_type in (2, 5):
        opts += bytes([1, 4]) + ip_bytes("255.255.255.0")
    opts += bytes([255])  # End
    if len(opts) < 60:
        opts += b"\x00" * (60 - len(opts))
    return hdr + magic + bytes(opts)

def dns_encode_name(name: str) -> bytes:
    out = bytearray()
    for part in name.strip(".").split("."):
        b = part.encode("ascii")
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)

def dns_query(txid: int, qname: str, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return hdr + dns_encode_name(qname) + struct.pack("!HH", qtype, 1)

def dns_response(txid: int, qname: str, answer_ip: str = None, rcode: int = 0, qtype: int = 1) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    ancount = 1 if (answer_ip and rcode == 0) else 0
    hdr = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    q = dns_encode_name(qname) + struct.pack("!HH", qtype, 1)
    ans = b""
    if ancount:
        ans = struct.pack("!HHHIH", 0xC00C, qtype, 1, 300, 4) + ip_bytes(answer_ip)
    return hdr + q + ans

def icmp_echo(icmp_type: int, ident: int, seq: int, payload: bytes) -> bytes:
    hdr = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
    csum = checksum(hdr + payload)
    return struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload

def write_pcap(path: str, packets: list):
    with open(path, "wb") as f:
        # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, linktype=1 (Ethernet)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            f.write(raw)

def build_packets():
    pkts = []
    t = 1766208000.000000  # 2025-12-20 baseline epoch
    ip_id = 100

    def add(raw, dt=0.12):
        nonlocal t
        t += dt
        pkts.append((t, raw))

    def next_id():
        nonlocal ip_id
        ip_id += 1
        return ip_id

    # === 1. DHCP DORA Handshake (Discover -> Offer -> Request -> Ack) ===
    xid = 0x3A4F9102
    # Discover
    p = dhcp_payload(1, xid, IP_ZERO, IP_ZERO, IP_ZERO, MAC_CLIENT, 1, hostname="FIN-LAPTOP-09")
    add(eth_frame(MAC_BCAST, MAC_CLIENT, 0x0800, ipv4_packet(IP_ZERO, IP_BCAST, 17, udp_segment(IP_ZERO, IP_BCAST, 68, 67, p), next_id())), 0.0)
    # Offer
    p = dhcp_payload(2, xid, IP_ZERO, IP_CLIENT, IP_GW, MAC_CLIENT, 2, server_id=IP_GW, router=IP_GW, dns=IP_DNS, lease=86400)
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_GW, IP_CLIENT, 17, udp_segment(IP_GW, IP_CLIENT, 67, 68, p), next_id())), 0.035)
    # Request (includes Option 12 Hostname: FIN-LAPTOP-09)
    p = dhcp_payload(1, xid, IP_ZERO, IP_ZERO, IP_ZERO, MAC_CLIENT, 3, hostname="FIN-LAPTOP-09", req_ip=IP_CLIENT, server_id=IP_GW)
    add(eth_frame(MAC_BCAST, MAC_CLIENT, 0x0800, ipv4_packet(IP_ZERO, IP_BCAST, 17, udp_segment(IP_ZERO, IP_BCAST, 68, 67, p), next_id())), 0.028)
    # Ack
    p = dhcp_payload(2, xid, IP_ZERO, IP_CLIENT, IP_GW, MAC_CLIENT, 5, server_id=IP_GW, router=IP_GW, dns=IP_DNS, lease=86400)
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_GW, IP_CLIENT, 17, udp_segment(IP_GW, IP_CLIENT, 67, 68, p), next_id())), 0.024)

    # === 2. Normal ARP Resolution + Suspicious Spoofed Duplicate ARP Reply ===
    # Client asks who has gateway 10.10.1.1
    add(eth_frame(MAC_BCAST, MAC_CLIENT, 0x0806, arp_packet(1, MAC_CLIENT, IP_CLIENT, MAC_ZERO, IP_GW)), 0.45)
    # Legitimate Gateway replies 10.10.1.1 is at 00:1a:2b:3c:4d:01
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0806, arp_packet(2, MAC_GW, IP_GW, MAC_CLIENT, IP_CLIENT)), 0.004)
    # Normal ARP for DNS server 10.10.1.10
    add(eth_frame(MAC_BCAST, MAC_CLIENT, 0x0806, arp_packet(1, MAC_CLIENT, IP_CLIENT, MAC_ZERO, IP_DNS)), 0.30)
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0806, arp_packet(2, bytes.fromhex("001a2b3c4d10"), IP_DNS, MAC_CLIENT, IP_CLIENT)), 0.005)
    # ATTACKER SPOOFED ARP REPLY: claims 10.10.1.1 is at de:ad:be:ef:66:66 -> triggers Wireshark Duplicate IP warning!
    add(eth_frame(MAC_CLIENT, MAC_ATTACK, 0x0806, arp_packet(2, MAC_ATTACK, IP_GW, MAC_CLIENT, IP_CLIENT)), 0.85)
    # Second gratuitous spoofed ARP broadcast reinforcing MitM poison
    add(eth_frame(MAC_BCAST, MAC_ATTACK, 0x0806, arp_packet(2, MAC_ATTACK, IP_GW, MAC_BCAST, IP_GW)), 0.50)

    # === 3. Normal DNS Lookups + Hex-Encoded Exfil Subdomain + NXDOMAIN Burst ===
    dns_normal = [
        (0x1001, "www.emmanuelcorels.com", IP_WEB),
        (0x1002, "intranet.corp.local", IP_INTRANET),
    ]
    for txid, qname, ans_ip in dns_normal:
        q = dns_query(txid, qname)
        add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_DNS, 17, udp_segment(IP_CLIENT, IP_DNS, 51200 + (txid & 0xFF), 53, q), next_id())), 0.40)
        r = dns_response(txid, qname, ans_ip, rcode=0)
        add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_DNS, IP_CLIENT, 17, udp_segment(IP_DNS, IP_CLIENT, 53, 51200 + (txid & 0xFF), r), next_id())), 0.018)

    # Suspicious long hex-encoded DNS exfiltration subdomain ("ACCT_PAYROLL" in hex = 414343545f504159524f4c4c)
    exfil_q = "414343545f504159524f4c4c.exfil-sync.example"
    q = dns_query(0x2001, exfil_q)
    add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_DNS, 17, udp_segment(IP_CLIENT, IP_DNS, 52001, 53, q), next_id())), 0.65)
    r = dns_response(0x2001, exfil_q, IP_C2, rcode=0)
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_DNS, IP_CLIENT, 17, udp_segment(IP_DNS, IP_CLIENT, 53, 52001, r), next_id())), 0.042)

    # NXDOMAIN (rcode == 3) burst — classic DGA / dead C2 hunting signal
    dga_domains = [
        (0x2002, "xk9q2m8v1p.c2-drop.example"),
        (0x2003, "z7w4n6r0tb.c2-drop.example"),
        (0x2004, "q3j8f5c2hy.c2-drop.example"),
    ]
    for txid, qname in dga_domains:
        q = dns_query(txid, qname)
        add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_DNS, 17, udp_segment(IP_CLIENT, IP_DNS, 52100 + (txid & 0xFF), 53, q), next_id())), 0.25)
        r = dns_response(txid, qname, None, rcode=3)
        add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_DNS, IP_CLIENT, 17, udp_segment(IP_DNS, IP_CLIENT, 53, 52100 + (txid & 0xFF), r), next_id())), 0.022)

    # === 4. Normal ICMP Ping (32-byte payload) + Oversized Covert ICMP Tunnel ===
    std_payload = b"abcdefghijklmnopqrstuvwabcdefghi"  # standard 32-byte Windows/lab ping payload
    for seq in (1, 2):
        req = icmp_echo(8, 0x1337, seq, std_payload)
        add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_GW, 1, req, next_id())), 0.50)
        rep = icmp_echo(0, 0x1337, seq, std_payload)
        add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_GW, IP_CLIENT, 1, rep, next_id())), 0.008)

    # Suspicious oversized ICMP Echo Request (128-byte payload) carrying cleartext covert command
    covert_icmp = b"EXFIL_CMD:DUMP_SAM|HOST=FIN-LAPTOP-09|USER=CORP\\jdoe|STAGE=2|" + b"A" * 66
    req = icmp_echo(8, 0x9999, 1, covert_icmp)
    add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_C2, 1, req, next_id())), 0.70)
    rep = icmp_echo(0, 0x9999, 1, b"ACK_EXFIL_READY|CHUNK=01|OK|" + b"B" * 100)
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_C2, IP_CLIENT, 1, rep, next_id())), 0.035)

    # === 5. Normal UDP NTP (port 123) + Covert UDP Port 5555 C2 Heartbeat ===
    ntp_req = bytes([0x1B]) + b"\x00" * 47
    add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_NTP, 17, udp_segment(IP_CLIENT, IP_NTP, 54123, 123, ntp_req), next_id())), 0.45)
    ntp_rep = bytes([0x1C, 0x02, 0x06, 0xEC]) + b"\x00" * 44
    add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_NTP, IP_CLIENT, 17, udp_segment(IP_NTP, IP_CLIENT, 123, 54123, ntp_rep), next_id())), 0.025)

    # Covert high-port UDP 5555 C2 heartbeats
    c2_msgs = [
        b"BEACON|FIN-LAPTOP-09|10.10.1.45|SEQ=1|READY",
        b"BEACON|FIN-LAPTOP-09|10.10.1.45|SEQ=2|TASK=IDLE",
        b"BEACON|FIN-LAPTOP-09|10.10.1.45|SEQ=3|ALIVE",
    ]
    for idx, msg in enumerate(c2_msgs, 1):
        add(eth_frame(MAC_GW, MAC_CLIENT, 0x0800, ipv4_packet(IP_CLIENT, IP_C2, 17, udp_segment(IP_CLIENT, IP_C2, 49800 + idx, 5555, msg), next_id())), 0.60)
        ack = f"C2_ACK|SEQ={idx}|SLEEP=60".encode("ascii")
        add(eth_frame(MAC_CLIENT, MAC_GW, 0x0800, ipv4_packet(IP_C2, IP_CLIENT, 17, udp_segment(IP_C2, IP_CLIENT, 5555, 49800 + idx, ack), next_id())), 0.030)

    return pkts

if __name__ == "__main__":
    out_path = sys.argv[1] if len(sys.argv) > 1 else "lesson06_core_protocols_lab.pcap"
    packets = build_packets()
    write_pcap(out_path, packets)
    print(f"Generated {out_path} with {len(packets)} packets.")
