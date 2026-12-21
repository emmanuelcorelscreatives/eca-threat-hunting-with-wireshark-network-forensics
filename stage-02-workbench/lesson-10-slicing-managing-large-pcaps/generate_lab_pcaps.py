#!/usr/bin/env python3
"""Generate Lesson 10 synthetic multi-sensor enterprise PCAP lab dataset.
Pure Python standard library only (zero third-party dependencies).
Produces:
  - sensor_east.pcap : 15-minute enterprise baseline + 90s C2/exfil burst + SPAN-port duplicates
  - sensor_west.pcap : overlapping 2-minute internal tap with SMB/SSH lateral movement probes
"""
import os
import random
import socket
import struct
import time

random.seed(1042)

PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_eth_ipv4(src_mac: bytes, dst_mac: bytes, src_ip: str, dst_ip: str, proto: int, l4: bytes, ident: int) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    total_len = 20 + len(l4)
    hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    csum = ip_checksum(hdr_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, csum,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + l4


def build_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    return struct.pack("!HHHH", src_port, dst_port, length, 0) + payload


def build_tcp(src_port: int, dst_port: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, 0, 0) + payload


def dns_query(qname: str, txid: int) -> bytes:
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return hdr + labels + struct.pack("!HH", 1, 1)


def write_pcap(path: str, records: list):
    records.sort(key=lambda r: r[0])
    with open(path, "wb") as f:
        f.write(PCAP_GLOBAL_HDR)
        for ts, frame in records:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            if usec >= 1_000_000:
                sec += 1
                usec -= 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)


def main():
    out_dir = os.path.dirname(os.path.abspath(__file__))
    # Anchor at 2026-12-20 09:00:00 local time so capinfos and editcap -A/-B match cleanly
    t0 = time.mktime((2026, 12, 20, 9, 0, 0, 0, 0, -1))

    mac_gw   = b"\x00\x1a\x2b\x00\x00\x01"
    mac_ws1  = b"\x00\x1a\x2b\x10\x20\x11"
    mac_ws2  = b"\x00\x1a\x2b\x10\x20\x22"
    mac_inf  = b"\x00\x1a\x2b\x10\x20\x45"
    mac_srv1 = b"\x00\x1a\x2b\x50\x00\x10"
    mac_srv2 = b"\x00\x1a\x2b\x50\x00\x12"

    # ---- 1. sensor_east.pcap (09:00:00 -> 09:15:00, 900s) ----
    east = []
    ident = 1000

    # Normal enterprise baseline across 15 minutes (900 packets)
    domains = ["intranet.corp.local", "mail.corp.local", "updates.vendor.example", "cdn.docs.example", "api.telemetry.example"]
    hosts = [("10.10.20.11", mac_ws1), ("10.10.20.22", mac_ws2)]
    for i in range(900):
        ts = t0 + i * 1.0 + random.uniform(0.01, 0.45)
        src_ip, src_mac = hosts[i % 2]
        ident += 1
        if i % 3 == 0:
            q = dns_query(domains[i % len(domains)], 0x3000 + i)
            frame = build_eth_ipv4(src_mac, mac_gw, src_ip, "10.10.1.53", 17, build_udp(40000 + (i % 5000), 53, q), ident)
        elif i % 3 == 1:
            payload = f"GET /api/v1/status?node={i} HTTP/1.1\r\nHost: intranet.corp.local\r\n\r\n".encode() + (b"A" * 180)
            frame = build_eth_ipv4(src_mac, mac_gw, src_ip, "93.184.216.34", 6, build_tcp(50000 + (i % 4000), 80, 1000 + i * 200, 1, 0x18, payload), ident)
        else:
            payload = b"\x17\x03\x03\x01\x20" + bytes([(i * 13 + j) & 0xFF for j in range(288)])
            frame = build_eth_ipv4(src_mac, mac_gw, src_ip, "104.18.26.120", 6, build_tcp(52000 + (i % 4000), 443, 5000 + i * 300, 1, 0x18, payload), ident)
        east.append((ts, frame))
        # Inject intentional SPAN-port mirror duplicates on every 5th baseline packet (180 duplicates)
        if i % 5 == 0:
            east.append((ts + 0.000120, frame))

    # Sharp 90-second attacker C2 & Exfiltration burst: 09:06:00 -> 09:07:30 (t0+360 -> t0+450)
    # 320 packets from compromised host 10.10.20.45 -> C2 198.51.100.77:4444
    seq = 100000
    for i in range(320):
        ts = t0 + 360.0 + (i * (88.0 / 320.0)) + random.uniform(0.0, 0.05)
        ident += 1
        if i % 8 == 0:
            q = dns_query(f"exfil-{i:04d}.c2-drop.malicious.example", 0x9000 + i)
            frame = build_eth_ipv4(mac_inf, mac_gw, "10.10.20.45", "10.10.1.53", 17, build_udp(55000 + i, 53, q), ident)
        else:
            payload = f"EXFIL_CHUNK_{i:04d}:".encode() + (b"X" * 1180)
            frame = build_eth_ipv4(mac_inf, mac_gw, "10.10.20.45", "198.51.100.77", 6, build_tcp(49152, 4444, seq, 1, 0x18, payload), ident)
            seq += len(payload)
        east.append((ts, frame))

    east_path = os.path.join(out_dir, "sensor_east.pcap")
    write_pcap(east_path, east)

    # ---- 2. sensor_west.pcap (09:06:15 -> 09:08:15, overlapping internal server VLAN tap) ----
    west = []
    ident = 8000
    for i in range(420):
        ts = t0 + 375.0 + (i * (119.0 / 420.0)) + random.uniform(0.0, 0.04)
        ident += 1
        if i % 2 == 0:
            # Lateral movement SMB probe from 10.10.20.45 -> 10.10.50.10:445
            payload = b"\x00\x00\x00\x55\xfeSMB" + (b"\x00" * 120)
            frame = build_eth_ipv4(mac_inf, mac_srv1, "10.10.20.45", "10.10.50.10", 6, build_tcp(54000 + (i % 100), 445, 2000 + i * 130, 1, 0x18, payload), ident)
        else:
            # Lateral movement SSH brute/probe from 10.10.20.45 -> 10.10.50.12:22
            payload = f"SSH-2.0-OpenSSH_9.6_probe_{i:03d}\r\n".encode() + (b"S" * 64)
            frame = build_eth_ipv4(mac_inf, mac_srv2, "10.10.20.45", "10.10.50.12", 6, build_tcp(56000 + (i % 100), 22, 3000 + i * 96, 1, 0x18, payload), ident)
        west.append((ts, frame))

    west_path = os.path.join(out_dir, "sensor_west.pcap")
    write_pcap(west_path, west)

    print(f"Generated {east_path}: {len(east)} packets ({os.path.getsize(east_path):,} bytes)")
    print(f"Generated {west_path}: {len(west)} packets ({os.path.getsize(west_path):,} bytes)")


if __name__ == "__main__":
    main()
