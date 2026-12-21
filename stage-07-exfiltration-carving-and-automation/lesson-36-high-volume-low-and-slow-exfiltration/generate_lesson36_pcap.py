#!/usr/bin/env python3
"""
Generate Lesson 36 synthetic enterprise PCAP: lesson36_exfiltration_flows.pcapng
Three external TCP/TLS-style tracks from enterprise subnet 10.50.20.0/24:
  Track 0 (Healthy Web Browsing Baseline):  10.50.20.15:52410 -> 198.51.100.20:443
  Track 1 (High-Volume Burst Exfiltration): 10.50.20.40:54812 -> 203.0.113.99:443
  Track 2 (Low-and-Slow Drip Exfiltration): 10.50.20.77:58904 -> 198.51.100.88:8443
All payloads are valid TLS 1.2 Application Data records so tshark reports 0 malformed frames.
"""
import os
import random
import struct
from scapy.all import Ether, IP, TCP, Raw, wrpcapng

rng = random.Random(3600)

GW_MAC = "00:50:56:a1:00:01"
MAC_BASELINE = "00:50:56:a1:20:15"
MAC_DB_SRV   = "00:50:56:a1:20:40"
MAC_RD_WKSTN = "00:50:56:a1:20:77"

BASE_EPOCH = 1766286000.0  # Fixed deterministic timestamp

def tls_app_data(body_len: int) -> bytes:
    """Valid TLS 1.2 Application Data record (0x17 0x03 0x03 + 2-byte length + body)."""
    body = rng.randbytes(body_len)
    return b"\x17\x03\x03" + struct.pack("!H", body_len) + body

class TcpFlow:
    def __init__(self, src_mac, dst_mac, src_ip, dst_ip, sport, dport, t0):
        self.src_mac = src_mac
        self.dst_mac = dst_mac
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.sport = sport
        self.dport = dport
        self.c_seq = rng.randint(100000, 9000000)
        self.s_seq = rng.randint(100000, 9000000)
        self.t = t0
        self.pkts = []
        self._handshake()

    def _emit(self, direction, flags, payload=b"", dt=0.002):
        self.t += dt
        if direction == "c2s":
            p = (Ether(src=self.src_mac, dst=self.dst_mac) /
                 IP(src=self.src_ip, dst=self.dst_ip, ttl=64) /
                 TCP(sport=self.sport, dport=self.dport, seq=self.c_seq, ack=self.s_seq, flags=flags, window=65535))
            if payload:
                p = p / Raw(load=payload)
                self.c_seq += len(payload)
            if "S" in flags or "F" in flags:
                self.c_seq += 1
        else:
            p = (Ether(src=self.dst_mac, dst=self.src_mac) /
                 IP(src=self.dst_ip, dst=self.src_ip, ttl=54) /
                 TCP(sport=self.dport, dport=self.sport, seq=self.s_seq, ack=self.c_seq, flags=flags, window=65535))
            if payload:
                p = p / Raw(load=payload)
                self.s_seq += len(payload)
            if "S" in flags or "F" in flags:
                self.s_seq += 1
        p.time = BASE_EPOCH + self.t
        self.pkts.append(p)

    def _handshake(self):
        self._emit("c2s", "S", dt=0.0)
        self._emit("s2c", "SA", dt=0.018)
        self._emit("c2s", "A", dt=0.003)

    def send_c2s(self, payload, dt=0.005, ack_back=True):
        self._emit("c2s", "PA", payload=payload, dt=dt)
        if ack_back:
            self._emit("s2c", "A", dt=0.014)

    def send_s2c(self, payload, dt=0.005, ack_back=True):
        self._emit("s2c", "PA", payload=payload, dt=dt)
        if ack_back:
            self._emit("c2s", "A", dt=0.003)

    def close(self, dt=0.05):
        self._emit("c2s", "FA", dt=dt)
        self._emit("s2c", "FA", dt=0.016)
        self._emit("c2s", "A", dt=0.003)

all_pkts = []

# =====================================================================
# TRACK 0: Healthy Web Browsing Baseline
# 10.50.20.15:52410 -> 198.51.100.20:443
# Small outbound requests (~1.8 KB), large inbound downloads (~92 KB)
# =====================================================================
f0 = TcpFlow(MAC_BASELINE, GW_MAC, "10.50.20.15", "198.51.100.20", 52410, 443, t0=2.0)
req_sizes = [320, 410, 360, 390, 340]
resp_chunks = [14, 15, 13, 14, 12]  # 68 inbound segments * ~1395 bytes = ~95 KB
for idx, (rq, rc) in enumerate(zip(req_sizes, resp_chunks)):
    f0.send_c2s(tls_app_data(rq), dt=0.8 if idx == 0 else 8.2, ack_back=True)
    for j in range(rc):
        # Ack every 2 segments from client
        f0.send_s2c(tls_app_data(1395), dt=0.004, ack_back=(j % 2 == 1 or j == rc - 1))
f0.close(dt=0.5)
all_pkts.extend(f0.pkts)

# =====================================================================
# TRACK 1: High-Volume Burst Exfiltration
# Compromised DB Server 10.50.20.40:54812 -> 203.0.113.99:443
# Rapid ~12-second outbound flood (~630 KB outbound, ~20 KB inbound ACKs)
# =====================================================================
f1 = TcpFlow(MAC_DB_SRV, GW_MAC, "10.50.20.40", "203.0.113.99", 54812, 443, t0=35.0)
# Tiny initial auth/setup exchange
f1.send_c2s(tls_app_data(240), dt=0.02, ack_back=True)
f1.send_s2c(tls_app_data(180), dt=0.02, ack_back=True)
# 450 full-MTU outbound TLS App Data segments across ~11.8 seconds (~0.026s/seg)
for i in range(450):
    f1.send_c2s(tls_app_data(1395), dt=0.019, ack_back=(i % 2 == 1 or i == 449))
f1.close(dt=0.08)
all_pkts.extend(f1.pkts)

# =====================================================================
# TRACK 2: Low-and-Slow Drip Exfiltration
# Compromised R&D Workstation 10.50.20.77:58904 -> 198.51.100.88:8443
# 18 nearly identical ~4.2 KB outbound chunks on steady 15.0s +/- 0.4s cadence
# Across ~265 seconds (~4.4 minutes), tiny ACKs only -> Ratio > 20:1, CV < 0.05
# =====================================================================
f2 = TcpFlow(MAC_RD_WKSTN, GW_MAC, "10.50.20.77", "198.51.100.88", 58904, 8443, t0=10.0)
jitters = [
    0.0, 0.18, -0.22, 0.12, -0.15, 0.25, -0.19, 0.09, -0.28,
    0.21, -0.11, 0.16, -0.24, 0.14, -0.08, 0.22, -0.17, 0.10
]
chunk_start_t = 10.20
for idx in range(18):
    if idx > 0:
        chunk_start_t += 15.0 + jitters[idx]
    # Jump flow clock cleanly to chunk_start_t
    dt_wait = max(0.05, chunk_start_t - f2.t)
    # 3 segments of 1395 bytes each = 4,200 bytes TLS record payload per chunk
    f2.send_c2s(tls_app_data(1395), dt=dt_wait, ack_back=False)
    f2.send_c2s(tls_app_data(1395), dt=0.004, ack_back=False)
    f2.send_c2s(tls_app_data(1395), dt=0.004, ack_back=True)
f2.close(dt=0.5)
all_pkts.extend(f2.pkts)

# Sort chronologically by packet timestamp
all_pkts.sort(key=lambda p: float(p.time))

out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson36_exfiltration_flows.pcapng")
wrpcapng(out_path, all_pkts)
print(f"Wrote {out_path} ({len(all_pkts)} packets, {os.path.getsize(out_path):,} bytes)")
