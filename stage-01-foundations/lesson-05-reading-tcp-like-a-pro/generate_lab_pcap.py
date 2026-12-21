#!/usr/bin/env python3
"""Generate lesson05_tcp_anatomy_lab.pcap for Emmanuel Corels Academy.
Pure-Python PCAP generator (zero external dependencies) creating 4 realistic TCP streams:
  Stream 0: Clean HTTP GET / 200 OK session (3-way handshake, PSH+ACK data, FIN+ACK teardown)
  Stream 1: Connection to closed port 4444 immediately rejected with RST, ACK
  Stream 2: File sync on port 8080 with simulated packet loss -> Duplicate ACK + TCP Retransmission
  Stream 3: Suspicious cleartext TCP C2 & exfiltration on port 9001 (Follow TCP Stream demo)
"""
import os, socket, struct, sys

# TCP Flags
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20

def checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))

def build_tcp_frame(
    src_mac: str, dst_mac: str,
    src_ip: str, dst_ip: str,
    src_port: int, dst_port: int,
    seq: int, ack: int, flags: int,
    payload: bytes = b"",
    window: int = 64240,
    ip_id: int = 1,
    ttl: int = 64,
) -> bytes:
    eth = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", 0x0800)

    # TCP header (20 bytes, no options)
    data_offset = (5 << 4)
    tcp_hdr_no_csum = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        data_offset, flags, window, 0, 0
    )
    src_ip_b = socket.inet_aton(src_ip)
    dst_ip_b = socket.inet_aton(dst_ip)
    tcp_len = len(tcp_hdr_no_csum) + len(payload)
    pseudo = src_ip_b + dst_ip_b + struct.pack("!BBH", 0, 6, tcp_len)
    tcp_csum = checksum(pseudo + tcp_hdr_no_csum + payload)
    tcp_hdr = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        data_offset, flags, window, tcp_csum, 0
    )

    # IPv4 header (20 bytes)
    total_len = 20 + tcp_len
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, ttl, 6, 0, src_ip_b, dst_ip_b
    )
    ip_csum = checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ip_id & 0xFFFF, 0x4000, ttl, 6, ip_csum, src_ip_b, dst_ip_b
    )
    return eth + ip_hdr + tcp_hdr + payload

class PcapWriter:
    def __init__(self, path: str):
        self.f = open(path, "wb")
        # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.ip_id = 1000

    def write(self, ts: float, frame: bytes):
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        self.f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        self.f.write(frame)

    def next_id(self) -> int:
        self.ip_id += 1
        return self.ip_id

    def close(self):
        self.f.close()

def generate(out_path: str):
    w = PcapWriter(out_path)
    t0 = 1766208000.000000  # Base timestamp
    t = t0

    MAC_WS   = "00:1a:2b:3c:4d:15"
    MAC_WEB  = "00:1a:2b:3c:4d:10"
    MAC_SRV  = "00:1a:2b:3c:4d:25"
    MAC_FILE = "00:1a:2b:3c:4d:30"
    MAC_GW   = "00:1a:2b:3c:4d:01"

    IP_WS   = "10.10.20.15"
    IP_WEB  = "10.10.50.10"
    IP_SRV  = "10.10.50.25"
    IP_FILE = "10.10.50.30"
    IP_C2   = "198.51.100.77"

    def emit(dt, sm, dm, si, di, sp, dp, seq, ack, fl, payload=b"", ttl=64):
        nonlocal t
        t += dt
        fr = build_tcp_frame(sm, dm, si, di, sp, dp, seq, ack, fl, payload, ip_id=w.next_id(), ttl=ttl)
        w.write(t, fr)

    # =========================================================================
    # STREAM 0: Normal HTTP GET / 200 OK session (port 80)
    # =========================================================================
    c0_seq, s0_seq = 100000, 500000
    sp0, dp0 = 52140, 80
    # 3-way handshake
    emit(0.000, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, 0, SYN)
    c0_seq += 1
    emit(0.004, MAC_WEB, MAC_WS, IP_WEB, IP_WS, dp0, sp0, s0_seq, c0_seq, SYN | ACK)
    s0_seq += 1
    emit(0.002, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, s0_seq, ACK)
    # HTTP GET
    req0 = (
        b"GET /portal/status HTTP/1.1\r\n"
        b"Host: intranet.ecacademy.local\r\n"
        b"User-Agent: Mozilla/5.0\r\n\r\n"
    )
    emit(0.015, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, s0_seq, PSH | ACK, req0)
    c0_seq += len(req0)
    emit(0.003, MAC_WEB, MAC_WS, IP_WEB, IP_WS, dp0, sp0, s0_seq, c0_seq, ACK)
    # HTTP 200 OK
    resp0 = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 23\r\n\r\n"
        b"Portal status: HEALTHY\n"
    )
    emit(0.018, MAC_WEB, MAC_WS, IP_WEB, IP_WS, dp0, sp0, s0_seq, c0_seq, PSH | ACK, resp0)
    s0_seq += len(resp0)
    emit(0.002, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, s0_seq, ACK)
    # Clean 4-way FIN teardown
    emit(0.050, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, s0_seq, FIN | ACK)
    c0_seq += 1
    emit(0.003, MAC_WEB, MAC_WS, IP_WEB, IP_WS, dp0, sp0, s0_seq, c0_seq, ACK)
    emit(0.004, MAC_WEB, MAC_WS, IP_WEB, IP_WS, dp0, sp0, s0_seq, c0_seq, FIN | ACK)
    s0_seq += 1
    emit(0.002, MAC_WS, MAC_WEB, IP_WS, IP_WEB, sp0, dp0, c0_seq, s0_seq, ACK)

    # =========================================================================
    # STREAM 1: Closed port 4444 -> immediate RST, ACK
    # =========================================================================
    c1_seq = 200000
    sp1, dp1 = 52141, 4444
    emit(0.450, MAC_WS, MAC_SRV, IP_WS, IP_SRV, sp1, dp1, c1_seq, 0, SYN)
    emit(0.003, MAC_SRV, MAC_WS, IP_SRV, IP_WS, dp1, sp1, 0, c1_seq + 1, RST | ACK)

    # =========================================================================
    # STREAM 2: Simulated packet loss -> Duplicate ACK + TCP Retransmission
    # =========================================================================
    c2_seq, s2_seq = 300000, 700000
    sp2, dp2 = 52142, 8080
    # 3-way handshake
    emit(0.500, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, 0, SYN)
    c2_seq += 1
    emit(0.005, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, c2_seq, SYN | ACK)
    s2_seq += 1
    emit(0.002, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, ACK)

    chunk1 = b"SYNC_CHUNK_01:backup_header_ok\n"
    chunk2 = b"SYNC_CHUNK_02:manifest_part_02\n"
    chunk3 = b"SYNC_CHUNK_03:ledger_records_3\n"
    chunk4 = b"SYNC_CHUNK_04:checksum_verify4\n"

    # Chunk 1 delivered & ACKed
    emit(0.020, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, PSH | ACK, chunk1)
    c2_seq += len(chunk1)
    ack_after_c1 = c2_seq
    emit(0.004, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, ack_after_c1, ACK)

    # Chunk 2 sent (captured at sender, lost downstream)
    seq_c2 = c2_seq
    emit(0.015, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, seq_c2, s2_seq, PSH | ACK, chunk2)
    c2_seq += len(chunk2)

    # Chunk 3 & Chunk 4 arrive out of order -> Server sends Duplicate ACKs for ack_after_c1
    emit(0.012, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, PSH | ACK, chunk3)
    c2_seq += len(chunk3)
    emit(0.004, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, ack_after_c1, ACK)  # Dup ACK #1
    emit(0.010, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, PSH | ACK, chunk4)
    c2_seq += len(chunk4)
    emit(0.004, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, ack_after_c1, ACK)  # Dup ACK #2

    # Sender retransmits Chunk 2 after timeout/dup-acks
    emit(0.210, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, seq_c2, s2_seq, PSH | ACK, chunk2)
    # Server now ACKs everything cumulatively up to c2_seq
    emit(0.005, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, c2_seq, ACK)
    # Clean teardown
    emit(0.040, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, FIN | ACK)
    c2_seq += 1
    emit(0.003, MAC_FILE, MAC_WS, IP_FILE, IP_WS, dp2, sp2, s2_seq, c2_seq, FIN | ACK)
    s2_seq += 1
    emit(0.002, MAC_WS, MAC_FILE, IP_WS, IP_FILE, sp2, dp2, c2_seq, s2_seq, ACK)

    # =========================================================================
    # STREAM 3: Suspicious cleartext TCP C2 / Exfiltration on port 9001
    # =========================================================================
    c3_seq, s3_seq = 400000, 900000
    sp3, dp3 = 52199, 9001
    # 3-way handshake
    emit(0.650, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, 0, SYN)
    c3_seq += 1
    emit(0.028, MAC_GW, MAC_WS, IP_C2, IP_WS, dp3, sp3, s3_seq, c3_seq, SYN | ACK, ttl=52)
    s3_seq += 1
    emit(0.002, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, s3_seq, ACK)

    exchanges = [
        ("c", b"BEACON host=WS-FIN-04 user=finance_ops os=ubuntu24\n"),
        ("s", b"CMD: whoami\n"),
        ("c", b"OUT: corp\\finance_ops\n"),
        ("s", b"CMD: hostname\n"),
        ("c", b"OUT: WS-FIN-04.ecacademy.local\n"),
        ("s", b"CMD: stage_summary\n"),
        ("c", b"exfil_chunk=HR_Q4_SUMMARY|records=142|status=staged\n"),
        ("s", b"ACK_RECV sleep=300\n"),
    ]
    for side, data in exchanges:
        if side == "c":
            emit(0.085, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, s3_seq, PSH | ACK, data)
            c3_seq += len(data)
            emit(0.026, MAC_GW, MAC_WS, IP_C2, IP_WS, dp3, sp3, s3_seq, c3_seq, ACK, ttl=52)
        else:
            emit(0.110, MAC_GW, MAC_WS, IP_C2, IP_WS, dp3, sp3, s3_seq, c3_seq, PSH | ACK, data, ttl=52)
            s3_seq += len(data)
            emit(0.003, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, s3_seq, ACK)

    # Close C2 session
    emit(0.090, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, s3_seq, FIN | ACK)
    c3_seq += 1
    emit(0.026, MAC_GW, MAC_WS, IP_C2, IP_WS, dp3, sp3, s3_seq, c3_seq, FIN | ACK, ttl=52)
    s3_seq += 1
    emit(0.002, MAC_WS, MAC_GW, IP_WS, IP_C2, sp3, dp3, c3_seq, s3_seq, ACK)

    w.close()
    print(f"Generated {out_path} ({os.path.getsize(out_path)} bytes)")

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "lesson05_tcp_anatomy_lab.pcap"
    generate(out)
