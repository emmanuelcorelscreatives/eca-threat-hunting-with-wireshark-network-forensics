#!/usr/bin/env python3
"""
Generate Lesson 28 PCAPNG:
Hunting Living-off-the-Land C2, Rogue SOCKS Proxies & Tor/VPN Evasion Traffic
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
"""
import os
import struct
import random
import subprocess
import tempfile
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcapng

random.seed(2828)

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson28_lotl_socks_tor_vpn.pcapng")

MAC_CLIENT = "00:50:56:28:00:40"
MAC_GW     = "00:50:56:28:00:01"
MAC_PIVOT  = "00:50:56:28:00:55"

IP_CLIENT  = "10.10.28.40"
IP_BENIGN  = "198.51.100.10"
IP_PIVOT   = "10.10.28.55"
IP_DB      = "10.10.28.90"
IP_TOR     = "198.51.100.91"
IP_VPN     = "203.0.113.119"
IP_LOTL    = "203.0.113.200"

BASE_TIME = 1766246400.0  # 2025-12-20 16:00:00 UTC

def make_self_signed_der(cn: str, issuer_cn: str = None) -> bytes:
    """Generate a real X.509 DER certificate using openssl so Wireshark/tshark dissects it cleanly."""
    with tempfile.TemporaryDirectory() as td:
        key_p = os.path.join(td, "key.pem")
        cert_p = os.path.join(td, "cert.der")
        subj = f"/CN={cn}"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_p, "-out", cert_p, "-outform", "DER",
            "-days", "30", "-subj", subj
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return open(cert_p, "rb").read()

def tls_record(content_type: int, payload: bytes, version: int = 0x0303) -> bytes:
    return struct.pack("!BHH", content_type, version, len(payload)) + payload

def tls_handshake(hs_type: int, body: bytes) -> bytes:
    return struct.pack("!B", hs_type) + struct.pack("!I", len(body))[1:] + body

def build_client_hello(sni: str, ciphers: list[int], alpn: list[str] = None) -> bytes:
    rnd = bytes(random.getrandbits(8) for _ in range(32))
    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    exts = bytearray()
    if sni:
        sni_b = sni.encode("ascii")
        sni_list = struct.pack("!BH", 0, len(sni_b)) + sni_b
        sni_ext_data = struct.pack("!H", len(sni_list)) + sni_list
        exts += struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    # supported_groups (0x000a)
    sg = struct.pack("!HHH", 4, 0x001d, 0x0017)
    exts += struct.pack("!HH", 0x000a, len(sg)) + sg
    # ec_point_formats (0x000b)
    ecpf = struct.pack("!BB", 1, 0)
    exts += struct.pack("!HH", 0x000b, len(ecpf)) + ecpf
    # signature_algorithms (0x000d)
    sa = struct.pack("!HHHH", 6, 0x0403, 0x0804, 0x0401)
    exts += struct.pack("!HH", 0x000d, len(sa)) + sa
    if alpn:
        alpn_items = b"".join(struct.pack("!B", len(a)) + a.encode() for a in alpn)
        alpn_data = struct.pack("!H", len(alpn_items)) + alpn_items
        exts += struct.pack("!HH", 0x0010, len(alpn_data)) + alpn_data

    body = (
        struct.pack("!H", 0x0303) +
        rnd +
        b"\x00" +  # session id len 0
        struct.pack("!H", len(cipher_bytes)) + cipher_bytes +
        b"\x01\x00" +  # compression null
        struct.pack("!H", len(exts)) + bytes(exts)
    )
    return tls_record(0x16, tls_handshake(0x01, body), version=0x0301)

def build_server_hello_and_cert(cipher: int, cert_der: bytes) -> bytes:
    rnd = bytes(random.getrandbits(8) for _ in range(32))
    sh_body = struct.pack("!H", 0x0303) + rnd + b"\x00" + struct.pack("!HB", cipher, 0x00)
    rec_sh = tls_record(0x16, tls_handshake(0x02, sh_body))

    cert_entry = struct.pack("!I", len(cert_der))[1:] + cert_der
    certs_list = struct.pack("!I", len(cert_entry))[1:] + cert_entry
    rec_cert = tls_record(0x16, tls_handshake(0x0b, certs_list))

    rec_done = tls_record(0x16, tls_handshake(0x0e, b""))
    return rec_sh + rec_cert + rec_done

def build_client_key_finish() -> bytes:
    cke = tls_record(0x16, tls_handshake(0x10, bytes(random.getrandbits(8) for _ in range(66))))
    ccs = tls_record(0x14, b"\x01")
    fin = tls_record(0x16, bytes(random.getrandbits(8) for _ in range(40)))
    return cke + ccs + fin

def build_server_ccs_finish() -> bytes:
    ccs = tls_record(0x14, b"\x01")
    fin = tls_record(0x16, bytes(random.getrandbits(8) for _ in range(40)))
    return ccs + fin

def build_tls_app_data(payload_len: int) -> bytes:
    return tls_record(0x17, bytes(random.getrandbits(8) for _ in range(payload_len)))

class TCPFlow:
    def __init__(self, src_ip, dst_ip, sport, dport, src_mac, dst_mac, start_t):
        self.src_ip, self.dst_ip = src_ip, dst_ip
        self.sport, self.dport = sport, dport
        self.src_mac, self.dst_mac = src_mac, dst_mac
        self.c_seq = random.randint(100000, 900000)
        self.s_seq = random.randint(100000, 900000)
        self.t = start_t
        self.pkts = []

    def _add(self, pkt, dt=0.002):
        self.t += dt
        pkt.time = self.t
        self.pkts.append(pkt)

    def handshake(self):
        p1 = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="S", seq=self.c_seq)
        self._add(p1, 0.0)
        self.c_seq += 1
        p2 = Ether(src=self.dst_mac, dst=self.src_mac)/IP(src=self.dst_ip, dst=self.src_ip)/TCP(sport=self.dport, dport=self.sport, flags="SA", seq=self.s_seq, ack=self.c_seq)
        self._add(p2, 0.012)
        self.s_seq += 1
        p3 = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.c_seq, ack=self.s_seq)
        self._add(p3, 0.003)

    def c2s(self, data: bytes, dt: float = 0.02, mtu: int = 1360):
        first = True
        for i in range(0, len(data), mtu):
            chunk = data[i:i+mtu]
            p = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="PA", seq=self.c_seq, ack=self.s_seq)/Raw(chunk)
            self._add(p, dt if first else 0.001)
            first = False
            self.c_seq += len(chunk)
        ack = Ether(src=self.dst_mac, dst=self.src_mac)/IP(src=self.dst_ip, dst=self.src_ip)/TCP(sport=self.dport, dport=self.sport, flags="A", seq=self.s_seq, ack=self.c_seq)
        self._add(ack, 0.008)

    def s2c(self, data: bytes, dt: float = 0.02, mtu: int = 1360):
        first = True
        for i in range(0, len(data), mtu):
            chunk = data[i:i+mtu]
            p = Ether(src=self.dst_mac, dst=self.src_mac)/IP(src=self.dst_ip, dst=self.src_ip)/TCP(sport=self.dport, dport=self.sport, flags="PA", seq=self.s_seq, ack=self.c_seq)/Raw(chunk)
            self._add(p, dt if first else 0.001)
            first = False
            self.s_seq += len(chunk)
        ack = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.c_seq, ack=self.s_seq)
        self._add(ack, 0.004)

    def close(self, dt=0.05):
        p1 = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="FA", seq=self.c_seq, ack=self.s_seq)
        self._add(p1, dt)
        self.c_seq += 1
        p2 = Ether(src=self.dst_mac, dst=self.src_mac)/IP(src=self.dst_ip, dst=self.src_ip)/TCP(sport=self.dport, dport=self.sport, flags="FA", seq=self.s_seq, ack=self.c_seq)
        self._add(p2, 0.01)
        self.s_seq += 1
        p3 = Ether(src=self.src_mac, dst=self.dst_mac)/IP(src=self.src_ip, dst=self.dst_ip)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.c_seq, ack=self.s_seq)
        self._add(p3, 0.003)

all_packets = []

# =====================================================================
# STREAM 0: BENIGN BASELINE HTTPS (10.10.28.40 -> 198.51.100.10:443)
# Rich 16-cipher browser ClientHello, SNI docs.ecacademy.example, irregular browsing
# =====================================================================
cert_benign = make_self_signed_der("docs.ecacademy.example")
browser_ciphers = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
    0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x00ff
]
f0 = TCPFlow(IP_CLIENT, IP_BENIGN, 51204, 443, MAC_CLIENT, MAC_GW, BASE_TIME + 1.0)
f0.handshake()
f0.c2s(build_client_hello("docs.ecacademy.example", browser_ciphers, ["h2", "http/1.1"]), dt=0.015)
f0.s2c(build_server_hello_and_cert(0xc02f, cert_benign), dt=0.025)
f0.c2s(build_client_key_finish(), dt=0.018)
f0.s2c(build_server_ccs_finish(), dt=0.014)

# Irregular human browsing bursts
browsing_turns = [
    (2.4, 312, 1280),
    (7.9, 196, 1140),
    (19.3, 428, 1320),
    (4.1, 255, 980),
    (28.6, 510, 1290),
    (11.2, 184, 740),
]
for gap, req_sz, resp_sz in browsing_turns:
    f0.c2s(build_tls_app_data(req_sz), dt=gap)
    f0.s2c(build_tls_app_data(resp_sz), dt=0.045)
f0.close(dt=1.5)
all_packets.extend(f0.pkts)

# =====================================================================
# STREAM 1: ROGUE SOCKS5 PROXY PIVOT (10.10.28.40 -> 10.10.28.55:1080)
# Authentic RFC 1928 binary negotiation -> CONNECT 10.10.28.90:5432 + DB exfil
# =====================================================================
f1 = TCPFlow(IP_CLIENT, IP_PIVOT, 52310, 1080, MAC_CLIENT, MAC_PIVOT, BASE_TIME + 4.0)
f1.handshake()
# Client greeting: VER=05, NMETHODS=01, METHOD=00 (No Auth)
f1.c2s(b"\x05\x01\x00", dt=0.010)
# Server choice: VER=05, METHOD=00
f1.s2c(b"\x05\x00", dt=0.008)
# Client CONNECT request: VER=05, CMD=01 (CONNECT), RSV=00, ATYP=01 (IPv4), 10.10.28.90, port 5432 (0x1538)
socks_connect = b"\x05\x01\x00\x01" + bytes([10, 10, 28, 90]) + struct.pack("!H", 5432)
f1.c2s(socks_connect, dt=0.015)
# Server reply: VER=05, REP=00 (Succeeded), RSV=00, ATYP=01, 10.10.28.55, port 54300
socks_reply = b"\x05\x00\x00\x01" + bytes([10, 10, 28, 55]) + struct.pack("!H", 54300)
f1.s2c(socks_reply, dt=0.022)

# Relayed internal PostgreSQL query & bulk table exfiltration through SOCKS5 tunnel
pg_queries = [
    b"SELECT customer_id, full_name, tax_id, iban FROM finance.accounts LIMIT 500;\x00",
    b"SELECT username, password_hash, mfa_seed FROM iam.admin_credentials;\x00",
    b"COPY finance.wire_transfers TO STDOUT WITH CSV HEADER;\x00",
]
for idx, q in enumerate(pg_queries):
    f1.c2s(b"Q" + struct.pack("!I", len(q) + 4) + q, dt=0.45 + idx * 0.3)
    # Bulk exfil chunks returned over SOCKS5
    for _ in range(3):
        exfil_chunk = b"D" + struct.pack("!I", 1180) + bytes(random.getrandbits(8) for _ in range(1176))
        f1.s2c(exfil_chunk, dt=0.04)
f1.close(dt=0.8)
all_packets.extend(f1.pkts)

# =====================================================================
# STREAM 2: TOR RELAY EVASION (10.10.28.40 -> 198.51.100.91:9001)
# Randomized self-signed X.509 cert CN=www.xk94m2vq.com + 586-byte Tor cell TLS records
# =====================================================================
cert_tor = make_self_signed_der("www.xk94m2vq.com")
tor_ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c]
f2 = TCPFlow(IP_CLIENT, IP_TOR, 53418, 9001, MAC_CLIENT, MAC_GW, BASE_TIME + 8.0)
f2.handshake()
f2.c2s(build_client_hello("www.xk94m2vq.com", tor_ciphers), dt=0.014)
f2.s2c(build_server_hello_and_cert(0xc02f, cert_tor), dt=0.035)
f2.c2s(build_client_key_finish(), dt=0.020)
f2.s2c(build_server_ccs_finish(), dt=0.018)

# Fixed Tor cell-sized TLS Application Data bursts (586 bytes = 514-byte Tor cell + TLS record overhead)
for i in range(9):
    f2.c2s(build_tls_app_data(586), dt=1.8 + (i % 3) * 0.25)
    f2.s2c(build_tls_app_data(586), dt=0.065)
f2.close(dt=1.2)
all_packets.extend(f2.pkts)

# =====================================================================
# UDP FLOW: ROGUE OPENVPN TUNNEL (10.10.28.40:51820 <-> 203.0.113.119:1194)
# Authentic OpenVPN UDP P_CONTROL_HARD_RESET_CLIENT_V2 (0x38), SERVER_V2 (0x40), P_DATA_V1 (0x30)
# =====================================================================
vpn_t = BASE_TIME + 20.0
client_sid = b"\x8a\x19\x4c\x7e\x2b\x90\x11\x5f"
server_sid = b"\x3d\xf2\x61\x0a\x88\x44\xc7\x12"

def udp_pkt(src_ip, dst_ip, sport, dport, src_mac, dst_mac, payload, ts):
    p = Ether(src=src_mac, dst=dst_mac)/IP(src=src_ip, dst=dst_ip)/UDP(sport=sport, dport=dport)/Raw(payload)
    p.time = ts
    return p

# 1. P_CONTROL_HARD_RESET_CLIENT_V2: opcode=7 (7<<3=0x38), key_id=0, session_id(8), ack_len(1)=0, pkt_id(4)=0
ovpn_c_reset = b"\x38" + client_sid + b"\x00" + struct.pack("!I", 0)
all_packets.append(udp_pkt(IP_CLIENT, IP_VPN, 51820, 1194, MAC_CLIENT, MAC_GW, ovpn_c_reset, vpn_t))

# 2. P_CONTROL_HARD_RESET_SERVER_V2: opcode=8 (8<<3=0x40), key_id=0, server_sid(8), ack_len=1, ack_pkt_id=0, remote_sid=client_sid, pkt_id=0
vpn_t += 0.042
ovpn_s_reset = b"\x40" + server_sid + b"\x01" + struct.pack("!I", 0) + client_sid + struct.pack("!I", 0)
all_packets.append(udp_pkt(IP_VPN, IP_CLIENT, 1194, 51820, MAC_GW, MAC_CLIENT, ovpn_s_reset, vpn_t))

# 3. P_ACK_V1: opcode=5 (5<<3=0x28), key_id=0, client_sid(8), ack_len=1, ack_pkt_id=0, remote_sid=server_sid
vpn_t += 0.018
ovpn_c_ack = b"\x28" + client_sid + b"\x01" + struct.pack("!I", 0) + server_sid
all_packets.append(udp_pkt(IP_CLIENT, IP_VPN, 51820, 1194, MAC_CLIENT, MAC_GW, ovpn_c_ack, vpn_t))

# 4. P_DATA_V1 encrypted tunnel traffic: opcode=6 (6<<3=0x30), key_id=0, encrypted data
vpn_sizes = [248, 312, 512, 464, 624, 288, 544, 392]
for sz in vpn_sizes:
    vpn_t += 2.35
    c_data = b"\x30" + bytes(random.getrandbits(8) for _ in range(sz))
    all_packets.append(udp_pkt(IP_CLIENT, IP_VPN, 51820, 1194, MAC_CLIENT, MAC_GW, c_data, vpn_t))
    vpn_t += 0.055
    s_data = b"\x30" + bytes(random.getrandbits(8) for _ in range(sz + 64))
    all_packets.append(udp_pkt(IP_VPN, IP_CLIENT, 1194, 51820, MAC_GW, MAC_CLIENT, s_data, vpn_t))

# =====================================================================
# STREAM 3: LIVING-OFF-THE-LAND CLOUD API C2 (10.10.28.40 -> 203.0.113.200:443)
# SNI api.cloudnotes-sync.example, minimal 4-cipher non-browser TLS, ~15.0s rhythmic beacons
# =====================================================================
cert_lotl = make_self_signed_der("api.cloudnotes-sync.example")
minimal_ciphers = [0xc02f, 0xc030, 0x009c, 0x009d]  # Only 4 ciphers -> non-browser implant!
f3 = TCPFlow(IP_CLIENT, IP_LOTL, 54522, 443, MAC_CLIENT, MAC_GW, BASE_TIME + 12.0)
f3.handshake()
f3.c2s(build_client_hello("api.cloudnotes-sync.example", minimal_ciphers), dt=0.014)
f3.s2c(build_server_hello_and_cert(0xc02f, cert_lotl), dt=0.028)
f3.c2s(build_client_key_finish(), dt=0.016)
f3.s2c(build_server_ccs_finish(), dt=0.015)

# 10 rhythmic fixed-interval (~15.0s) TLS Application Data beacon check-ins
jitters = [0.02, -0.03, 0.04, -0.02, 0.01, -0.04, 0.03, -0.01, 0.02, -0.02]
for j in jitters:
    f3.c2s(build_tls_app_data(118), dt=15.0 + j)
    f3.s2c(build_tls_app_data(164), dt=0.042)
f3.close(dt=0.9)
all_packets.extend(f3.pkts)

# Sort chronologically by timestamp
all_packets.sort(key=lambda p: float(p.time))
os.makedirs(os.path.dirname(OUT_PCAP), exist_ok=True)
wrpcapng(OUT_PCAP, all_packets)
print(f"WROTE {OUT_PCAP} ({len(all_packets)} packets)")
