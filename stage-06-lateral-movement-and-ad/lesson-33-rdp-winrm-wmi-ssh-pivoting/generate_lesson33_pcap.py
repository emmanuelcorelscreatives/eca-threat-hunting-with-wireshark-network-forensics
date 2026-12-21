#!/usr/bin/env python3
"""
Generate authentic enterprise multi-segment lateral pivoting PCAPNG for Lesson 33:
  lesson33_lateral_pivoting.pcapng
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 33: Investigating RDP, WinRM, WMI & SSH Pivoting Across Internal Segments
Pure Python standard library (zero external dependencies).

Topology (3 internal VLANs):
  Workstation VLAN (10.20.10.0/24):
    - 10.20.10.12  ADMIN-PAW-12  (Authorized Privileged Access Workstation)
    - 10.20.10.45  WKSTN-FIN-45  (Compromised Finance Workstation)
  DMZ / Jump Segment (10.20.50.0/24):
    - 10.20.50.10  JUMP-OPS-01   (Bastion / Jump Host)
    - 10.20.50.25  APP-ERP-01    (Enterprise Application Server)
  Restricted Server / Vault Segment (10.20.90.0/24):
    - 10.20.90.10  DC-01         (Domain Controller / Internal DNS)
    - 10.20.90.15  BKP-SRV-01    (Backup Server)
    - 10.20.90.40  DB-PROD-01    (Linux Production Database Server)

Pivoting Chain:
  Baseline: 10.20.10.12 -> 10.20.50.10 (TCP 3389 RDP, mstshash=ops.admin) [Authorized PAW]
  Hop 1:    10.20.10.45 -> 10.20.50.10 (TCP 3389 RDP, mstshash=svc_bkp)   [Unauthorized Finance -> Jump]
  Hop 2:    10.20.50.10 -> 10.20.50.25 (TCP 5985 WinRM POST /wsman SOAP)  [Jump -> App Server]
  Hop 3:    10.20.50.25 -> 10.20.90.15 (TCP 135 DCE/RPC + TCP 49672 WMI)  [App -> Backup Server]
  Hop 4:    10.20.50.10 -> 10.20.90.40 (TCP 22 SSHv2 + Port-Fwd Tunnel)   [Jump -> Linux DB Server]
"""
import base64
import hashlib
import os
import socket
import struct
import uuid

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson33_lateral_pivoting.pcapng")

MAC = {
    "10.20.10.12": bytes.fromhex("005056100012"),
    "10.20.10.45": bytes.fromhex("005056100045"),
    "10.20.50.10": bytes.fromhex("005056500010"),
    "10.20.50.25": bytes.fromhex("005056500025"),
    "10.20.90.10": bytes.fromhex("005056900010"),
    "10.20.90.15": bytes.fromhex("005056900015"),
    "10.20.90.40": bytes.fromhex("005056900040"),
}

def det_bytes(seed: str, length: int) -> bytes:
    out = b""
    i = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    return out[:length]

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

ip_id_counter = 1000

def build_eth_ipv4(src_ip: str, dst_ip: str, proto: int, l4: bytes) -> bytes:
    global ip_id_counter
    ip_id_counter = (ip_id_counter + 1) & 0xFFFF
    s_b = socket.inet_aton(src_ip)
    d_b = socket.inet_aton(dst_ip)
    total_len = 20 + len(l4)
    hdr_no_ck = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id_counter, 0x4000, 64, proto, 0, s_b, d_b)
    ck = ip_checksum(hdr_no_ck)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id_counter, 0x4000, 64, proto, ck, s_b, d_b)
    eth_hdr = MAC[dst_ip] + MAC[src_ip] + struct.pack("!H", 0x0800)
    return eth_hdr + ip_hdr + l4

def build_tcp_frame(src_ip: str, sport: int, dst_ip: str, dport: int, seq: int, ack: int, flags: int, window: int, payload: bytes = b"") -> bytes:
    s_b = socket.inet_aton(src_ip)
    d_b = socket.inet_aton(dst_ip)
    tcp_no_ck = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, window, 0, 0)
    pseudo = struct.pack("!4s4sBBH", s_b, d_b, 0, 6, 20 + len(payload))
    ck = ip_checksum(pseudo + tcp_no_ck + payload)
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, window, ck, 0)
    return build_eth_ipv4(src_ip, dst_ip, 6, tcp_hdr + payload)

def build_udp_frame(src_ip: str, sport: int, dst_ip: str, dport: int, payload: bytes) -> bytes:
    s_b = socket.inet_aton(src_ip)
    d_b = socket.inet_aton(dst_ip)
    ulen = 8 + len(payload)
    udp_no_ck = struct.pack("!HHHH", sport, dport, ulen, 0)
    pseudo = struct.pack("!4s4sBBH", s_b, d_b, 0, 17, ulen)
    ck = ip_checksum(pseudo + udp_no_ck + payload) or 0xFFFF
    udp_hdr = struct.pack("!HHHH", sport, dport, ulen, ck)
    return build_eth_ipv4(src_ip, dst_ip, 17, udp_hdr + payload)

def dns_encode_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".")) + b"\x00"

def build_dns_query(txid: int, qname: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = dns_encode_name(qname) + struct.pack("!HH", 1, 1)
    return hdr + q

def build_dns_response(txid: int, qname: str, ans_ip: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8580, 1, 1, 0, 0)
    q = dns_encode_name(qname) + struct.pack("!HH", 1, 1)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ans_ip)
    return hdr + q + ans

# PCAPNG writer
def pad4(b: bytes) -> bytes:
    r = len(b) % 4
    return b + (b"\x00" * (4 - r) if r else b"")

def pcapng_block(btype: int, body: bytes) -> bytes:
    body = pad4(body)
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

def write_pcapng(path: str, frames: list[tuple[float, bytes]]):
    shb = pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = pcapng_block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    chunks = [shb, idb]
    for ts, raw in frames:
        us = int(round(ts * 1_000_000))
        ts_hi = (us >> 32) & 0xFFFFFFFF
        ts_lo = us & 0xFFFFFFFF
        epb_body = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(raw), len(raw)) + pad4(raw)
        chunks.append(pcapng_block(0x00000006, epb_body))
    with open(path, "wb") as f:
        for c in chunks:
            f.write(c)

# TCP Flags
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

BASE_TS = 1797800400.0  # 2026-12-20 21:00:00 UTC
cur_ts = BASE_TS
frames: list[tuple[float, bytes]] = []

def emit(raw: bytes, dt: float = 0.015):
    global cur_ts
    cur_ts += dt
    frames.append((cur_ts, raw))

class TCPStream:
    def __init__(self, c_ip, c_port, s_ip, s_port, c_seq=100000, s_seq=500000):
        self.c_ip, self.c_port = c_ip, c_port
        self.s_ip, self.s_port = s_ip, s_port
        self.c_seq, self.s_seq = c_seq, s_seq

    def handshake(self, dt=0.012):
        emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, 0, SYN, 64240), dt)
        self.c_seq += 1
        emit(build_tcp_frame(self.s_ip, self.s_port, self.c_ip, self.c_port, self.s_seq, self.c_seq, SYN | ACK, 65535), 0.008)
        self.s_seq += 1
        emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, self.s_seq, ACK, 64240), 0.004)

    def c2s(self, payload: bytes, dt=0.025, ack_back=True):
        emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, self.s_seq, PSH | ACK, 64240, payload), dt)
        self.c_seq += len(payload)
        if ack_back:
            emit(build_tcp_frame(self.s_ip, self.s_port, self.c_ip, self.c_port, self.s_seq, self.c_seq, ACK, 65535), 0.005)

    def s2c(self, payload: bytes, dt=0.025, ack_back=True):
        emit(build_tcp_frame(self.s_ip, self.s_port, self.c_ip, self.c_port, self.s_seq, self.c_seq, PSH | ACK, 65535, payload), dt)
        self.s_seq += len(payload)
        if ack_back:
            emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, self.s_seq, ACK, 64240), 0.005)

    def close(self, dt=0.04):
        emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, self.s_seq, FIN | ACK, 64240), dt)
        self.c_seq += 1
        emit(build_tcp_frame(self.s_ip, self.s_port, self.c_ip, self.c_port, self.s_seq, self.c_seq, FIN | ACK, 65535), 0.008)
        self.s_seq += 1
        emit(build_tcp_frame(self.c_ip, self.c_port, self.s_ip, self.s_port, self.c_seq, self.s_seq, ACK, 64240), 0.005)

def dns_lookup(c_ip, sport, qname, ans_ip, txid, dt=0.25):
    emit(build_udp_frame(c_ip, sport, "10.20.90.10", 53, build_dns_query(txid, qname)), dt)
    emit(build_udp_frame("10.20.90.10", 53, c_ip, sport, build_dns_response(txid, qname, ans_ip)), 0.009)

# --- Protocol Builders ---
def build_rdp_x224_cr(username: str) -> bytes:
    cookie = f"Cookie: mstshash={username}\r\n".encode("ascii")
    neg_req = struct.pack("<BBHI", 0x01, 0x00, 8, 0x00000003)  # SSL | HYBRID (NLA)
    cotp_body = b"\xe0\x00\x00\x00\x00\x00" + cookie + neg_req
    cotp = struct.pack("!B", len(cotp_body)) + cotp_body
    tpkt = struct.pack("!BBH", 3, 0, 4 + len(cotp))
    return tpkt + cotp

def build_rdp_x224_cc(selected_proto=0x00000002) -> bytes:
    neg_rsp = struct.pack("<BBHI", 0x02, 0x00, 8, selected_proto)
    cotp_body = b"\xd0\x00\x00\x12\x34\x00" + neg_rsp
    cotp = struct.pack("!B", len(cotp_body)) + cotp_body
    tpkt = struct.pack("!BBH", 3, 0, 4 + len(cotp))
    return tpkt + cotp

def build_tls_client_hello(sni: str, seed: str) -> bytes:
    sni_b = sni.encode("ascii")
    sni_ext_data = struct.pack("!HBH", len(sni_b) + 3, 0, len(sni_b)) + sni_b
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    exts = struct.pack("!H", len(sni_ext)) + sni_ext
    ciphers = struct.pack("!HHH", 4, 0xc02f, 0xc030)
    body = b"\x03\x03" + det_bytes(seed + ":ch", 32) + b"\x00" + ciphers + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def build_tls_server_hello(seed: str) -> bytes:
    body = b"\x03\x03" + det_bytes(seed + ":sh", 32) + b"\x00" + struct.pack("!H", 0xc02f) + b"\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

def build_tls_app_data(length: int, seed: str) -> bytes:
    payload = det_bytes(seed, length)
    return b"\x17\x03\x03" + struct.pack("!H", len(payload)) + payload

def build_dcerpc_bind(call_id: int, iface_uuid: str, ver_major=0, ver_minor=0) -> bytes:
    u_if = uuid.UUID(iface_uuid).bytes_le
    u_ndr = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le
    ctx_item = (
        struct.pack("<HBB", 0, 1, 0) +
        u_if + struct.pack("<HH", ver_major, ver_minor) +
        u_ndr + struct.pack("<I", 2)
    )
    body = struct.pack("<HHI", 4280, 4280, 0) + struct.pack("<BBBB", 1, 0, 0, 0) + ctx_item
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 11, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id)
    return hdr + body

def build_dcerpc_bind_ack(call_id: int, sec_port: str) -> bytes:
    port_b = sec_port.encode("ascii") + b"\x00"
    sec_addr = struct.pack("<H", len(port_b)) + port_b
    pad_len = (4 - (len(sec_addr) % 4)) % 4
    sec_addr += b"\x00" * pad_len
    u_ndr = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le
    res_list = struct.pack("<BBBB", 1, 0, 0, 0) + struct.pack("<HH", 0, 0) + u_ndr + struct.pack("<I", 2)
    body = struct.pack("<HHI", 4280, 4280, 0x00001234) + sec_addr + res_list
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 12, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id)
    return hdr + body

def build_dcerpc_request(call_id: int, opnum: int, stub: bytes) -> bytes:
    # Real Windows WMI/DCOM uses Packet Privacy (auth_type=10 NTLMSSP, auth_level=6)
    pad = (4 - (len(stub) % 4)) % 4
    stub_padded = stub + (b"\x00" * pad)
    auth_val = det_bytes(f"dcerpc_req_{call_id}", 16)
    auth_hdr = struct.pack("<BBBB I", 10, 6, pad, 0, 1) + auth_val
    body = struct.pack("<IHH", len(stub_padded), 0, opnum) + stub_padded + auth_hdr
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 0, 0x03, b"\x10\x00\x00\x00", frag_len, len(auth_val), call_id)
    return hdr + body

def build_dcerpc_response(call_id: int, stub: bytes) -> bytes:
    pad = (4 - (len(stub) % 4)) % 4
    stub_padded = stub + (b"\x00" * pad)
    auth_val = det_bytes(f"dcerpc_rsp_{call_id}", 16)
    auth_hdr = struct.pack("<BBBB I", 10, 6, pad, 0, 1) + auth_val
    body = struct.pack("<IHBB", len(stub_padded), 0, 0, 0) + stub_padded + auth_hdr
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 2, 0x03, b"\x10\x00\x00\x00", frag_len, len(auth_val), call_id)
    return hdr + body

def build_ssh_kexinit(seed: str) -> bytes:
    def namelist(s: str) -> bytes:
        b = s.encode("ascii")
        return struct.pack("!I", len(b)) + b
    payload = (
        b"\x14" + det_bytes(seed + ":cookie", 16) +
        namelist("curve25519-sha256,ecdh-sha2-nistp256") +
        namelist("ssh-ed25519,rsa-sha2-512") +
        namelist("chacha20-poly1305@openssh.com,aes256-gcm@openssh.com") +
        namelist("chacha20-poly1305@openssh.com,aes256-gcm@openssh.com") +
        namelist("umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com") +
        namelist("umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com") +
        namelist("none") + namelist("none") +
        namelist("") + namelist("") +
        b"\x00" + struct.pack("!I", 0)
    )
    rem = (5 + len(payload)) % 8
    pad_len = (8 - rem) % 8
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    return struct.pack("!IB", pkt_len, pad_len) + payload + det_bytes(seed + ":pad", pad_len)

def build_ssh_encrypted(payload_len: int, seed: str) -> bytes:
    return det_bytes(seed, payload_len)

# ==============================================================================
# 1. BASELINE: Authorized Admin PAW (10.20.10.12) -> Jump Host (10.20.50.10) RDP
# ==============================================================================
dns_lookup("10.20.10.12", 50112, "jump-ops-01.corp.local", "10.20.50.10", 0x1001, dt=0.10)
rdp_legit = TCPStream("10.20.10.12", 50441, "10.20.50.10", 3389, c_seq=110000, s_seq=510000)
rdp_legit.handshake(dt=0.30)
rdp_legit.c2s(build_rdp_x224_cr("ops.admin"), dt=0.03)
rdp_legit.s2c(build_rdp_x224_cc(0x00000002), dt=0.02)
rdp_legit.c2s(build_tls_client_hello("jump-ops-01.corp.local", "rdp1"), dt=0.02)
rdp_legit.s2c(build_tls_server_hello("rdp1"), dt=0.02)
for i, sz in enumerate((240, 512, 320, 640)):
    rdp_legit.c2s(build_tls_app_data(sz, f"rdp1c{i}"), dt=0.12)
    rdp_legit.s2c(build_tls_app_data(sz + 180, f"rdp1s{i}"), dt=0.09)
rdp_legit.close(dt=0.25)

# ==============================================================================
# 2. HOP 1: Unauthorized RDP Pivot — Finance WKSTN (10.20.10.45) -> Jump (10.20.50.10)
# ==============================================================================
dns_lookup("10.20.10.45", 51204, "jump-ops-01.corp.local", "10.20.50.10", 0x2001, dt=1.80)
rdp_pivot = TCPStream("10.20.10.45", 51488, "10.20.50.10", 3389, c_seq=210000, s_seq=610000)
rdp_pivot.handshake(dt=0.18)
rdp_pivot.c2s(build_rdp_x224_cr("svc_bkp"), dt=0.03)
rdp_pivot.s2c(build_rdp_x224_cc(0x00000002), dt=0.02)
rdp_pivot.c2s(build_tls_client_hello("jump-ops-01.corp.local", "rdp2"), dt=0.02)
rdp_pivot.s2c(build_tls_server_hello("rdp2"), dt=0.02)
for i, sz in enumerate((384, 720, 496, 896, 612, 940)):
    rdp_pivot.c2s(build_tls_app_data(sz, f"rdp2c{i}"), dt=0.15)
    rdp_pivot.s2c(build_tls_app_data(sz + 240, f"rdp2s{i}"), dt=0.11)

# ==============================================================================
# 3. HOP 2: WinRM Pivot — Jump Host (10.20.50.10) -> App Server (10.20.50.25:5985)
# ==============================================================================
dns_lookup("10.20.50.10", 52010, "app-erp-01.corp.local", "10.20.50.25", 0x3001, dt=2.40)
winrm = TCPStream("10.20.50.10", 51420, "10.20.50.25", 5985, c_seq=310000, s_seq=710000)
winrm.handshake(dt=0.15)

def http_post(host, uri, body_str, action_hdr):
    body = body_str.encode("utf-8")
    hdr = (
        f"POST {uri} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: Microsoft WinRM Client\r\n"
        f"Content-Type: application/soap+xml;charset=UTF-8\r\n"
        f"X-WinRM-Action: {action_hdr}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: Keep-Alive\r\n\r\n"
    ).encode("ascii")
    return hdr + body

def http_ok(body_str):
    body = body_str.encode("utf-8")
    hdr = (
        f"HTTP/1.1 200 OK\r\n"
        f"Server: Microsoft-HTTPAPI/2.0\r\n"
        f"Content-Type: application/soap+xml;charset=UTF-8\r\n"
        f"Content-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")
    return hdr + body

ps_cmd = "whoami /all; hostname; nltest /dclist:corp.local"
ps_b64 = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")

soap_create = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">'
    '<s:Header><wsa:To>http://10.20.50.25:5985/wsman</wsa:To>'
    '<wsman:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsman:ResourceURI>'
    '<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</wsa:Action></s:Header>'
    '<s:Body><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    '<rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams>'
    '</rsp:Shell></s:Body></s:Envelope>'
)
soap_create_resp = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    '<s:Body><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    '<rsp:ShellId>7F4A2B1C-8D9E-4F01-A234-56789ABCDEF0</rsp:ShellId>'
    '</rsp:Shell></s:Body></s:Envelope>'
)
soap_cmd = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    '<s:Header><wsa:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</wsa:Action></s:Header>'
    '<s:Body><rsp:CommandLine xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    '<rsp:Command>powershell.exe</rsp:Command>'
    f'<rsp:Arguments>-nop -w hidden -enc {ps_b64}</rsp:Arguments>'
    '</rsp:CommandLine></s:Body></s:Envelope>'
)
soap_cmd_resp = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    '<s:Body><rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    '<rsp:CommandId>A1B2C3D4-1122-3344-5566-778899AABBCC</rsp:CommandId>'
    '</rsp:CommandResponse></s:Body></s:Envelope>'
)
soap_recv = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    '<s:Header><wsa:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</wsa:Action></s:Header>'
    '<s:Body><rsp:Receive xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    '<rsp:DesiredStream CommandId="A1B2C3D4-1122-3344-5566-778899AABBCC">stdout stderr</rsp:DesiredStream>'
    '</rsp:Receive></s:Body></s:Envelope>'
)
stdout_b64 = base64.b64encode(b"corp\\svc_bkp\nAPP-ERP-01\nDC-01.corp.local\n").decode("ascii")
soap_recv_resp = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    '<s:Body><rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    f'<rsp:Stream Name="stdout">{stdout_b64}</rsp:Stream>'
    '</rsp:ReceiveResponse></s:Body></s:Envelope>'
)

winrm.c2s(http_post("10.20.50.25:5985", "/wsman", soap_create, "Create"), dt=0.05)
winrm.s2c(http_ok(soap_create_resp), dt=0.08)
winrm.c2s(http_post("10.20.50.25:5985", "/wsman", soap_cmd, "Command"), dt=0.14)
winrm.s2c(http_ok(soap_cmd_resp), dt=0.10)
winrm.c2s(http_post("10.20.50.25:5985", "/wsman", soap_recv, "Receive"), dt=0.16)
winrm.s2c(http_ok(soap_recv_resp), dt=0.12)
winrm.close(dt=0.20)

# ==============================================================================
# 4. HOP 3: WMI / DCOM Pivot — App Server (10.20.50.25) -> Backup (10.20.90.15)
#           TCP 135 (DCE/RPC IRemoteSCMActivator) + Dynamic RPC TCP 49672
# ==============================================================================
dns_lookup("10.20.50.25", 52711, "bkp-srv-01.corp.local", "10.20.90.15", 0x4001, dt=2.10)
epm = TCPStream("10.20.50.25", 52814, "10.20.90.15", 135, c_seq=410000, s_seq=810000)
epm.handshake(dt=0.14)
epm.c2s(build_dcerpc_bind(1, "000001a0-0000-0000-c000-000000000046", 0, 0), dt=0.03)
epm.s2c(build_dcerpc_bind_ack(1, "135"), dt=0.02)
epm.c2s(build_dcerpc_bind(2, "e1af8308-5d1f-11c9-91a4-08002b14a0fa", 3, 0), dt=0.04)
epm.s2c(build_dcerpc_bind_ack(2, "135"), dt=0.02)
epm.close(dt=0.06)

wmi_dyn = TCPStream("10.20.50.25", 52816, "10.20.90.15", 49672, c_seq=420000, s_seq=820000)
wmi_dyn.handshake(dt=0.08)
wmi_dyn.c2s(build_dcerpc_bind(1, "f309ad18-d86a-11d0-a075-00c04fb68820", 0, 0), dt=0.03)
wmi_dyn.s2c(build_dcerpc_bind_ack(1, "49672"), dt=0.02)
wmi_dyn.c2s(build_dcerpc_bind(2, "9556dc99-828c-11cf-a37e-00aa003240c7", 0, 0), dt=0.04)
wmi_dyn.s2c(build_dcerpc_bind_ack(2, "49672"), dt=0.02)
wmi_stub_req = b"WMI_EXEC_STUB:ROOT\\CIMV2:Win32_Process.Create:cmd.exe /c vssadmin list shadows" + b"\x00" * 16
wmi_stub_rsp = b"WMI_EXEC_RESP:ReturnValue=0:ProcessId=4812" + b"\x00" * 12
wmi_dyn.c2s(build_dcerpc_request(3, 24, wmi_stub_req), dt=0.05)
wmi_dyn.s2c(build_dcerpc_response(3, wmi_stub_rsp), dt=0.06)
wmi_dyn.close(dt=0.18)

# ==============================================================================
# 5. HOP 4: SSH Pivot & Port-Forwarding Tunnel — Jump (10.20.50.10) -> Linux DB (10.20.90.40:22)
# ==============================================================================
dns_lookup("10.20.50.10", 53810, "db-prod-01.corp.local", "10.20.90.40", 0x5001, dt=2.00)
ssh = TCPStream("10.20.50.10", 53904, "10.20.90.40", 22, c_seq=510000, s_seq=910000)
ssh.handshake(dt=0.15)
ssh.s2c(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n", dt=0.03)
ssh.c2s(b"SSH-2.0-OpenSSH_9.6p1\r\n", dt=0.02)
def build_ssh_newkeys(seed: str) -> bytes:
    # SSH_MSG_NEWKEYS (21): 1 byte payload + 10 bytes padding -> pkt_len=11, total=16 bytes
    return struct.pack("!IB", 12, 10) + b"\x15" + det_bytes(seed + ":nk", 10)

ssh.c2s(build_ssh_kexinit("ssh_c"), dt=0.03)
ssh.s2c(build_ssh_kexinit("ssh_s"), dt=0.03)
ssh.c2s(build_ssh_newkeys("ssh_c"), dt=0.02)
ssh.s2c(build_ssh_newkeys("ssh_s"), dt=0.02)
tunnel_pairs = [
    (84, 84), (148, 212), (96, 532), (112, 1044), (96, 1380),
    (128, 1380), (96, 1380), (144, 1380), (96, 1120), (160, 896),
    (84, 84), (192, 1380), (96, 1380), (128, 1380), (96, 768),
    (84, 84), (112, 640), (96, 480)
]
for i, (c_sz, s_sz) in enumerate(tunnel_pairs):
    ssh.c2s(build_ssh_encrypted(c_sz, f"sshc{i}"), dt=0.11, ack_back=False)
    ssh.s2c(build_ssh_encrypted(s_sz, f"sshs{i}"), dt=0.08, ack_back=True)
ssh.close(dt=0.35)

# Close long-lived attacker RDP session
rdp_pivot.close(dt=0.40)

write_pcapng(OUT_PCAP, frames)
print(f"Wrote {OUT_PCAP} ({len(frames)} frames, {os.path.getsize(OUT_PCAP)} bytes)")
