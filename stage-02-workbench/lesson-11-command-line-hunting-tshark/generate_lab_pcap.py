#!/usr/bin/env python3
"""Generate synthetic multi-protocol incident PCAP for Lesson 11:
Command-Line Threat Hunting with tshark: Field Extraction, Aggregations & Fast IOC Sweeps.
Pure Python standard library only (zero third-party dependencies).
"""
import os, socket, struct

PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def l4_checksum(src_ip: bytes, dst_ip: bytes, proto: int, payload: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, proto, len(payload))
    return ip_checksum(pseudo + payload)

def build_eth(src_mac: bytes, dst_mac: bytes, ethertype: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype)

def build_ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    src_b = socket.inet_aton(src)
    dst_b = socket.inet_aton(dst)
    ver_ihl = 0x45
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", ver_ihl, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, 0, src_b, dst_b)
    chk = ip_checksum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s", ver_ihl, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, chk, src_b, dst_b)
    return hdr + payload

def build_udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    chk = l4_checksum(socket.inet_aton(src), socket.inet_aton(dst), 17, hdr + payload)
    if chk == 0:
        chk = 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, chk) + payload

def build_tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    data_offset = 5 << 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, data_offset, flags, 65535, 0, 0)
    chk = l4_checksum(socket.inet_aton(src), socket.inet_aton(dst), 6, hdr + payload)
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, data_offset, flags, 65535, chk, 0)
    return hdr + payload

def encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"

def build_dns_query(txid: int, domain: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = encode_dns_name(domain) + struct.pack("!HH", 1, 1)
    return hdr + q

def build_dns_response(txid: int, domain: str, answer_ip: str) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = encode_dns_name(domain) + struct.pack("!HH", 1, 1)
    ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(answer_ip)
    return hdr + q + ans

def build_tls_client_hello(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    # Server Name Indication extension (type 0x0000)
    sni_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(ext_sni)) + ext_sni

    client_version = b"\x03\x03"  # TLS 1.2
    random_bytes = bytes((i * 17 + 3) & 0xFF for i in range(32))
    session_id = b"\x00"
    cipher_suites = struct.pack("!HHH", 4, 0xC02F, 0x009C)
    comp_methods = b"\x01\x00"
    body = client_version + random_bytes + session_id + cipher_suites + comp_methods + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record

MACS = {
    "10.30.12.11": b"\x00\x11\x22\x33\x00\x11",
    "10.30.12.15": b"\x00\x11\x22\x33\x00\x15",
    "10.30.12.22": b"\x00\x11\x22\x33\x00\x22",
    "10.30.12.31": b"\x00\x11\x22\x33\x00\x31",
    "10.30.12.44": b"\x00\x11\x22\x33\x00\x44",
    "10.30.12.53": b"\x00\x11\x22\x33\x00\x53",
    "gw":          b"\x00\xaa\xbb\xcc\xdd\x01",
}

def mac_for(ip: str) -> bytes:
    return MACS.get(ip, MACS["gw"])

class PcapWriter:
    def __init__(self, path: str, start_ts: float = 1766221200.0):
        self.path = path
        self.ts = start_ts
        self.ident = 100
        self.records = []

    def add(self, src: str, dst: str, proto: int, l4: bytes, dt: float = 0.08):
        self.ts += dt
        self.ident += 1
        frame = build_eth(mac_for(src), mac_for(dst)) + build_ipv4(src, dst, proto, l4, self.ident)
        sec = int(self.ts)
        usec = int((self.ts - sec) * 1_000_000)
        self.records.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame)

    def add_dns(self, src: str, domain: str, ans_ip: str, sport: int, txid: int, dt: float = 0.35):
        q = build_dns_query(txid, domain)
        self.add(src, "10.30.12.53", 17, build_udp(src, "10.30.12.53", sport, 53, q), dt=dt)
        r = build_dns_response(txid, domain, ans_ip)
        self.add("10.30.12.53", src, 17, build_udp("10.30.12.53", src, 53, sport, r), dt=0.015)

    def add_http(self, src: str, dst: str, sport: int, dport: int, method: str, uri: str, host: str, ua: str, body: str = "", dt: float = 0.45):
        c_seq = 1000
        s_seq = 5000
        # 3-way handshake
        self.add(src, dst, 6, build_tcp(src, dst, sport, dport, c_seq, 0, 0x02), dt=dt)
        self.add(dst, src, 6, build_tcp(dst, src, dport, sport, s_seq, c_seq + 1, 0x12), dt=0.012)
        c_seq += 1; s_seq += 1
        self.add(src, dst, 6, build_tcp(src, dst, sport, dport, c_seq, s_seq, 0x10), dt=0.008)
        # HTTP request
        req_str = (
            f"{method} {uri} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {ua}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
        )
        if body:
            req_str += f"Content-Length: {len(body)}\r\n\r\n{body}"
        else:
            req_str += "\r\n"
        req_b = req_str.encode("ascii")
        self.add(src, dst, 6, build_tcp(src, dst, sport, dport, c_seq, s_seq, 0x18, req_b), dt=0.01)
        c_seq += len(req_b)
        # HTTP response
        resp_body = b'{"status":"ok"}'
        resp_b = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + resp_body
        )
        self.add(dst, src, 6, build_tcp(dst, src, dport, sport, s_seq, c_seq, 0x18, resp_b), dt=0.025)
        s_seq += len(resp_b)
        # Teardown
        self.add(src, dst, 6, build_tcp(src, dst, sport, dport, c_seq, s_seq, 0x11), dt=0.01)
        self.add(dst, src, 6, build_tcp(dst, src, dport, sport, s_seq, c_seq + 1, 0x11), dt=0.01)

    def add_tls_sni(self, src: str, dst: str, sport: int, sni: str, dt: float = 0.4):
        c_seq = 2000
        s_seq = 8000
        self.add(src, dst, 6, build_tcp(src, dst, sport, 443, c_seq, 0, 0x02), dt=dt)
        self.add(dst, src, 6, build_tcp(dst, src, 443, sport, s_seq, c_seq + 1, 0x12), dt=0.012)
        c_seq += 1; s_seq += 1
        self.add(src, dst, 6, build_tcp(src, dst, sport, 443, c_seq, s_seq, 0x10), dt=0.008)
        ch = build_tls_client_hello(sni)
        self.add(src, dst, 6, build_tcp(src, dst, sport, 443, c_seq, s_seq, 0x18, ch), dt=0.01)
        c_seq += len(ch)
        self.add(dst, src, 6, build_tcp(dst, src, 443, sport, s_seq, c_seq, 0x10), dt=0.015)

    def save(self):
        with open(self.path, "wb") as f:
            f.write(PCAP_GLOBAL_HDR)
            for rec in self.records:
                f.write(rec)

def main():
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson11_tshark_ioc_hunt.pcap")
    w = PcapWriter(out_path)
    txid = 0x2000
    sport = 51000

    benign_dns = [
        ("10.30.12.11", "intranet.corp.example", "10.30.12.100"),
        ("10.30.12.15", "updates.ubuntu.example", "192.0.2.30"),
        ("10.30.12.22", "cdn.assets.example", "192.0.2.40"),
        ("10.30.12.31", "mail.corp.example", "10.30.12.105"),
        ("10.30.12.11", "docs.emmanuelcorels.example", "192.0.2.10"),
        ("10.30.12.15", "intranet.corp.example", "10.30.12.100"),
        ("10.30.12.22", "portal.corp.example", "192.0.2.30"),
        ("10.30.12.31", "cdn.assets.example", "192.0.2.40"),
        ("10.30.12.11", "updates.ubuntu.example", "192.0.2.30"),
        ("10.30.12.22", "intranet.corp.example", "10.30.12.100"),
        ("10.30.12.15", "mail.corp.example", "10.30.12.105"),
        ("10.30.12.31", "docs.emmanuelcorels.example", "192.0.2.10"),
    ]
    benign_ua = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0"
    benign_http = [
        ("10.30.12.11", "192.0.2.10", 80, "GET", "/index.html", "docs.emmanuelcorels.example", benign_ua, ""),
        ("10.30.12.15", "192.0.2.20", 80, "GET", "/api/status", "intranet.corp.example", benign_ua, ""),
        ("10.30.12.22", "192.0.2.10", 80, "GET", "/static/app.js", "cdn.assets.example", benign_ua, ""),
        ("10.30.12.31", "192.0.2.20", 80, "GET", "/assets/logo.png", "intranet.corp.example", benign_ua, ""),
    ]
    benign_tls = [
        ("10.30.12.11", "192.0.2.30", "portal.corp.example"),
        ("10.30.12.15", "192.0.2.40", "cdn.assets.example"),
        ("10.30.12.22", "192.0.2.30", "updates.ubuntu.example"),
        ("10.30.12.31", "192.0.2.40", "cdn.assets.example"),
        ("10.30.12.11", "192.0.2.30", "portal.corp.example"),
    ]

    # Interleave benign baseline and compromised host 10.30.12.44 activity
    for idx, (src, dom, ans) in enumerate(benign_dns):
        txid += 1; sport += 1
        w.add_dns(src, dom, ans, sport, txid, dt=0.4)
        # Compromised workstation DNS beacon to C2
        txid += 1; sport += 1
        w.add_dns("10.30.12.44", "beacon-sync.evil-telemetry.example", "198.51.100.88", sport, txid, dt=0.25)

    # Extra 6 main C2 DNS beacons (total 18 for beacon-sync.evil-telemetry.example)
    for _ in range(6):
        txid += 1; sport += 1
        w.add_dns("10.30.12.44", "beacon-sync.evil-telemetry.example", "198.51.100.88", sport, txid, dt=0.35)

    # Staged subdomain DNS lookups from 10.30.12.44 (4 subdomains x 2 queries = 8)
    for sub in ["s1-a9f2.evil-telemetry.example", "s2-b4e1.evil-telemetry.example", "s3-c7d0.evil-telemetry.example", "s4-d2a8.evil-telemetry.example"]:
        for _ in range(2):
            txid += 1; sport += 1
            w.add_dns("10.30.12.44", sub, "198.51.100.88", sport, txid, dt=0.3)

    # Benign HTTP requests
    for src, dst, dport, method, uri, host, ua, body in benign_http:
        sport += 1
        w.add_http(src, dst, sport, dport, method, uri, host, ua, body, dt=0.5)

    # Malicious HTTP beaconing & staging from 10.30.12.44 to 198.51.100.88:8080
    mal_http = [
        ("GET",  "/gate/stage2.bin", ""),
        ("POST", "/gate/checkin", "host=WKSTN-44&id=a9f2"),
        ("POST", "/gate/checkin", "host=WKSTN-44&status=ready"),
        ("GET",  "/gate/stage2.bin", ""),
        ("POST", "/gate/checkin", "host=WKSTN-44&task=done"),
    ]
    for method, uri, body in mal_http:
        sport += 1
        w.add_http("10.30.12.44", "198.51.100.88", sport, 8080, method, uri, "198.51.100.88:8080", "PowerShell-Dropper/1.4", body, dt=0.6)

    # Benign TLS ClientHellos
    for src, dst, sni in benign_tls:
        sport += 1
        w.add_tls_sni(src, dst, sport, sni, dt=0.4)

    # Malicious TLS ClientHellos from 10.30.12.44 to 203.0.113.66:443 (9 beacons)
    for _ in range(9):
        sport += 1
        w.add_tls_sni("10.30.12.44", "203.0.113.66", sport, "c2-vault.shadow-ops.example", dt=0.45)

    # Repeated unanswered outbound TCP SYN fallback beacons from 10.30.12.44 to 198.51.100.88:4444 (6 attempts)
    for _ in range(6):
        sport += 1
        w.add("10.30.12.44", "198.51.100.88", 6, build_tcp("10.30.12.44", "198.51.100.88", sport, 4444, 3000, 0, 0x02), dt=0.5)

    w.save()
    print(f"Wrote {out_path} ({len(w.records)} packets, {os.path.getsize(out_path)} bytes)")

if __name__ == "__main__":
    main()
