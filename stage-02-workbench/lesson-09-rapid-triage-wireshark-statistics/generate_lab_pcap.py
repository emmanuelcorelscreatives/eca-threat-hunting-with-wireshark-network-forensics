#!/usr/bin/env python3
"""
Lesson 9 Lab PCAP Generator — Rapid Triage with Wireshark Statistics
Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark Mastery

Generates lesson09_rapid_triage_lab.pcap (~280 packets, 35s span, synthetic & defensive):
1. Normal enterprise baseline across 4 workstations (10.20.5.11 - 10.20.5.14):
   - Standard DNS queries (UDP/53) to 10.20.5.2
   - Internal HTTP intranet browsing (TCP/80) to 10.20.5.10
   - Normal HTTPS/TLS traffic (TCP/443) to corporate cloud IPs (172.217.16.14, 140.82.121.6)
2. Anomalous top-talker exfiltration flow (10.20.5.33 -> 203.0.113.99:8443):
   - Massive outbound asymmetric byte volume (~95 KB A->B vs ~2 KB B->A) peaking at t=15..25s
   - Jumps straight to #1 when sorting Conversations by Bytes and spikes I/O Graphs!
3. Unexpected protocol anomalies (jump out immediately in Protocol Hierarchy):
   - Cleartext Telnet (TCP/23) from 10.20.5.33 -> 10.20.5.10
   - Oversized ICMP Echo tunneling payloads (10.20.5.33 <-> 198.51.100.44, 800-byte payloads)
4. Bursting lateral scanner endpoint (10.20.5.77):
   - 48 rapid 1-packet TCP SYN probes across 10.20.5.10..25 on ports 22, 445, 3389 (t=5..12s)
   - Jumps to the top when sorting Endpoints/Conversations by Packets despite tiny byte count!
"""
import struct, socket, os, base64

PCAP_GLOBAL_HDR = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

def mac_bytes(m):
    return bytes(int(x, 16) for x in m.split(":"))

def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def eth_ipv4(src_mac, dst_mac, src_ip, dst_ip, proto, payload, ip_id=0x1234):
    total_len = 20 + len(payload)
    hdr0 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, proto, 0,
                       socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    cs = checksum(hdr0)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, proto, cs,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    eth = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", 0x0800)
    return eth + ip_hdr + payload

def udp_seg(src_ip, dst_ip, sport, dport, payload):
    ulen = 8 + len(payload)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, 17, ulen)
    hdr0 = struct.pack("!HHHH", sport, dport, ulen, 0)
    cs = checksum(pseudo + hdr0 + payload) or 0xffff
    return struct.pack("!HHHH", sport, dport, ulen, cs) + payload

def tcp_seg(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b"", win=64240):
    hdr0 = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, win, 0, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, 6, len(hdr0) + len(payload))
    cs = checksum(pseudo + hdr0 + payload)
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, win, cs, 0) + payload

def icmp_echo(icmp_type, ident, seq, payload):
    hdr0 = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
    cs = checksum(hdr0 + payload)
    return struct.pack("!BBHHH", icmp_type, 0, cs, ident, seq) + payload

def dns_encode_name(name):
    out = b""
    for part in name.split("."):
        out += bytes([len(part)]) + part.encode()
    return out + b"\x00"

def dns_query(txid, qname, qtype=1):
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = dns_encode_name(qname) + struct.pack("!HH", qtype, 1)
    return hdr + q

def dns_response_a(txid, qname, ip_str):
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    q = dns_encode_name(qname) + struct.pack("!HH", 1, 1)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(ip_str)
    return hdr + q + ans

def tls_client_hello(sni):
    sni_b = sni.encode()
    sni_ext = struct.pack("!HHBH", 0x0000, len(sni_b) + 5, 0x00, len(sni_b)) + sni_b
    sni_ext = struct.pack("!H", len(sni_b) + 3) + sni_ext[4:]
    sni_ext_full = struct.pack("!HH", 0x0000, len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03" + bytes(range(32)) + b"\x00"
        + struct.pack("!H", 4) + b"\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack("!H", len(sni_ext_full)) + sni_ext_full
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def tls_app_data(size, seed=0x41):
    body = bytes([(seed + i * 7) % 256 for i in range(size)])
    return b"\x17\x03\x03" + struct.pack("!H", len(body)) + body

MACS = {
    "10.20.5.1":  "00:1a:2b:00:00:01",  # Gateway
    "10.20.5.2":  "00:1a:2b:00:00:02",  # DNS Server
    "10.20.5.10": "00:1a:2b:00:00:10",  # Internal Intranet/App Server
    "10.20.5.11": "00:1a:2b:00:00:11",  # Workstation 1
    "10.20.5.12": "00:1a:2b:00:00:12",  # Workstation 2
    "10.20.5.13": "00:1a:2b:00:00:13",  # Workstation 3
    "10.20.5.14": "00:1a:2b:00:00:14",  # Workstation 4
    "10.20.5.33": "00:1a:2b:00:00:33",  # Compromised Host (Exfil + Telnet + ICMP Tunnel)
    "10.20.5.77": "00:1a:2b:00:00:77",  # Lateral Scanner Host
}
def mac_for(ip):
    return MACS.get(ip, MACS["10.20.5.1"])

def build_pcap(out_path):
    records = []  # list of (rel_time_sec, frame_bytes)
    ip_id = [0x1000]
    def add_pkt(t, src, dst, proto, payload):
        ip_id[0] = (ip_id[0] + 1) & 0xffff
        frame = eth_ipv4(mac_for(src), mac_for(dst), src, dst, proto, payload, ip_id[0])
        records.append((t, frame))

    def add_tcp_handshake(t, c, s, sport, dport, seq_c=1000, seq_s=5000):
        add_pkt(t,        c, s, 6, tcp_seg(c, s, sport, dport, seq_c, 0, 0x02))
        add_pkt(t + 0.02, s, c, 6, tcp_seg(s, c, dport, sport, seq_s, seq_c + 1, 0x12))
        add_pkt(t + 0.04, c, s, 6, tcp_seg(c, s, sport, dport, seq_c + 1, seq_s + 1, 0x10))
        return seq_c + 1, seq_s + 1

    # ------------------------------------------------------------------
    # 1. Normal Baseline Traffic (t = 0.2s .. 34.0s)
    # ------------------------------------------------------------------
    dns_cases = [
        (0.20, "10.20.5.11", 51001, 0x1001, "intranet.corp.local", "10.20.5.10"),
        (1.10, "10.20.5.12", 51002, 0x1002, "mail.corp.local",     "10.20.5.10"),
        (2.40, "10.20.5.13", 51003, 0x1003, "updates.ubuntu.com",  "172.217.16.14"),
        (3.80, "10.20.5.14", 51004, 0x1004, "api.github.com",      "140.82.121.6"),
        (12.2, "10.20.5.11", 51005, 0x1005, "docs.corp.local",     "10.20.5.10"),
        (26.5, "10.20.5.12", 51006, 0x1006, "status.cloud.corp",   "172.217.16.14"),
        (30.1, "10.20.5.13", 51007, 0x1007, "hr.corp.local",       "10.20.5.10"),
        (33.2, "10.20.5.14", 51008, 0x1008, "cdn.corp.local",      "140.82.121.6"),
    ]
    for t, ws, sp, tx, dom, ans in dns_cases:
        add_pkt(t,        ws, "10.20.5.2", 17, udp_seg(ws, "10.20.5.2", sp, 53, dns_query(tx, dom)))
        add_pkt(t + 0.03, "10.20.5.2", ws, 17, udp_seg("10.20.5.2", ws, 53, sp, dns_response_a(tx, dom, ans)))

    # Normal internal HTTP intranet sessions (4 workstations -> 10.20.5.10:80)
    http_sessions = [
        (0.50, "10.20.5.11", 52101, "/dashboard"),
        (3.10, "10.20.5.12", 52102, "/handbook"),
        (13.0, "10.20.5.13", 52103, "/announcements"),
        (28.0, "10.20.5.14", 52104, "/directory"),
    ]
    for t, ws, sp, path in http_sessions:
        sc, ss = add_tcp_handshake(t, ws, "10.20.5.10", sp, 80)
        req = f"GET {path} HTTP/1.1\r\nHost: intranet.corp.local\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode()
        resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 180\r\n\r\n" + (b"<html><body>Corporate Portal Content</body></html>" * 3)
        add_pkt(t + 0.08, ws, "10.20.5.10", 6, tcp_seg(ws, "10.20.5.10", sp, 80, sc, ss, 0x18, req))
        sc += len(req)
        add_pkt(t + 0.14, "10.20.5.10", ws, 6, tcp_seg("10.20.5.10", ws, 80, sp, ss, sc, 0x18, resp))
        ss += len(resp)
        add_pkt(t + 0.18, ws, "10.20.5.10", 6, tcp_seg(ws, "10.20.5.10", sp, 80, sc, ss, 0x11))

    # Normal HTTPS/TLS sessions to corporate cloud
    tls_sessions = [
        (1.60, "10.20.5.11", "172.217.16.14", 53101, "updates.ubuntu.com"),
        (4.20, "10.20.5.13", "140.82.121.6",  53102, "api.github.com"),
        (14.0, "10.20.5.12", "172.217.16.14", 53103, "status.cloud.corp"),
        (29.0, "10.20.5.14", "140.82.121.6",  53104, "cdn.corp.local"),
    ]
    for t, ws, dst, sp, sni in tls_sessions:
        sc, ss = add_tcp_handshake(t, ws, dst, sp, 443)
        ch = tls_client_hello(sni)
        add_pkt(t + 0.08, ws, dst, 6, tcp_seg(ws, dst, sp, 443, sc, ss, 0x18, ch))
        sc += len(ch)
        for k in range(3):
            ad_c = tls_app_data(280, seed=0x20 + k)
            ad_s = tls_app_data(640, seed=0x50 + k)
            add_pkt(t + 0.25 + k * 0.4, ws, dst, 6, tcp_seg(ws, dst, sp, 443, sc, ss, 0x18, ad_c))
            sc += len(ad_c)
            add_pkt(t + 0.35 + k * 0.4, dst, ws, 6, tcp_seg(dst, ws, 443, sp, ss, sc, 0x18, ad_s))
            ss += len(ad_s)

    # ------------------------------------------------------------------
    # 2. Lateral SYN Scanner Endpoint (10.20.5.77) at t = 5.2s .. 11.8s
    #    48 tiny SYN probes + 24 RST-ACKs = high packet count, tiny bytes!
    # ------------------------------------------------------------------
    t_scan = 5.20
    sport_scan = 41000
    for host_oct in range(10, 26):  # 16 internal hosts
        target = f"10.20.5.{host_oct}"
        for dport in (22, 445, 3389):
            sport_scan += 1
            add_pkt(t_scan, "10.20.5.77", target, 6, tcp_seg("10.20.5.77", target, sport_scan, dport, 90000 + sport_scan, 0, 0x02))
            if host_oct % 2 == 0:
                add_pkt(t_scan + 0.015, target, "10.20.5.77", 6, tcp_seg(target, "10.20.5.77", dport, sport_scan, 0, 90001 + sport_scan, 0x14))
            t_scan += 0.13

    # ------------------------------------------------------------------
    # 3. Unexpected Protocol Anomalies (Cleartext Telnet + Large ICMP Tunnel)
    # ------------------------------------------------------------------
    # 3a. Cleartext Telnet (TCP/23) from 10.20.5.33 -> 10.20.5.10 at t = 12.6s
    sc, ss = add_tcp_handshake(12.60, "10.20.5.33", "10.20.5.10", 54200, 23)
    telnet_msgs = [
        (True,  b"\xff\xfd\x01\xff\xfd\x03"),
        (False, b"\xff\xfb\x01\xff\xfb\x03\r\nEnterprise App Server Login: "),
        (True,  b"svc_backup\r\n"),
        (False, b"Password: "),
        (True,  b"Winter2026!Lab\r\n"),
        (False, b"Welcome svc_backup$ "),
        (True,  b"tar -czf /tmp/finance_q4.tgz /srv/finance\r\n"),
    ]
    tt = 12.75
    for from_c, msg in telnet_msgs:
        if from_c:
            add_pkt(tt, "10.20.5.33", "10.20.5.10", 6, tcp_seg("10.20.5.33", "10.20.5.10", 54200, 23, sc, ss, 0x18, msg))
            sc += len(msg)
        else:
            add_pkt(tt, "10.20.5.10", "10.20.5.33", 6, tcp_seg("10.20.5.10", "10.20.5.33", 23, 54200, ss, sc, 0x18, msg))
            ss += len(msg)
        tt += 0.22

    # 3b. Oversized ICMP Tunneling (800-byte Echo payloads) 10.20.5.33 <-> 198.51.100.44 at t = 25.5..31.5s
    for seq in range(1, 9):
        t_ic = 25.5 + (seq - 1) * 0.75
        chunk = base64.b64encode(f"EXFIL-ICMP-BEACON-SEQ-{seq:02d}|HOST=WKSTN33|DATA=".encode()).ljust(800, b"X")
        reply = base64.b64encode(f"C2-ACK-SEQ-{seq:02d}|NEXT=HOLD".encode()).ljust(800, b"Y")
        add_pkt(t_ic,        "10.20.5.33",    "198.51.100.44", 1, icmp_echo(8, 0x1337, seq, chunk))
        add_pkt(t_ic + 0.06, "198.51.100.44", "10.20.5.33",    1, icmp_echo(0, 0x1337, seq, reply))

    # ------------------------------------------------------------------
    # 4. Massive Asymmetric Exfiltration Top-Talker (10.20.5.33 -> 203.0.113.99:8443)
    #    t = 15.2s .. 24.4s -> ~95 KB outbound A->B, ~2 KB inbound B->A!
    # ------------------------------------------------------------------
    sc, ss = add_tcp_handshake(15.20, "10.20.5.33", "203.0.113.99", 55843, 8443, seq_c=100000, seq_s=200000)
    t_ex = 15.30
    for blk in range(65):
        payload = (f"FINANCE_Q4_ARCHIVE_BLK_{blk:03d}_".encode() + bytes([(blk * 19 + j) % 256 for j in range(1370)]))
        add_pkt(t_ex, "10.20.5.33", "203.0.113.99", 6, tcp_seg("10.20.5.33", "203.0.113.99", 55843, 8443, sc, ss, 0x18, payload))
        sc += len(payload)
        if blk % 2 == 0:
            add_pkt(t_ex + 0.03, "203.0.113.99", "10.20.5.33", 6, tcp_seg("203.0.113.99", "10.20.5.33", 8443, 55843, ss, sc, 0x10))
        t_ex += 0.135
    add_pkt(t_ex + 0.05, "10.20.5.33", "203.0.113.99", 6, tcp_seg("10.20.5.33", "203.0.113.99", 55843, 8443, sc, ss, 0x11))
    add_pkt(t_ex + 0.09, "203.0.113.99", "10.20.5.33", 6, tcp_seg("203.0.113.99", "10.20.5.33", 8443, 55843, ss, sc + 1, 0x11))

    # Sort strictly by timestamp and write PCAP
    records.sort(key=lambda r: r[0])
    base_ts = 1797750000  # Dec 20, 2026 synthetic lab epoch
    with open(out_path, "wb") as f:
        f.write(PCAP_GLOBAL_HDR)
        for rel_t, frame in records:
            ts_sec = base_ts + int(rel_t)
            ts_usec = int(round((rel_t - int(rel_t)) * 1_000_000))
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            f.write(frame)
    print(f"WROTE {out_path} ({len(records)} packets, span {records[-1][0]:.2f}s)")

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson09_rapid_triage_lab.pcap")
    build_pcap(out)
