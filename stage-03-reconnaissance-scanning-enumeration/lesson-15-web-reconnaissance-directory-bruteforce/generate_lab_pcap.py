#!/usr/bin/env python3
"""
Lesson 15: Web Reconnaissance & Directory Brute-Forcing
Deterministic, 100% synthetic RFC 1918 lab PCAP generator.
"""
import os
from scapy.all import Ether, IP, TCP, Raw, wrpcap

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson15_web_recon_bruteforce.pcap")

SRV_IP  = "192.168.50.10"
SRV_MAC = "00:50:56:aa:10:10"

USER_IP  = "192.168.50.15"
USER_MAC = "00:50:56:aa:10:15"

GOB_IP  = "192.168.50.99"
GOB_MAC = "00:50:56:aa:10:99"

FFUF_IP  = "192.168.50.108"
FFUF_MAC = "00:50:56:aa:10:a8"

pkts = []
base_ts = 1766220000.000  # deterministic epoch

def add_pkt(p, ts):
    p.time = round(ts, 6)
    pkts.append(p)

def http_exchange(cli_mac, cli_ip, cli_port, uri, ua, status_code, status_phrase, body, ts, extra_hdrs=""):
    """Complete deterministic TCP 3-way handshake + HTTP GET + response + FIN/ACK."""
    c_seq = 10000 + (cli_port % 5000)
    s_seq = 50000 + (cli_port % 5000)

    # SYN
    add_pkt(Ether(src=cli_mac, dst=SRV_MAC)/IP(src=cli_ip, dst=SRV_IP, ttl=64)/TCP(sport=cli_port, dport=80, flags="S", seq=c_seq), ts)
    # SYN-ACK
    add_pkt(Ether(src=SRV_MAC, dst=cli_mac)/IP(src=SRV_IP, dst=cli_ip, ttl=64)/TCP(sport=80, dport=cli_port, flags="SA", seq=s_seq, ack=c_seq+1), ts + 0.001)
    # ACK
    add_pkt(Ether(src=cli_mac, dst=SRV_MAC)/IP(src=cli_ip, dst=SRV_IP, ttl=64)/TCP(sport=cli_port, dport=80, flags="A", seq=c_seq+1, ack=s_seq+1), ts + 0.002)

    req = (
        f"GET {uri} HTTP/1.1\r\n"
        f"Host: intranet.ecacademy.local\r\n"
        f"User-Agent: {ua}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode()
    add_pkt(Ether(src=cli_mac, dst=SRV_MAC)/IP(src=cli_ip, dst=SRV_IP, ttl=64)/TCP(sport=cli_port, dport=80, flags="PA", seq=c_seq+1, ack=s_seq+1)/Raw(req), ts + 0.003)

    body_bytes = body.encode()
    resp = (
        f"HTTP/1.1 {status_code} {status_phrase}\r\n"
        f"Server: nginx/1.24.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"{extra_hdrs}"
        f"Connection: close\r\n\r\n"
    ).encode() + body_bytes
    add_pkt(Ether(src=SRV_MAC, dst=cli_mac)/IP(src=SRV_IP, dst=cli_ip, ttl=64)/TCP(sport=80, dport=cli_port, flags="PA", seq=s_seq+1, ack=c_seq+1+len(req))/Raw(resp), ts + 0.006)

    # FIN-ACK teardown
    add_pkt(Ether(src=SRV_MAC, dst=cli_mac)/IP(src=SRV_IP, dst=cli_ip, ttl=64)/TCP(sport=80, dport=cli_port, flags="FA", seq=s_seq+1+len(resp), ack=c_seq+1+len(req)), ts + 0.007)
    add_pkt(Ether(src=cli_mac, dst=SRV_MAC)/IP(src=cli_ip, dst=SRV_IP, ttl=64)/TCP(sport=cli_port, dport=80, flags="FA", seq=c_seq+1+len(req), ack=s_seq+2+len(resp)), ts + 0.008)
    add_pkt(Ether(src=SRV_MAC, dst=cli_mac)/IP(src=SRV_IP, dst=cli_ip, ttl=64)/TCP(sport=80, dport=cli_port, flags="A", seq=s_seq+2+len(resp), ack=c_seq+2+len(req)), ts + 0.009)

# 1. Normal baseline browsing (192.168.50.15) at human intervals (~2.4s to 3.8s apart)
NORMAL_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0"
t = base_ts
normal_reqs = [
    (0.000, "/",                 200, "OK", "<html><title>EC Academy Intranet</title><body>Welcome</body></html>"),
    (2.450, "/assets/style.css", 200, "OK", "body { font-family: sans-serif; background: #0f172a; }"),
    (5.900, "/about",            200, "OK", "<html><body>About EC Academy Lab Portal</body></html>"),
    (9.750, "/contact",          200, "OK", "<html><body>Contact IT Helpdesk: helpdesk@ecacademy.local</body></html>"),
]
port = 51000
for off, uri, code, phrase, body in normal_reqs:
    http_exchange(USER_MAC, USER_IP, port, uri, NORMAL_UA, code, phrase, body, t + off)
    port += 1

# 2. Fast Directory Brute-Force (192.168.50.99) using gobuster/3.6 every ~40ms (28 paths)
GOB_UA = "gobuster/3.6"
gob_start = base_ts + 12.000
gob_paths = [
    ("/secret",                  404, "Not Found",         "404 page not found", ""),
    ("/test",                    404, "Not Found",         "404 page not found", ""),
    ("/old",                     404, "Not Found",         "404 page not found", ""),
    ("/v1",                      404, "Not Found",         "404 page not found", ""),
    ("/console",                 404, "Not Found",         "404 page not found", ""),
    ("/robots.txt",              200, "OK",                "User-agent: *\nDisallow: /admin/\nDisallow: /backup-2026/\nDisallow: /config/\n", ""),
    ("/db",                      404, "Not Found",         "404 page not found", ""),
    ("/staging",                 404, "Not Found",         "404 page not found", ""),
    ("/dev",                     404, "Not Found",         "404 page not found", ""),
    ("/phpmyadmin",              404, "Not Found",         "404 page not found", ""),
    ("/admin",                   301, "Moved Permanently", "Moved to /admin/", "Location: /admin/\r\n"),
    ("/private",                 404, "Not Found",         "404 page not found", ""),
    ("/internal",                404, "Not Found",         "404 page not found", ""),
    ("/debug",                   404, "Not Found",         "404 page not found", ""),
    ("/logs",                    404, "Not Found",         "404 page not found", ""),
    ("/config/",                 403, "Forbidden",         "403 Forbidden: Directory listing denied", ""),
    ("/temp",                    404, "Not Found",         "404 page not found", ""),
    ("/uploads",                 404, "Not Found",         "404 page not found", ""),
    ("/bak",                     404, "Not Found",         "404 page not found", ""),
    ("/.env",                    404, "Not Found",         "404 page not found", ""),
    ("/.htaccess",               403, "Forbidden",         "403 Forbidden: Access denied", ""),
    ("/git",                     404, "Not Found",         "404 page not found", ""),
    ("/portal",                  404, "Not Found",         "404 page not found", ""),
    ("/metrics",                 404, "Not Found",         "404 page not found", ""),
    ("/swagger",                 404, "Not Found",         "404 page not found", ""),
    ("/backup-2026/db_dump.sql", 200, "OK",
     "-- EC Academy Lab Synthetic DB Dump\nCREATE TABLE users (id INT, username VARCHAR(32), role VARCHAR(16));\nINSERT INTO users VALUES (1, 'lab_admin', 'superadmin');\nINSERT INTO users VALUES (2, 'svc_backup', 'operator');\n-- End of synthetic lab dump\n", ""),
    ("/archive",                 404, "Not Found",         "404 page not found", ""),
    ("/status",                  404, "Not Found",         "404 page not found", ""),
]
gport = 52000
for idx, (uri, code, phrase, body, hdr) in enumerate(gob_paths):
    http_exchange(GOB_MAC, GOB_IP, gport + idx, uri, GOB_UA, code, phrase, body, gob_start + idx * 0.040, hdr)

# 3. Stealthier API / Path Fuzzer (192.168.50.108) spoofing Mozilla/5.0 UA every ~150ms (12 paths)
ffuf_start = base_ts + 16.000
ffuf_paths = [
    ("/api/v1/admin",    404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/tokens",   404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/keys",     404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/users",    401, "Unauthorized", "{\"error\":\"bearer_token_required\"}"),
    ("/api/v1/export",   404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/secrets",  404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/config",   404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/health",   200, "OK",           "{\"status\":\"healthy\",\"version\":\"2.4.1\"}"),
    ("/api/v1/internal", 404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/debug",    404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/billing",  404, "Not Found",    "{\"error\":\"not_found\"}"),
    ("/api/v1/backup",   404, "Not Found",    "{\"error\":\"not_found\"}"),
]
fport = 53000
for idx, (uri, code, phrase, body) in enumerate(ffuf_paths):
    http_exchange(FFUF_MAC, FFUF_IP, fport + idx, uri, NORMAL_UA, code, phrase, body, ffuf_start + idx * 0.150)

# Sort packets strictly by timestamp
pkts.sort(key=lambda p: p.time)
wrpcap(OUT_PCAP, pkts)
print(f"WROTE {OUT_PCAP} with {len(pkts)} packets")
