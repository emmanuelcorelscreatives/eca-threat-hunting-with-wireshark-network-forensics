#!/usr/bin/env python3
"""Generate synthetic RFC 1918 lab PCAP for Lesson 14:
Service Fingerprinting, Banner Grabbing & Automated Vulnerability Scanner Noise.
100% deterministic synthetic traffic using scapy.
"""
import os
from scapy.all import Ether, IP, TCP, Raw, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson14_service_fingerprinting.pcap")

MAC_SRV = "00:50:56:aa:10:10"
MAC_WKS = "00:50:56:aa:10:15"
MAC_NMP = "00:50:56:aa:10:99"
MAC_VUL = "00:50:56:aa:10:a5"

IP_SRV = "192.168.50.10"
IP_WKS = "192.168.50.15"
IP_NMP = "192.168.50.99"
IP_VUL = "192.168.50.105"

BASE_T = 1766220000.0
pkts = []

def add(p, t):
    p.time = round(BASE_T + t, 6)
    pkts.append(p)

class TcpStream:
    def __init__(self, c_mac, s_mac, c_ip, s_ip, c_port, s_port, t0, c_isn=100000, s_isn=500000):
        self.c_mac, self.s_mac = c_mac, s_mac
        self.c_ip, self.s_ip = c_ip, s_ip
        self.c_port, self.s_port = c_port, s_port
        self.c_seq = c_isn
        self.s_seq = s_isn
        self.t = t0

    def handshake(self):
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="S", seq=self.c_seq), self.t)
        self.c_seq += 1
        self.t += 0.002
        add(Ether(src=self.s_mac, dst=self.c_mac)/IP(src=self.s_ip, dst=self.c_ip)/TCP(sport=self.s_port, dport=self.c_port, flags="SA", seq=self.s_seq, ack=self.c_seq), self.t)
        self.s_seq += 1
        self.t += 0.002
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="A", seq=self.c_seq, ack=self.s_seq), self.t)
        self.t += 0.004

    def c2s(self, data: bytes, dt=0.005):
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="PA", seq=self.c_seq, ack=self.s_seq)/Raw(load=data), self.t)
        self.c_seq += len(data)
        self.t += dt
        add(Ether(src=self.s_mac, dst=self.c_mac)/IP(src=self.s_ip, dst=self.c_ip)/TCP(sport=self.s_port, dport=self.c_port, flags="A", seq=self.s_seq, ack=self.c_seq), self.t)
        self.t += 0.003

    def s2c(self, data: bytes, dt=0.005):
        add(Ether(src=self.s_mac, dst=self.c_mac)/IP(src=self.s_ip, dst=self.c_ip)/TCP(sport=self.s_port, dport=self.c_port, flags="PA", seq=self.s_seq, ack=self.c_seq)/Raw(load=data), self.t)
        self.s_seq += len(data)
        self.t += dt
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="A", seq=self.c_seq, ack=self.s_seq), self.t)
        self.t += 0.003

    def close_fin(self):
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="FA", seq=self.c_seq, ack=self.s_seq), self.t)
        self.c_seq += 1
        self.t += 0.002
        add(Ether(src=self.s_mac, dst=self.c_mac)/IP(src=self.s_ip, dst=self.c_ip)/TCP(sport=self.s_port, dport=self.c_port, flags="FA", seq=self.s_seq, ack=self.c_seq), self.t)
        self.s_seq += 1
        self.t += 0.002
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="A", seq=self.c_seq, ack=self.s_seq), self.t)

    def close_rst(self):
        add(Ether(src=self.c_mac, dst=self.s_mac)/IP(src=self.c_ip, dst=self.s_ip)/TCP(sport=self.c_port, dport=self.s_port, flags="RA", seq=self.c_seq, ack=self.s_seq), self.t)

def http_req(method, path, ua, ver="HTTP/1.1", conn="keep-alive"):
    return (
        f"{method} {path} {ver}\r\n"
        f"Host: {IP_SRV}\r\n"
        f"User-Agent: {ua}\r\n"
        f"Accept: */*\r\n"
        f"Connection: {conn}\r\n\r\n"
    ).encode()

def http_resp(code, reason, body, extra_headers=None):
    hdrs = [
        f"HTTP/1.1 {code} {reason}",
        "Server: Apache/2.4.57 (Debian)",
        "X-Powered-By: PHP/8.2.10",
        "Content-Type: text/html; charset=UTF-8",
        f"Content-Length: {len(body)}",
    ]
    if extra_headers:
        hdrs.extend(extra_headers)
    return ("\r\n".join(hdrs) + "\r\n\r\n" + body).encode()

# ==============================================================================
# 1. NORMAL BASELINE TRAFFIC (192.168.50.15 -> 192.168.50.10) [t = 0.0s .. 2.6s]
# ==============================================================================
# Stream 0: Legitimate Firefox HTTP browsing
st0 = TcpStream(MAC_WKS, MAC_SRV, IP_WKS, IP_SRV, 51200, 80, t0=0.000, c_isn=100001, s_isn=500001)
st0.handshake()
ua_ff = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
st0.c2s(http_req("GET", "/", ua_ff))
st0.s2c(http_resp(200, "OK", "<html><body><h1>Internal Portal</h1></body></html>"))
st0.t += 0.450
st0.c2s(http_req("GET", "/index.html", ua_ff, conn="close"))
st0.s2c(http_resp(200, "OK", "<html><body><p>Welcome back, analyst.</p></body></html>"))
st0.close_fin()

# Stream 1: Legitimate OpenSSH session (banner exchange + normal encrypted traffic)
st1 = TcpStream(MAC_WKS, MAC_SRV, IP_WKS, IP_SRV, 51204, 22, t0=1.200, c_isn=110001, s_isn=510001)
st1.handshake()
st1.s2c(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
st1.c2s(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
# Simulated encrypted SSH channel packets (non-plaintext binary payload)
st1.c2s(bytes([0x00, 0x00, 0x00, 0x2c, 0x0a, 0x14]) + b"\xaa" * 42, dt=0.05)
st1.s2c(bytes([0x00, 0x00, 0x00, 0x2c, 0x0a, 0x14]) + b"\xbb" * 42, dt=0.05)
st1.t += 0.500
st1.c2s(bytes([0x00, 0x00, 0x00, 0x24, 0x06]) + b"\xcc" * 35, dt=0.04)
st1.s2c(bytes([0x00, 0x00, 0x00, 0x24, 0x06]) + b"\xdd" * 35, dt=0.04)
st1.close_fin()

# ==============================================================================
# 2. SERVICE VERSION FINGERPRINTING & BANNER GRABBING (192.168.50.99) [t = 5.0s .. 7.2s]
# ==============================================================================
# Stream 2: SSH banner grab + Nmap probe + abrupt RST teardown (no auth!)
st2 = TcpStream(MAC_NMP, MAC_SRV, IP_NMP, IP_SRV, 44101, 22, t0=5.000, c_isn=200001, s_isn=600001)
st2.handshake()
st2.s2c(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
st2.c2s(b"SSH-2.0-Nmap\r\n")
st2.close_rst()

# Stream 3: FTP banner grab + SYST & HELP probes + abrupt RST teardown
st3 = TcpStream(MAC_NMP, MAC_SRV, IP_NMP, IP_SRV, 44102, 21, t0=5.400, c_isn=210001, s_isn=610001)
st3.handshake()
st3.s2c(b"220 (vsFTPd 3.0.5)\r\n")
st3.c2s(b"SYST\r\n")
st3.s2c(b"215 UNIX Type: L8\r\n")
st3.c2s(b"HELP\r\n")
st3.s2c(b"214-The following commands are recognized.\r\n214 Help OK.\r\n")
st3.close_rst()

# Stream 4: SMTP banner grab + EHLO nmap.probe + abrupt RST teardown
st4 = TcpStream(MAC_NMP, MAC_SRV, IP_NMP, IP_SRV, 44103, 25, t0=5.850, c_isn=220001, s_isn=620001)
st4.handshake()
st4.s2c(b"220 mail.lab.example ESMTP Postfix (Debian)\r\n")
st4.c2s(b"EHLO nmap.probe\r\n")
st4.s2c(b"250-mail.lab.example\r\n250-PIPELINING\r\n250 SIZE 10240000\r\n")
st4.close_rst()

# Stream 5: HTTP GET / HTTP/1.0 fingerprint probe (Nmap Scripting Engine)
st5 = TcpStream(MAC_NMP, MAC_SRV, IP_NMP, IP_SRV, 44104, 80, t0=6.300, c_isn=230001, s_isn=630001)
st5.handshake()
st5.c2s(http_req("GET", "/", "Nmap Scripting Engine", ver="HTTP/1.0", conn="close"))
st5.s2c(http_resp(200, "OK", "<html><body><h1>Internal Portal</h1></body></html>"))
st5.close_fin()

# Stream 6: HTTP OPTIONS / HTTP/1.1 fingerprint probe (Nmap Scripting Engine)
st6 = TcpStream(MAC_NMP, MAC_SRV, IP_NMP, IP_SRV, 44105, 80, t0=6.600, c_isn=240001, s_isn=640001)
st6.handshake()
st6.c2s(http_req("OPTIONS", "/", "Nmap Scripting Engine", ver="HTTP/1.1", conn="close"))
st6.s2c(http_resp(200, "OK", "", extra_headers=["Allow: GET, POST, OPTIONS, HEAD"]))
st6.close_fin()

# ==============================================================================
# 3. AUTOMATED VULNERABILITY SCANNER NOISE (192.168.50.105) [t = 10.0s .. 11.1s]
# ==============================================================================
vuln_probes = [
    ("Nikto/2.5.0",                    "/cgi-bin/test-cgi",  404, "Not Found", "Not Found"),
    ("Nikto/2.5.0",                    "/.env",              403, "Forbidden", "Forbidden"),
    ("Nikto/2.5.0",                    "/.git/config",       403, "Forbidden", "Forbidden"),
    ("Nikto/2.5.0",                    "/phpinfo.php",       404, "Not Found", "Not Found"),
    ("Nikto/2.5.0",                    "/server-status",     200, "OK",        "<html><body>Apache Server Status for 192.168.50.10 (Server Version: Apache/2.4.57)</body></html>"),
    ("Nuclei - Open-source project",   "/actuator/env",      404, "Not Found", "Not Found"),
    ("Nuclei - Open-source project",   "/wp-login.php",      404, "Not Found", "Not Found"),
    ("Nuclei - Open-source project",   "/admin/config.php",  403, "Forbidden", "Forbidden"),
    ("Nuclei - Open-source project",   "/backup.sql.bak",    404, "Not Found", "Not Found"),
    ("Nessus SOAP",                    "/xmlrpc.php",        404, "Not Found", "Not Found"),
    ("Nessus SOAP",                    "/manager/html",      403, "Forbidden", "Forbidden"),
    ("Nessus SOAP",                    "/debug/pprof/",      404, "Not Found", "Not Found"),
]

t_scan = 10.000
for idx, (ua, path, code, reason, body) in enumerate(vuln_probes):
    sport = 55200 + idx
    st = TcpStream(MAC_VUL, MAC_SRV, IP_VUL, IP_SRV, sport, 80, t0=t_scan, c_isn=300001 + idx*1000, s_isn=700001 + idx*1000)
    st.handshake()
    st.c2s(http_req("GET", path, ua, ver="HTTP/1.1", conn="close"), dt=0.004)
    st.s2c(http_resp(code, reason, body), dt=0.004)
    st.close_fin()
    t_scan += 0.085  # ~85ms between probes (~11.8 req/sec burst)

pkts.sort(key=lambda p: p.time)
os.makedirs(os.path.dirname(OUT), exist_ok=True)
wrpcap(OUT, pkts)
print(f"WROTE {OUT} ({len(pkts)} packets)")
