#!/usr/bin/env python3
"""
Generate 100% synthetic RFC 1918 lab PCAP for Lesson 16:
Detecting Password Spraying & Brute-Force Attacks Over SSH, FTP & HTTP Auth
Target server: 192.168.60.10
- Scenario A: FTP cleartext brute-force + compromise (192.168.60.88 -> 192.168.60.10:21)
- Scenario B: HTTP form password spraying + compromise (192.168.60.95 -> 192.168.60.10:80)
- Scenario C: Encrypted SSH brute-force (192.168.60.112 -> 192.168.60.10:22)
              vs legitimate admin SSH session (192.168.60.15 -> 192.168.60.10:22)
"""
import os
import struct
from scapy.all import Ether, IP, TCP, Raw, wrpcap

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson16_auth_attacks.pcap")

SRV_IP = "192.168.60.10"
SRV_MAC = "00:50:56:60:00:10"

CLIENTS = {
    "192.168.60.88":  "00:50:56:60:00:88",  # FTP brute-force attacker
    "192.168.60.95":  "00:50:56:60:00:95",  # HTTP password sprayer
    "192.168.60.112": "00:50:56:60:01:12",  # SSH brute-force attacker
    "192.168.60.15":  "00:50:56:60:00:15",  # Legitimate admin workstation
}

BASE_TS = 1797760800.0  # 2026-12-20 10:00:00 UTC (11:00:00 WAT)
pkts = []

def add_pkt(p, ts):
    p.time = ts
    pkts.append(p)

class TcpStream:
    def __init__(self, cli_ip, sport, dport, t0, cli_seq=100000, srv_seq=500000):
        self.cli_ip = cli_ip
        self.cli_mac = CLIENTS[cli_ip]
        self.sport = sport
        self.dport = dport
        self.cseq = cli_seq
        self.sseq = srv_seq
        self.t = t0

    def handshake(self):
        # SYN
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="S", seq=self.cseq), self.t)
        self.cseq += 1
        self.t += 0.004
        # SYN-ACK
        add_pkt(Ether(src=SRV_MAC, dst=self.cli_mac)/IP(src=SRV_IP, dst=self.cli_ip)/TCP(sport=self.dport, dport=self.sport, flags="SA", seq=self.sseq, ack=self.cseq), self.t)
        self.sseq += 1
        self.t += 0.003
        # ACK
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.cseq, ack=self.sseq), self.t)
        self.t += 0.005

    def c2s(self, data: bytes, dt=0.015):
        self.t += dt
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="PA", seq=self.cseq, ack=self.sseq)/Raw(load=data), self.t)
        self.cseq += len(data)
        self.t += 0.003
        add_pkt(Ether(src=SRV_MAC, dst=self.cli_mac)/IP(src=SRV_IP, dst=self.cli_ip)/TCP(sport=self.dport, dport=self.sport, flags="A", seq=self.sseq, ack=self.cseq), self.t)

    def s2c(self, data: bytes, dt=0.012):
        self.t += dt
        add_pkt(Ether(src=SRV_MAC, dst=self.cli_mac)/IP(src=SRV_IP, dst=self.cli_ip)/TCP(sport=self.dport, dport=self.sport, flags="PA", seq=self.sseq, ack=self.cseq)/Raw(load=data), self.t)
        self.sseq += len(data)
        self.t += 0.003
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.cseq, ack=self.sseq), self.t)

    def close_fin(self, dt=0.010):
        self.t += dt
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="FA", seq=self.cseq, ack=self.sseq), self.t)
        self.cseq += 1
        self.t += 0.004
        add_pkt(Ether(src=SRV_MAC, dst=self.cli_mac)/IP(src=SRV_IP, dst=self.cli_ip)/TCP(sport=self.dport, dport=self.sport, flags="FA", seq=self.sseq, ack=self.cseq), self.t)
        self.sseq += 1
        self.t += 0.003
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="A", seq=self.cseq, ack=self.sseq), self.t)

    def close_rst(self, dt=0.010):
        self.t += dt
        add_pkt(Ether(src=self.cli_mac, dst=SRV_MAC)/IP(src=self.cli_ip, dst=SRV_IP)/TCP(sport=self.sport, dport=self.dport, flags="RA", seq=self.cseq, ack=self.sseq), self.t)

def fake_ssh_pkt(payload_len: int, seed: int) -> bytes:
    # Minimal valid SSH binary packet framing: uint32 packet_length, byte padding_length, payload, padding
    pad_len = 8
    pkt_len = 1 + payload_len + pad_len
    body = bytes([(seed + i * 37) % 256 for i in range(payload_len)])
    pad = bytes([0xAA] * pad_len)
    return struct.pack(">IB", pkt_len, pad_len) + body + pad

# =============================================================================
# SCENARIO A: FTP Cleartext Brute-Force + Compromise (t = 1.0s .. 14.5s)
# 192.168.60.88 -> 192.168.60.10:21
# 15 failed attempts on 'admin' + 1 successful compromise + file retrieval
# =============================================================================
ftp_passwords = [
    "password", "123456", "admin123", "qwerty", "letmein",
    "welcome1", "P@ssw0rd", "root2026", "changeme", "ftpadmin",
    "server01", "backup99", "monitor1", "sysadmin", "ops2026!",
    "OpsBackup#2026"  # <-- #16 succeeds!
]

t = BASE_TS + 1.0
for idx, pw in enumerate(ftp_passwords):
    st = TcpStream("192.168.60.88", 41000 + idx, 21, t, cli_seq=100000 + idx*5000, srv_seq=500000 + idx*5000)
    st.handshake()
    st.s2c(b"220 (vsFTPd 3.0.5) EC-Academy Internal Backup FTP\r\n")
    st.c2s(b"USER admin\r\n")
    st.s2c(b"331 Please specify the password.\r\n")
    st.c2s(f"PASS {pw}\r\n".encode())
    if idx < 15:
        st.s2c(b"530 Login incorrect.\r\n", dt=0.045)
        st.c2s(b"QUIT\r\n")
        st.s2c(b"221 Goodbye.\r\n")
        st.close_fin()
        t = st.t + 0.55
    else:
        st.s2c(b"230 Login successful.\r\n", dt=0.030)
        st.c2s(b"PWD\r\n", dt=0.12)
        st.s2c(b'257 "/srv/ftp/backups" is the current directory\r\n')
        st.c2s(b"TYPE I\r\n", dt=0.08)
        st.s2c(b"200 Switching to Binary mode.\r\n")
        st.c2s(b"RETR payroll_export_q4.csv\r\n", dt=0.15)
        st.s2c(b"150 Opening BINARY mode data connection for payroll_export_q4.csv (48128 bytes).\r\n")
        st.s2c(b"226 Transfer complete.\r\n", dt=0.35)
        st.c2s(b"QUIT\r\n", dt=0.10)
        st.s2c(b"221 Goodbye.\r\n")
        st.close_fin()
        t = st.t + 1.5

# =============================================================================
# SCENARIO B: HTTP Form Password Spraying + Compromise (t = 18.0s .. 98.0s)
# 192.168.60.95 -> 192.168.60.10:80
# Low-and-slow (~6.8s apart), ONE password 'Winter2026!' across 12 users
# User #7 ('grace') succeeds with 200 OK + Set-Cookie
# =============================================================================
spray_users = [
    "alice", "bob", "carol", "dave", "eve", "frank",
    "grace", "heidi", "ivan", "judy", "mallory", "trent"
]
spray_pass = "Winter2026!"

t_http = BASE_TS + 18.0
for idx, user in enumerate(spray_users):
    st = TcpStream("192.168.60.95", 52000 + idx, 80, t_http, cli_seq=200000 + idx*5000, srv_seq=600000 + idx*5000)
    st.handshake()
    body = f"username={user}&password={spray_pass}".encode()
    req = (
        f"POST /login HTTP/1.1\r\n"
        f"Host: portal.ecacademy.lab\r\n"
        f"User-Agent: python-requests/2.31.0\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + body
    st.c2s(req, dt=0.020)
    if user == "grace":
        resp_body = b'{"status":"ok","user":"grace","role":"finance_analyst","redirect":"/dashboard"}'
        resp = (
            f"HTTP/1.1 200 OK\r\n"
            f"Server: nginx/1.24.0\r\n"
            f"Content-Type: application/json\r\n"
            f"Set-Cookie: session=eca_sess_9f82c41a7b0e; HttpOnly; Path=/\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + resp_body
    else:
        resp_body = b'{"status":"error","message":"Invalid username or password"}'
        resp = (
            f"HTTP/1.1 401 Unauthorized\r\n"
            f"Server: nginx/1.24.0\r\n"
            f"Content-Type: application/json\r\n"
            f"WWW-Authenticate: FormRealm=\"portal.ecacademy.lab\"\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + resp_body
    st.s2c(resp, dt=0.035)
    st.close_fin(dt=0.015)
    t_http += 6.8

# =============================================================================
# SCENARIO C: Legitimate Admin SSH Session vs Encrypted SSH Brute-Force
# Legitimate admin: 192.168.60.15 -> 192.168.60.10:22 (long-lived, OpenSSH)
# Attacker:         192.168.60.112 -> 192.168.60.10:22 (18 rapid short bursts, paramiko)
# =============================================================================
# 1) Legitimate Admin SSH session starting at t = 25.0s, lasting ~46s
legit = TcpStream("192.168.60.15", 49152, 22, BASE_TS + 25.0, cli_seq=300000, srv_seq=700000)
legit.handshake()
legit.s2c(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", dt=0.018)
legit.c2s(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", dt=0.020)
legit.c2s(fake_ssh_pkt(520, 11), dt=0.04)
legit.s2c(fake_ssh_pkt(640, 22), dt=0.04)
# Interactive encrypted admin session over ~45 seconds
for k in range(14):
    legit.c2s(fake_ssh_pkt(140 + (k % 3)*60, 100 + k), dt=1.6)
    legit.s2c(fake_ssh_pkt(980 + (k % 4)*220, 200 + k), dt=1.6)
legit.close_fin(dt=0.5)

# 2) 18 rapid encrypted SSH brute-force connections from 192.168.60.112 (t = 104.0s .. 120.0s)
t_ssh = BASE_TS + 104.0
for idx in range(18):
    st = TcpStream("192.168.60.112", 56000 + idx, 22, t_ssh, cli_seq=400000 + idx*5000, srv_seq=800000 + idx*5000)
    st.handshake()
    st.s2c(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n", dt=0.012)
    st.c2s(b"SSH-2.0-paramiko_3.4.0\r\n", dt=0.015)
    st.c2s(fake_ssh_pkt(320, 30 + idx), dt=0.040)
    st.s2c(fake_ssh_pkt(360, 60 + idx), dt=0.045)
    st.c2s(fake_ssh_pkt(112, 90 + idx), dt=0.060)
    st.s2c(fake_ssh_pkt(64, 120 + idx), dt=0.080)
    st.close_rst(dt=0.030)
    t_ssh = st.t + 0.55

# Sort all packets strictly by timestamp
pkts.sort(key=lambda p: p.time)
os.makedirs(os.path.dirname(OUT_PCAP), exist_ok=True)
wrpcap(OUT_PCAP, pkts)
print(f"Wrote {len(pkts)} packets to {OUT_PCAP}")
