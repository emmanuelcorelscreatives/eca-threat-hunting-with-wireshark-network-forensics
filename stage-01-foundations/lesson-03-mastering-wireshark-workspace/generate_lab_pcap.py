#!/usr/bin/env python3
"""Generate the synthetic SOC lab capture for Lesson 3 (Mastering the Wireshark Workspace).
All traffic is synthetic and uses documentation/private address ranges only.
Timeline: about 2 minutes starting 2026-12-15 09:14:02 UTC.
Contents: normal DNS + HTTP browsing, an SSH session, a 30-second periodic HTTP beacon,
and a short burst of failed TCP connections (port probe).
"""
import random
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, wrpcap

random.seed(303)
T0 = 1797326042.0  # 2026-12-15 09:14:02 UTC
CLIENT_MAC = "00:50:56:a1:0c:21"
GW_MAC = "00:0c:29:7e:44:01"
WS = "10.20.30.45"          # analyst workstation (victim host)
DNS_SRV = "10.20.30.10"     # internal DNS resolver
WEB = "203.0.113.20"        # normal web server (TEST-NET-3)
WEB2 = "198.51.100.77"      # second normal web server (TEST-NET-2)
SSH_SRV = "10.20.30.60"     # internal SSH server
BEACON = "192.0.2.66"       # suspicious beacon destination (TEST-NET-1)
SCANNER = "10.20.30.99"     # internal host running a port probe

pkts = []
def add(t, p):
    p.time = T0 + t
    pkts.append(p)

class TCPFlow:
    def __init__(self, cip, sip, sport, dport, cmac=CLIENT_MAC, smac=GW_MAC):
        self.cip, self.sip, self.sport, self.dport = cip, sip, sport, dport
        self.cmac, self.smac = cmac, smac
        self.cseq = random.randint(1000, 900000)
        self.sseq = random.randint(1000, 900000)
    def c(self, flags, payload=b""):
        p = Ether(src=self.cmac, dst=self.smac)/IP(src=self.cip, dst=self.sip)/TCP(sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq, ack=self.sseq, window=64240)
        return p/Raw(payload) if payload else p
    def s(self, flags, payload=b""):
        p = Ether(src=self.smac, dst=self.cmac)/IP(src=self.sip, dst=self.cip)/TCP(sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq, ack=self.cseq, window=65535)
        return p/Raw(payload) if payload else p
    def handshake(self, t):
        add(t, self.c("S")); self.cseq += 1
        add(t + 0.012, self.s("SA")); self.sseq += 1
        add(t + 0.013, self.c("A"))
    def send_c(self, t, payload):
        add(t, self.c("PA", payload)); self.cseq += len(payload)
        add(t + 0.004, self.s("A"))
    def send_s(self, t, payload):
        add(t, self.s("PA", payload)); self.sseq += len(payload)
        add(t + 0.003, self.c("A"))
    def close(self, t):
        add(t, self.c("FA")); self.cseq += 1
        add(t + 0.01, self.s("FA")); self.sseq += 1
        add(t + 0.011, self.c("A"))

def dns(t, name, sport, answer):
    q = Ether(src=CLIENT_MAC, dst=GW_MAC)/IP(src=WS, dst=DNS_SRV)/UDP(sport=sport, dport=53)/DNS(rd=1, id=random.randint(1, 65000), qd=DNSQR(qname=name))
    add(t, q)
    r = Ether(src=GW_MAC, dst=CLIENT_MAC)/IP(src=DNS_SRV, dst=WS)/UDP(sport=53, dport=sport)/DNS(rd=1, ra=1, qr=1, id=q[DNS].id, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=answer, ttl=300))
    add(t + 0.018, r)

def http_get(t, host, ip, path, sport, ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64)"):
    f = TCPFlow(WS, ip, sport, 80)
    f.handshake(t)
    f.send_c(t + 0.02, f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n".encode())
    body = b"<html><body>Welcome</body></html>"
    f.send_s(t + 0.09, b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    f.close(t + 0.4)
    return f

# ---- normal browsing ----
dns(1.0, "portal.example.com", 51001, WEB)
http_get(1.3, "portal.example.com", WEB, "/", 51002)
http_get(3.1, "portal.example.com", WEB, "/css/site.css", 51003)
dns(6.4, "news.example.org", 51004, WEB2)
http_get(6.8, "news.example.org", WEB2, "/today", 51005)
http_get(12.0, "portal.example.com", WEB, "/dashboard", 51006)

# ---- SSH session ----
ssh = TCPFlow(WS, SSH_SRV, 51100, 22)
ssh.handshake(15.0)
ssh.send_s(15.05, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
ssh.send_c(15.4, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
t = 15.6
for i in range(14):
    if i % 2 == 0:
        ssh.send_c(t, bytes(random.randrange(256) for _ in range(random.choice([52, 68, 84]))))
    else:
        ssh.send_s(t, bytes(random.randrange(256) for _ in range(random.choice([52, 120, 300]))))
    t += random.uniform(1.2, 4.5)
ssh.close(t + 1.0)

# ---- more browsing ----
http_get(24.5, "news.example.org", WEB2, "/images/logo.png", 51007)
dns(41.0, "portal.example.com", 51008, WEB)
http_get(41.3, "portal.example.com", WEB, "/reports", 51009)
http_get(58.0, "portal.example.com", WEB, "/reports/q4.csv", 51010)
http_get(77.2, "news.example.org", WEB2, "/sports", 51011)
http_get(95.6, "portal.example.com", WEB, "/dashboard", 51012)
http_get(112.4, "news.example.org", WEB2, "/weather", 51013)

# ---- subtle 30-second periodic HTTP beacon ----
dns(8.0, "cdn-sync.example.net", 51200, BEACON)
for k in range(4):
    bt = 9.5 + 30.0 * k
    http_get(bt, "cdn-sync.example.net", BEACON, "/api/v1/status?id=7f3a", 51201 + k,
             ua="Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1)")

# ---- port probe burst: failed TCP connections ----
for j, port in enumerate([21, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5900, 8080]):
    pt = 84.0 + j * 0.18
    sp = 40000 + j
    add(pt, Ether(src=GW_MAC, dst=CLIENT_MAC)/IP(src=SCANNER, dst=WS)/TCP(sport=sp, dport=port, flags="S", seq=random.randint(1, 99999)))
    add(pt + 0.002, Ether(src=CLIENT_MAC, dst=GW_MAC)/IP(src=WS, dst=SCANNER)/TCP(sport=port, dport=sp, flags="RA", seq=0, ack=1))

pkts.sort(key=lambda p: p.time)
wrpcap("lesson03_workspace_timeline.pcap", pkts)
print("packets:", len(pkts), "span: %.3f s" % (pkts[-1].time - pkts[0].time))
