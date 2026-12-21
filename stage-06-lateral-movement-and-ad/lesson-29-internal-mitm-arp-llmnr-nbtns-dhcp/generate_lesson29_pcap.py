#!/usr/bin/env python3
"""
Lesson 29 Lab PCAP Generator:
Detecting Internal MitM: ARP Spoofing, LLMNR/NBT-NS Poisoning & Rogue DHCP
Subnet: 10.10.29.0/24
"""
import os
import struct
import time
from scapy.all import (
    Ether, IP, UDP, TCP, ARP, ICMP, DNS, DNSQR, DNSRR,
    BOOTP, DHCP, NBNSQueryRequest, NBNSQueryResponse, Raw, wrpcapng
)

GW_IP     = "10.10.29.1"
GW_MAC    = "00:50:56:01:01:01"
VICTIM_IP = "10.10.29.40"
VICTIM_MAC= "00:50:56:01:00:40"
BENIGN_IP = "10.10.29.45"
BENIGN_MAC= "00:50:56:01:00:45"
LAPTOP_IP = "10.10.29.60"
LAPTOP_MAC= "00:50:56:01:00:60"
ROGUE_IP  = "10.10.29.99"
ROGUE_MAC = "de:ad:be:ef:29:99"
EXT_IP    = "93.184.216.34"

BCAST_MAC = "ff:ff:ff:ff:ff:ff"
LLMNR_IP  = "224.0.0.252"
LLMNR_MAC = "01:00:5e:00:00:fc"
BCAST_IP  = "10.10.29.255"

pkts = []
t = 1766256000.000  # 2025-12-20 18:40:00 UTC

def add(p, dt=0.05):
    global t
    t += dt
    p.time = t
    pkts.append(p)

def mac_bytes(m):
    return bytes.fromhex(m.replace(":", ""))

def build_llmnr_query(txid, name):
    # LLMNR header matches DNS wire format on UDP 5355
    labels = b"".join(bytes([len(lbl)]) + lbl.encode() for lbl in name.split(".")) + b"\x00"
    hdr = struct.pack("!HHHHHH", txid, 0x0000, 1, 0, 0, 0)
    q = labels + struct.pack("!HH", 1, 1)  # Type A, Class IN
    return hdr + q

def build_llmnr_response(txid, name, ip_str):
    labels = b"".join(bytes([len(lbl)]) + lbl.encode() for lbl in name.split(".")) + b"\x00"
    hdr = struct.pack("!HHHHHH", txid, 0x8000, 1, 1, 0, 0)
    q = labels + struct.pack("!HH", 1, 1)
    ip_b = bytes(int(x) for x in ip_str.split("."))
    ans = labels + struct.pack("!HHIH", 1, 1, 30, 4) + ip_b
    return hdr + q + ans

def nbns_encode_name(name, suffix=0x20):
    padded = name.upper().ljust(15)[:15].encode("ascii") + bytes([suffix])
    enc = bytearray([32])
    for b in padded:
        enc.append(0x41 + (b >> 4))
        enc.append(0x41 + (b & 0x0F))
    enc.append(0)
    return bytes(enc)

def build_nbns_query(txid, name):
    hdr = struct.pack("!HHHHHH", txid, 0x0110, 1, 0, 0, 0)
    return hdr + nbns_encode_name(name, 0x20) + struct.pack("!HH", 0x0020, 0x0001)

def build_nbns_response(txid, name, ip_str):
    hdr = struct.pack("!HHHHHH", txid, 0x8500, 0, 1, 0, 0)
    ip_b = bytes(int(x) for x in ip_str.split("."))
    return hdr + nbns_encode_name(name, 0x20) + struct.pack("!HHIHH", 0x0020, 0x0001, 165, 6, 0x0000) + ip_b

def build_smb2_negotiate():
    # NetBIOS Session Service (4 bytes) + SMB2 Negotiate Protocol Request
    smb2_hdr = (
        b"\xfeSMB"               # ProtocolId
        + struct.pack("<H", 64)   # StructureSize
        + struct.pack("<H", 0)    # CreditCharge
        + struct.pack("<I", 0)    # Status
        + struct.pack("<H", 0)    # Command: Negotiate (0x0000)
        + struct.pack("<H", 0)    # CreditRequest
        + struct.pack("<I", 0)    # Flags
        + struct.pack("<I", 0)    # NextCommand
        + struct.pack("<Q", 0)    # MessageId
        + struct.pack("<I", 0)    # Reserved
        + struct.pack("<I", 0)    # TreeId
        + struct.pack("<Q", 0)    # SessionId
        + b"\x00" * 16           # Signature
    )
    neg_body = (
        struct.pack("<H", 36)     # StructureSize
        + struct.pack("<H", 2)    # DialectCount
        + struct.pack("<H", 1)    # SecurityMode (Signing Enabled)
        + struct.pack("<H", 0)    # Reserved
        + struct.pack("<I", 0)    # Capabilities
        + b"\x11" * 16           # ClientGuid
        + struct.pack("<Q", 0)    # ClientStartTime
        + struct.pack("<HH", 0x0202, 0x0210)  # Dialects SMB 2.0.2, 2.1
    )
    payload = smb2_hdr + neg_body
    nbss = b"\x00" + struct.pack("!I", len(payload))[1:]
    return nbss + payload

# =====================================================================
# PHASE 1: Baseline Legitimate Subnet Traffic (10.10.29.0/24)
# =====================================================================
# Legitimate ARP resolution establishing true IP-to-MAC mappings
add(Ether(src=VICTIM_MAC, dst=BCAST_MAC)/ARP(op=1, hwsrc=VICTIM_MAC, psrc=VICTIM_IP, hwdst="00:00:00:00:00:00", pdst=GW_IP), 0.10)
add(Ether(src=GW_MAC, dst=VICTIM_MAC)/ARP(op=2, hwsrc=GW_MAC, psrc=GW_IP, hwdst=VICTIM_MAC, pdst=VICTIM_IP), 0.004)

add(Ether(src=BENIGN_MAC, dst=BCAST_MAC)/ARP(op=1, hwsrc=BENIGN_MAC, psrc=BENIGN_IP, hwdst="00:00:00:00:00:00", pdst=GW_IP), 0.25)
add(Ether(src=GW_MAC, dst=BENIGN_MAC)/ARP(op=2, hwsrc=GW_MAC, psrc=GW_IP, hwdst=BENIGN_MAC, pdst=BENIGN_IP), 0.003)

# Legitimate DHCP DORA for benign workstation 10.10.29.45 from legitimate server 10.10.29.1
xid_benign = 0x29004501
add(
    Ether(src=BENIGN_MAC, dst=BCAST_MAC)/IP(src="0.0.0.0", dst="255.255.255.255")/UDP(sport=68, dport=67)/
    BOOTP(op=1, xid=xid_benign, chaddr=mac_bytes(BENIGN_MAC))/
    DHCP(options=[("message-type", "discover"), ("hostname", b"WS-BENIGN-45"), "end"]),
    0.30
)
add(
    Ether(src=GW_MAC, dst=BCAST_MAC)/IP(src=GW_IP, dst="255.255.255.255")/UDP(sport=67, dport=68)/
    BOOTP(op=2, xid=xid_benign, yiaddr=BENIGN_IP, siaddr=GW_IP, chaddr=mac_bytes(BENIGN_MAC))/
    DHCP(options=[("message-type", "offer"), ("server_id", GW_IP), ("lease_time", 86400),
                  ("subnet_mask", "255.255.255.0"), ("router", GW_IP), ("name_server", GW_IP), "end"]),
    0.015
)
add(
    Ether(src=BENIGN_MAC, dst=BCAST_MAC)/IP(src="0.0.0.0", dst="255.255.255.255")/UDP(sport=68, dport=67)/
    BOOTP(op=1, xid=xid_benign, chaddr=mac_bytes(BENIGN_MAC))/
    DHCP(options=[("message-type", "request"), ("server_id", GW_IP), ("requested_addr", BENIGN_IP),
                  ("hostname", b"WS-BENIGN-45"), "end"]),
    0.012
)
add(
    Ether(src=GW_MAC, dst=BCAST_MAC)/IP(src=GW_IP, dst="255.255.255.255")/UDP(sport=67, dport=68)/
    BOOTP(op=2, xid=xid_benign, yiaddr=BENIGN_IP, siaddr=GW_IP, chaddr=mac_bytes(BENIGN_MAC))/
    DHCP(options=[("message-type", "ack"), ("server_id", GW_IP), ("lease_time", 86400),
                  ("subnet_mask", "255.255.255.0"), ("router", GW_IP), ("name_server", GW_IP), "end"]),
    0.010
)

# Legitimate DNS + ICMP baseline from victim 10.10.29.40 and benign 10.10.29.45
for i, (src_ip, src_mac, qname) in enumerate([
    (VICTIM_IP, VICTIM_MAC, "intranet.corp.local"),
    (BENIGN_IP, BENIGN_MAC, "updates.corp.local"),
    (VICTIM_IP, VICTIM_MAC, "files01.corp.local"),
]):
    tx = 0x4100 + i
    add(Ether(src=src_mac, dst=GW_MAC)/IP(src=src_ip, dst=GW_IP)/UDP(sport=52000+i, dport=53)/
        DNS(id=tx, rd=1, qd=DNSQR(qname=qname)), 0.40)
    add(Ether(src=GW_MAC, dst=src_mac)/IP(src=GW_IP, dst=src_ip)/UDP(sport=53, dport=52000+i)/
        DNS(id=tx, qr=1, aa=1, qd=DNSQR(qname=qname), an=DNSRR(rrname=qname, ttl=300, rdata="10.10.29.10")), 0.008)

for seq in range(1, 5):
    add(Ether(src=BENIGN_MAC, dst=GW_MAC)/IP(src=BENIGN_IP, dst=GW_IP)/ICMP(type=8, id=0x2901, seq=seq)/Raw(b"corp-health-check"), 0.50)
    add(Ether(src=GW_MAC, dst=BENIGN_MAC)/IP(src=GW_IP, dst=BENIGN_IP)/ICMP(type=0, id=0x2901, seq=seq)/Raw(b"corp-health-check"), 0.004)

# =====================================================================
# PHASE 2: Attack 1 — Bidirectional ARP Spoofing by Rogue Host 10.10.29.99
# =====================================================================
# First rogue host announces itself normally once, then launches bidirectional ARP spoofing
add(Ether(src=ROGUE_MAC, dst=BCAST_MAC)/ARP(op=1, hwsrc=ROGUE_MAC, psrc=ROGUE_IP, hwdst="00:00:00:00:00:00", pdst=GW_IP), 1.20)
add(Ether(src=GW_MAC, dst=ROGUE_MAC)/ARP(op=2, hwsrc=GW_MAC, psrc=GW_IP, hwdst=ROGUE_MAC, pdst=ROGUE_IP), 0.004)

# 8 rounds of bidirectional ARP poisoning (16 spoofed ARP replies total):
#  - Tells Victim 10.10.29.40 that Gateway 10.10.29.1 is at de:ad:be:ef:29:99
#  - Tells Gateway 10.10.29.1 that Victim 10.10.29.40 is at de:ad:be:ef:29:99
for rnd in range(8):
    add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/ARP(op=2, hwsrc=ROGUE_MAC, psrc=GW_IP, hwdst=VICTIM_MAC, pdst=VICTIM_IP), 1.50 if rnd > 0 else 0.80)
    add(Ether(src=ROGUE_MAC, dst=GW_MAC)/ARP(op=2, hwsrc=ROGUE_MAC, psrc=VICTIM_IP, hwdst=GW_MAC, pdst=GW_IP), 0.015)
    # Victim traffic now routes via ROGUE_MAC (intercepted!) instead of GW_MAC
    if rnd < 4:
        add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=EXT_IP)/ICMP(type=8, id=0x3300, seq=rnd+1)/Raw(b"intercepted-ping"), 0.25)
        add(Ether(src=ROGUE_MAC, dst=GW_MAC)/IP(src=VICTIM_IP, dst=EXT_IP)/ICMP(type=8, id=0x3300, seq=rnd+1)/Raw(b"intercepted-ping"), 0.002)

# =====================================================================
# PHASE 3: Attack 2 — LLMNR (UDP 5355) & NBT-NS (UDP 137) Poisoning + SMB 445 Trap
# =====================================================================
# Victim 10.10.29.40 mistypes \FINANCE-SHR01 -> DNS NXDOMAIN -> falls back to LLMNR multicast
add(Ether(src=VICTIM_MAC, dst=GW_MAC)/IP(src=VICTIM_IP, dst=GW_IP)/UDP(sport=54101, dport=53)/
    DNS(id=0x5501, rd=1, qd=DNSQR(qname="FINANCE-SHR01.corp.local")), 1.80)
add(Ether(src=GW_MAC, dst=VICTIM_MAC)/IP(src=GW_IP, dst=VICTIM_IP)/UDP(sport=53, dport=54101)/
    DNS(id=0x5501, qr=1, rcode=3, qd=DNSQR(qname="FINANCE-SHR01.corp.local")), 0.006)

# LLMNR multicast query (224.0.0.252:5355) + Rogue unicast poisoned reply
llmnr_sport1 = 55101
add(Ether(src=VICTIM_MAC, dst=LLMNR_MAC)/IP(src=VICTIM_IP, dst=LLMNR_IP, ttl=1)/UDP(sport=llmnr_sport1, dport=5355)/
    Raw(build_llmnr_query(0x7a01, "FINANCE-SHR01")), 0.04)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/UDP(sport=5355, dport=llmnr_sport1)/
    Raw(build_llmnr_response(0x7a01, "FINANCE-SHR01", ROGUE_IP)), 0.005)

# Follow-on SMB TCP/445 connection from Victim 10.10.29.40 -> Rogue 10.10.29.99:445
smb_sport1 = 51445
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport1, dport=445, flags="S", seq=1000), 0.018)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/TCP(sport=445, dport=smb_sport1, flags="SA", seq=2000, ack=1001), 0.003)
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport1, dport=445, flags="A", seq=1001, ack=2001), 0.002)
smb_neg = build_smb2_negotiate()
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport1, dport=445, flags="PA", seq=1001, ack=2001)/Raw(smb_neg), 0.005)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/TCP(sport=445, dport=smb_sport1, flags="A", seq=2001, ack=1001+len(smb_neg)), 0.003)

# Victim 10.10.29.40 also mistypes \PAYROLL-SRV -> NBT-NS broadcast (10.10.29.255:137) + Rogue poisoned response
add(Ether(src=VICTIM_MAC, dst=BCAST_MAC)/IP(src=VICTIM_IP, dst=BCAST_IP)/UDP(sport=137, dport=137)/
    Raw(build_nbns_query(0x8b02, "PAYROLL-SRV")), 1.40)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/UDP(sport=137, dport=137)/
    Raw(build_nbns_response(0x8b02, "PAYROLL-SRV", ROGUE_IP)), 0.006)

# Second follow-on SMB TCP/445 trap connection from Victim 10.10.29.40 -> Rogue 10.10.29.99:445
smb_sport2 = 51446
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport2, dport=445, flags="S", seq=3000), 0.015)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/TCP(sport=445, dport=smb_sport2, flags="SA", seq=4000, ack=3001), 0.003)
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport2, dport=445, flags="A", seq=3001, ack=4001), 0.002)
add(Ether(src=VICTIM_MAC, dst=ROGUE_MAC)/IP(src=VICTIM_IP, dst=ROGUE_IP)/TCP(sport=smb_sport2, dport=445, flags="PA", seq=3001, ack=4001)/Raw(smb_neg), 0.005)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/TCP(sport=445, dport=smb_sport2, flags="A", seq=4001, ack=3001+len(smb_neg)), 0.003)

# One more LLMNR query for BACKUP-NAS02 also poisoned by 10.10.29.99
llmnr_sport2 = 55102
add(Ether(src=VICTIM_MAC, dst=LLMNR_MAC)/IP(src=VICTIM_IP, dst=LLMNR_IP, ttl=1)/UDP(sport=llmnr_sport2, dport=5355)/
    Raw(build_llmnr_query(0x7a02, "BACKUP-NAS02")), 1.10)
add(Ether(src=ROGUE_MAC, dst=VICTIM_MAC)/IP(src=ROGUE_IP, dst=VICTIM_IP)/UDP(sport=5355, dport=llmnr_sport2)/
    Raw(build_llmnr_response(0x7a02, "BACKUP-NAS02", ROGUE_IP)), 0.004)

# =====================================================================
# PHASE 4: Attack 3 — Rogue DHCP Server Race (UDP 67/68)
# =====================================================================
xid_rogue = 0x29006099
# New laptop 00:50:56:01:00:60 broadcasts DHCP Discover
add(
    Ether(src=LAPTOP_MAC, dst=BCAST_MAC)/IP(src="0.0.0.0", dst="255.255.255.255")/UDP(sport=68, dport=67)/
    BOOTP(op=1, xid=xid_rogue, chaddr=mac_bytes(LAPTOP_MAC))/
    DHCP(options=[("message-type", "discover"), ("hostname", b"LAPTOP-NEW-60"), "end"]),
    2.10
)
# Rogue DHCP Server 10.10.29.99 races FIRST (+8ms) offering malicious Router & DNS 10.10.29.99
add(
    Ether(src=ROGUE_MAC, dst=BCAST_MAC)/IP(src=ROGUE_IP, dst="255.255.255.255")/UDP(sport=67, dport=68)/
    BOOTP(op=2, xid=xid_rogue, yiaddr=LAPTOP_IP, siaddr=ROGUE_IP, chaddr=mac_bytes(LAPTOP_MAC))/
    DHCP(options=[("message-type", "offer"), ("server_id", ROGUE_IP), ("lease_time", 3600),
                  ("subnet_mask", "255.255.255.0"), ("router", ROGUE_IP), ("name_server", ROGUE_IP), "end"]),
    0.008
)
# Legitimate DHCP Server 10.10.29.1 arrives 35ms later with competing Offer (Router & DNS 10.10.29.1)
add(
    Ether(src=GW_MAC, dst=BCAST_MAC)/IP(src=GW_IP, dst="255.255.255.255")/UDP(sport=67, dport=68)/
    BOOTP(op=2, xid=xid_rogue, yiaddr=LAPTOP_IP, siaddr=GW_IP, chaddr=mac_bytes(LAPTOP_MAC))/
    DHCP(options=[("message-type", "offer"), ("server_id", GW_IP), ("lease_time", 86400),
                  ("subnet_mask", "255.255.255.0"), ("router", GW_IP), ("name_server", GW_IP), "end"]),
    0.035
)
# Laptop accepts the faster Rogue Offer (server_id=10.10.29.99)
add(
    Ether(src=LAPTOP_MAC, dst=BCAST_MAC)/IP(src="0.0.0.0", dst="255.255.255.255")/UDP(sport=68, dport=67)/
    BOOTP(op=1, xid=xid_rogue, chaddr=mac_bytes(LAPTOP_MAC))/
    DHCP(options=[("message-type", "request"), ("server_id", ROGUE_IP), ("requested_addr", LAPTOP_IP),
                  ("hostname", b"LAPTOP-NEW-60"), "end"]),
    0.020
)
# Rogue DHCP Server completes hijacked lease with DHCP ACK
add(
    Ether(src=ROGUE_MAC, dst=BCAST_MAC)/IP(src=ROGUE_IP, dst="255.255.255.255")/UDP(sport=67, dport=68)/
    BOOTP(op=2, xid=xid_rogue, yiaddr=LAPTOP_IP, siaddr=ROGUE_IP, chaddr=mac_bytes(LAPTOP_MAC))/
    DHCP(options=[("message-type", "ack"), ("server_id", ROGUE_IP), ("lease_time", 3600),
                  ("subnet_mask", "255.255.255.0"), ("router", ROGUE_IP), ("name_server", ROGUE_IP), "end"]),
    0.011
)
# New laptop immediately sends its first DNS query straight to Rogue DNS 10.10.29.99!
add(Ether(src=LAPTOP_MAC, dst=ROGUE_MAC)/IP(src=LAPTOP_IP, dst=ROGUE_IP)/UDP(sport=56100, dport=53)/
    DNS(id=0x6601, rd=1, qd=DNSQR(qname="sso.corp.local")), 0.35)
add(Ether(src=ROGUE_MAC, dst=LAPTOP_MAC)/IP(src=ROGUE_IP, dst=LAPTOP_IP)/UDP(sport=53, dport=56100)/
    DNS(id=0x6601, qr=1, aa=1, qd=DNSQR(qname="sso.corp.local"), an=DNSRR(rrname="sso.corp.local", ttl=60, rdata=ROGUE_IP)), 0.005)

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson29_internal_mitm.pcapng")
wrpcapng(out, pkts)
print(f"Wrote {len(pkts)} packets to {out}")
