#!/usr/bin/env python3
"""
Generate ground-truth Kerberos v5 enterprise forensics PCAPNG:
  lesson32_kerberos_forensics.pcapng
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 32: Kerberos Forensics: Detecting Kerberoasting, AS-REP Roasting & Ticket Anomalies
Pure Python standard library (zero external dependencies), 100% RFC 4120 ASN.1 DER compliant.
"""
import hashlib
import os
import socket
import struct

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson32_kerberos_forensics.pcapng")

# --- Minimal, strict ASN.1 DER encoder ---
def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val

def der_seq(items) -> bytes:
    return der_tlv(0x30, b"".join(items))

def der_ctx(num: int, val: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | num
    return der_tlv(tag, val)

def der_app(num: int, val: bytes) -> bytes:
    return der_tlv(0x60 | num, val)

def der_int(n: int) -> bytes:
    if n == 0:
        b = b"\x00"
    else:
        length = (n.bit_length() + 8) // 8
        b = n.to_bytes(length, "big", signed=True)
        while len(b) > 1 and ((b[0] == 0x00 and (b[1] & 0x80) == 0) or (b[0] == 0xFF and (b[1] & 0x80) != 0)):
            b = b[1:]
    return der_tlv(0x02, b)

def der_octet(b: bytes) -> bytes:
    return der_tlv(0x04, b)

def der_genstr(s: str) -> bytes:
    return der_tlv(0x1B, s.encode("ascii"))

def der_gentime(s: str) -> bytes:
    return der_tlv(0x18, s.encode("ascii"))

def der_bitstr32(val: int) -> bytes:
    return der_tlv(0x03, b"\x00" + struct.pack(">I", val))

def det_bytes(seed: str, length: int) -> bytes:
    out = b""
    i = 0
    while len(out) < length:
        out += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    return out[:length]

# --- Kerberos v5 ASN.1 structures (RFC 4120) ---
def krb_principal(name_type: int, parts: list[str]) -> bytes:
    return der_seq([
        der_ctx(0, der_int(name_type)),
        der_ctx(1, der_seq([der_genstr(p) for p in parts])),
    ])

def krb_encdata(etype: int, kvno: int | None, cipher: bytes) -> bytes:
    items = [der_ctx(0, der_int(etype))]
    if kvno is not None:
        items.append(der_ctx(1, der_int(kvno)))
    items.append(der_ctx(2, der_octet(cipher)))
    return der_seq(items)

def krb_padata(ptype: int, pval: bytes) -> bytes:
    return der_seq([
        der_ctx(1, der_int(ptype)),
        der_ctx(2, der_octet(pval)),
    ])

def krb_pa_pac_request(include_pac: bool = True) -> bytes:
    val = der_seq([der_ctx(0, der_tlv(0x01, b"\xff" if include_pac else b"\x00"))])
    return krb_padata(128, val)

def krb_pa_enc_timestamp(etype: int, seed: str) -> bytes:
    enc = krb_encdata(etype, None, det_bytes(f"pa_ts:{seed}", 56))
    return krb_padata(2, enc)

def krb_ticket(realm: str, sname_parts: list[str], etype: int, kvno: int, seed: str, cipher_len: int = 240) -> bytes:
    body = der_seq([
        der_ctx(0, der_int(5)),
        der_ctx(1, der_genstr(realm)),
        der_ctx(2, krb_principal(2, sname_parts)),
        der_ctx(3, krb_encdata(etype, kvno, det_bytes(f"tkt:{seed}", cipher_len))),
    ])
    return der_app(1, body)

def krb_ap_req(tgt_realm: str, tgt_etype: int, auth_etype: int, seed: str) -> bytes:
    tgt = krb_ticket(tgt_realm, ["krbtgt", tgt_realm], tgt_etype, 2, f"tgt:{seed}", 260)
    authenticator = krb_encdata(auth_etype, None, det_bytes(f"auth:{seed}", 128))
    body = der_seq([
        der_ctx(0, der_int(5)),
        der_ctx(1, der_int(14)),
        der_ctx(2, der_bitstr32(0x00000000)),
        der_ctx(3, tgt),
        der_ctx(4, authenticator),
    ])
    return der_app(14, body)

def krb_as_req(cname: str, realm: str, etypes: list[int], till: str, nonce: int, with_preauth: bool, preauth_etype: int = 18) -> bytes:
    padata_list = []
    if with_preauth:
        padata_list.append(krb_pa_enc_timestamp(preauth_etype, f"{cname}:{nonce}"))
    padata_list.append(krb_pa_pac_request(True))

    req_body = der_seq([
        der_ctx(0, der_bitstr32(0x40810010)),
        der_ctx(1, krb_principal(1, [cname])),
        der_ctx(2, der_genstr(realm)),
        der_ctx(3, krb_principal(2, ["krbtgt", realm])),
        der_ctx(5, der_gentime(till)),
        der_ctx(7, der_int(nonce)),
        der_ctx(8, der_seq([der_int(e) for e in etypes])),
    ])
    kdc_req = der_seq([
        der_ctx(1, der_int(5)),
        der_ctx(2, der_int(10)),
        der_ctx(3, der_seq(padata_list)),
        der_ctx(4, req_body),
    ])
    return der_app(10, kdc_req)

def krb_as_rep(cname: str, realm: str, tgt_etype: int, enc_etype: int, seed: str) -> bytes:
    tgt = krb_ticket(realm, ["krbtgt", realm], tgt_etype, 2, f"asrep_tgt:{seed}", 260)
    enc_part = krb_encdata(enc_etype, 3, det_bytes(f"asrep_enc:{seed}", 192))
    kdc_rep = der_seq([
        der_ctx(0, der_int(5)),
        der_ctx(1, der_int(11)),
        der_ctx(3, der_genstr(realm)),
        der_ctx(4, krb_principal(1, [cname])),
        der_ctx(5, tgt),
        der_ctx(6, enc_part),
    ])
    return der_app(11, kdc_rep)

def krb_tgs_req(realm: str, spn_parts: list[str], req_etypes: list[int], tgt_etype: int, auth_etype: int, till: str, nonce: int, seed: str) -> bytes:
    ap_req = krb_ap_req(realm, tgt_etype, auth_etype, seed)
    padata_list = [krb_padata(1, ap_req)]
    req_body = der_seq([
        der_ctx(0, der_bitstr32(0x40810000)),
        der_ctx(2, der_genstr(realm)),
        der_ctx(3, krb_principal(2, spn_parts)),
        der_ctx(5, der_gentime(till)),
        der_ctx(7, der_int(nonce)),
        der_ctx(8, der_seq([der_int(e) for e in req_etypes])),
    ])
    kdc_req = der_seq([
        der_ctx(1, der_int(5)),
        der_ctx(2, der_int(12)),
        der_ctx(3, der_seq(padata_list)),
        der_ctx(4, req_body),
    ])
    return der_app(12, kdc_req)

def krb_tgs_rep(cname: str, realm: str, spn_parts: list[str], tkt_etype: int, enc_etype: int, seed: str) -> bytes:
    tkt = krb_ticket(realm, spn_parts, tkt_etype, 5, f"tgsrep_tkt:{seed}", 280)
    enc_part = krb_encdata(enc_etype, None, det_bytes(f"tgsrep_enc:{seed}", 168))
    kdc_rep = der_seq([
        der_ctx(0, der_int(5)),
        der_ctx(1, der_int(13)),
        der_ctx(3, der_genstr(realm)),
        der_ctx(4, krb_principal(1, [cname])),
        der_ctx(5, tkt),
        der_ctx(6, enc_part),
    ])
    return der_app(13, kdc_rep)

def krb_error(cname: str, realm: str, error_code: int, stime: str, etext: str = "") -> bytes:
    items = [
        der_ctx(0, der_int(5)),
        der_ctx(1, der_int(30)),
        der_ctx(4, der_gentime(stime)),
        der_ctx(5, der_int(421800)),
        der_ctx(6, der_int(error_code)),
        der_ctx(7, der_genstr(realm)),
        der_ctx(8, krb_principal(1, [cname])),
        der_ctx(9, der_genstr(realm)),
        der_ctx(10, krb_principal(2, ["krbtgt", realm])),
    ]
    if etext:
        items.append(der_ctx(11, der_genstr(etext)))
    return der_app(30, der_seq(items))

def tcp_krb(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload

# --- Pure stdlib Ethernet / IPv4 / TCP + PCAPNG writer ---
MACS = {
    "10.10.32.10": "00:50:56:a1:32:10",  # DC01 / KDC
    "10.10.32.14": "00:50:56:a1:32:14",  # WKSTN-FIN14 (a.okafor - healthy)
    "10.10.32.22": "00:50:56:a1:32:22",  # WKSTN-ENG22 (m.chen - healthy)
    "10.10.32.88": "00:50:56:a1:32:88",  # Compromised host (attacker)
}
DC_IP = "10.10.32.10"
REALM = "CORP.LOCAL"
BASE_TS = 1797754500.0  # 2026-12-20 08:15:00 UTC

def mac_bytes(m: str) -> bytes:
    return bytes(int(x, 16) for x in m.split(":"))

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def build_eth_ip_tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b""):
    s_ip = socket.inet_aton(src_ip)
    d_ip = socket.inet_aton(dst_ip)
    tcp_hdr_no_ck = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", s_ip, d_ip, 0, 6, len(tcp_hdr_no_ck) + len(payload))
    tcp_ck = ip_checksum(pseudo + tcp_hdr_no_ck + payload)
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 64240, tcp_ck, 0)
    tot_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr_no_ck = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, (seq & 0xFFFF), 0x4000, 128, 6, 0, s_ip, d_ip)
    ip_ck = ip_checksum(ip_hdr_no_ck)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, (seq & 0xFFFF), 0x4000, 128, 6, ip_ck, s_ip, d_ip)
    eth = mac_bytes(MACS[dst_ip]) + mac_bytes(MACS[src_ip]) + struct.pack("!H", 0x0800)
    return eth + ip_hdr + tcp_hdr + payload

FLAG_SYN = 0x02
FLAG_ACK = 0x10
FLAG_PSH = 0x08
FLAG_FIN = 0x01

RECORDS = []
def add_tcp_exchange(cli_ip: str, sport: int, t_start: float, req_krb: bytes, rep_krb: bytes):
    c_seq = 10000 + sport * 10
    s_seq = 50000 + sport * 10
    t = BASE_TS + t_start

    def emit(src_ip, dst_ip, sp, dp, flags, seq, ack, payload=b"", dt=0.0):
        nonlocal t
        t += dt
        frame = build_eth_ip_tcp(src_ip, dst_ip, sp, dp, seq, ack, flags, payload)
        RECORDS.append((t, frame))

    emit(cli_ip, DC_IP, sport, 88, FLAG_SYN, c_seq, 0, dt=0.0)
    c_seq += 1
    emit(DC_IP, cli_ip, 88, sport, FLAG_SYN | FLAG_ACK, s_seq, c_seq, dt=0.001)
    s_seq += 1
    emit(cli_ip, DC_IP, sport, 88, FLAG_ACK, c_seq, s_seq, dt=0.001)

    req_wire = tcp_krb(req_krb)
    emit(cli_ip, DC_IP, sport, 88, FLAG_PSH | FLAG_ACK, c_seq, s_seq, req_wire, dt=0.002)
    c_seq += len(req_wire)

    rep_wire = tcp_krb(rep_krb)
    emit(DC_IP, cli_ip, 88, sport, FLAG_PSH | FLAG_ACK, s_seq, c_seq, rep_wire, dt=0.004)
    s_seq += len(rep_wire)

    emit(cli_ip, DC_IP, sport, 88, FLAG_FIN | FLAG_ACK, c_seq, s_seq, dt=0.002)
    c_seq += 1
    emit(DC_IP, cli_ip, 88, sport, FLAG_FIN | FLAG_ACK, s_seq, c_seq, dt=0.001)
    s_seq += 1
    emit(cli_ip, DC_IP, sport, 88, FLAG_ACK, c_seq, s_seq, dt=0.001)

def write_pcapng(path: str, records):
    def block(btype: int, body: bytes) -> bytes:
        pad = (4 - (len(body) % 4)) % 4
        b = body + (b"\x00" * pad)
        tot = 12 + len(b)
        return struct.pack("<II", btype, tot) + b + struct.pack("<I", tot)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    chunks = [shb, idb]
    for ts, frame in sorted(records, key=lambda x: x[0]):
        us = int(round(ts * 1_000_000))
        ts_hi = (us >> 32) & 0xFFFFFFFF
        ts_lo = us & 0xFFFFFFFF
        epb_body = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(frame), len(frame)) + frame
        chunks.append(block(0x00000006, epb_body))
    with open(path, "wb") as f:
        f.write(b"".join(chunks))

# ------------------------------------------------------------------
# 1. HEALTHY BASELINE: a.okafor (10.10.32.14) & m.chen (10.10.32.22)
# ------------------------------------------------------------------
NORMAL_TILL = "20261220181500Z"  # 10 hours

add_tcp_exchange(
    "10.10.32.14", 51201, 0.00,
    krb_as_req("a.okafor", REALM, [18, 17], NORMAL_TILL, 104401, with_preauth=True, preauth_etype=18),
    krb_as_rep("a.okafor", REALM, tgt_etype=18, enc_etype=18, seed="a.okafor_as"),
)
add_tcp_exchange(
    "10.10.32.14", 51202, 0.45,
    krb_tgs_req(REALM, ["cifs", "filesrv01.corp.local"], [18, 17], tgt_etype=18, auth_etype=18, till=NORMAL_TILL, nonce=104402, seed="a.okafor_tgs"),
    krb_tgs_rep("a.okafor", REALM, ["cifs", "filesrv01.corp.local"], tkt_etype=18, enc_etype=18, seed="a.okafor_tgs"),
)
add_tcp_exchange(
    "10.10.32.22", 52101, 1.20,
    krb_as_req("m.chen", REALM, [18, 17], NORMAL_TILL, 205501, with_preauth=True, preauth_etype=18),
    krb_as_rep("m.chen", REALM, tgt_etype=18, enc_etype=18, seed="m.chen_as"),
)
add_tcp_exchange(
    "10.10.32.22", 52102, 1.65,
    krb_tgs_req(REALM, ["HTTP", "intranet.corp.local"], [18, 17], tgt_etype=18, auth_etype=18, till=NORMAL_TILL, nonce=205502, seed="m.chen_tgs"),
    krb_tgs_rep("m.chen", REALM, ["HTTP", "intranet.corp.local"], tkt_etype=18, enc_etype=18, seed="m.chen_tgs"),
)

# ------------------------------------------------------------------
# 2. LAB 1 — AS-REP ROASTING FROM COMPROMISED HOST 10.10.32.88
# ------------------------------------------------------------------
add_tcp_exchange(
    "10.10.32.88", 54001, 4.00,
    krb_as_req("j.morgan", REALM, [23], NORMAL_TILL, 880101, with_preauth=False),
    krb_error("j.morgan", REALM, 25, "20261220081504Z", "PREAUTH_REQUIRED"),
)
add_tcp_exchange(
    "10.10.32.88", 54002, 4.35,
    krb_as_req("svc_legacy_erp", REALM, [23], NORMAL_TILL, 880102, with_preauth=False),
    krb_as_rep("svc_legacy_erp", REALM, tgt_etype=18, enc_etype=23, seed="roast_erp"),
)
add_tcp_exchange(
    "10.10.32.88", 54003, 4.70,
    krb_as_req("svc_scan_bot", REALM, [23], NORMAL_TILL, 880103, with_preauth=False),
    krb_as_rep("svc_scan_bot", REALM, tgt_etype=18, enc_etype=23, seed="roast_scan"),
)

# ------------------------------------------------------------------
# 3. LAB 2a — KERBEROASTING RC4 DOWNGRADE BURST FROM 10.10.32.88
# ------------------------------------------------------------------
KERBEROAST_SPNS = [
    (["MSSQLSvc", "sql01.corp.local:1433"], 8.00),
    (["MSSQLSvc", "sql02.corp.local:1433"], 8.37),
    (["HTTP", "erp-app01.corp.local"],      8.74),
    (["TERMSRV", "backup01.corp.local"],    9.11),
    (["ldap", "dc01.corp.local"],           9.48),
    (["cifs", "vault01.corp.local"],        9.85),
]
for idx, (spn, ts_off) in enumerate(KERBEROAST_SPNS, start=1):
    add_tcp_exchange(
        "10.10.32.88", 55000 + idx, ts_off,
        krb_tgs_req(REALM, spn, [23], tgt_etype=18, auth_etype=18, till=NORMAL_TILL, nonce=880200 + idx, seed=f"kroast_{idx}"),
        krb_tgs_rep("svc_scan_bot", REALM, spn, tkt_etype=23, enc_etype=18, seed=f"kroast_{idx}"),
    )

# ------------------------------------------------------------------
# 4. LAB 2b — FORGED TGT / GOLDEN TICKET WIRE ANOMALY FROM 10.10.32.88
# ------------------------------------------------------------------
GOLDEN_TILL = "20361220081500Z"  # 10 years!
add_tcp_exchange(
    "10.10.32.88", 56001, 14.00,
    krb_tgs_req(REALM, ["cifs", "dc01.corp.local"], [23], tgt_etype=23, auth_etype=23, till=GOLDEN_TILL, nonce=880999, seed="golden_admin"),
    krb_tgs_rep("Administrator", REALM, ["cifs", "dc01.corp.local"], tkt_etype=23, enc_etype=23, seed="golden_admin"),
)

write_pcapng(OUT_PCAP, RECORDS)
print(f"Wrote {OUT_PCAP} with {len(RECORDS)} packets")
