#!/usr/bin/env python3
"""
Generate ground-truth enterprise NTLM Relay, Pass-the-Hash & Credential Theft PCAPNG
for Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 31: Spotting NTLM Relay, Pass-the-Hash & Credential Theft Artifacts on the Wire
Pure Python standard library (zero external dependencies).
"""
import base64
import hashlib
import hmac
import os
import socket
import struct

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson31_ntlm_pth.pcapng")

MACS = {
    "10.10.31.10": "00:50:56:a1:31:10",  # DC01 (Domain Controller, SMB signing required)
    "10.10.31.14": "00:50:56:a1:31:14",  # WKSTN-FIN04 (Benign finance workstation)
    "10.10.31.20": "00:50:56:a1:31:20",  # FILESRV01 (Benign file server, SMB signing required)
    "10.10.31.30": "00:50:56:a1:31:30",  # APPSRV02 (Unsigned SMB relay target)
    "10.10.31.31": "00:50:56:a1:31:31",  # SQLSRV01 (Unsigned PtH target #1)
    "10.10.31.32": "00:50:56:a1:31:32",  # BACKUPSRV01 (Unsigned PtH target #2)
    "10.10.31.33": "00:50:56:a1:31:33",  # WEBAPP03 (Unsigned PtH target #3)
    "10.10.31.34": "00:50:56:a1:31:34",  # BUILDSRV04 (Signed PtH + NTDS dump target #4)
    "10.10.31.45": "00:50:56:a1:31:45",  # WKSTN-DEV09 (Victim workstation)
    "10.10.31.99": "00:50:56:a1:31:99",  # Attacker relay & PtH pivot host
}

BASE_TS = 1766250000.0
RECORDS = []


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


def write_pcapng(path: str, records):
    def pad4(b: bytes) -> bytes:
        rem = len(b) % 4
        return b if rem == 0 else b + b"\x00" * (4 - rem)

    def block(btype: int, body: bytes) -> bytes:
        blen = 12 + len(body)
        return struct.pack("<II", btype, blen) + body + struct.pack("<I", blen)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))

    with open(path, "wb") as f:
        f.write(shb)
        f.write(idb)
        for ts, raw in records:
            us = int(round(ts * 1_000_000))
            ts_high = (us >> 32) & 0xFFFFFFFF
            ts_low = us & 0xFFFFFFFF
            epb_body = struct.pack("<IIIII", 0, ts_high, ts_low, len(raw), len(raw)) + pad4(raw)
            f.write(block(0x00000006, epb_body))


class TCPStream:
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01

    def __init__(self, c_ip, c_port, s_ip, s_port, start_ts):
        self.c_ip, self.c_port = c_ip, c_port
        self.s_ip, self.s_port = s_ip, s_port
        self.c_seq = 100000 + (c_port * 17)
        self.s_seq = 500000 + (s_port * 31)
        self.t = start_ts
        self._handshake()

    def _emit(self, src_ip, dst_ip, sport, dport, seq, ack, flags, payload, ts):
        RECORDS.append((BASE_TS + ts, build_eth_ip_tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload)))

    def _handshake(self):
        self._emit(self.c_ip, self.s_ip, self.c_port, self.s_port, self.c_seq, 0, self.SYN, b"", self.t)
        self.c_seq += 1
        self.t += 0.002
        self._emit(self.s_ip, self.c_ip, self.s_port, self.c_port, self.s_seq, self.c_seq, self.SYN | self.ACK, b"", self.t)
        self.s_seq += 1
        self.t += 0.002
        self._emit(self.c_ip, self.s_ip, self.c_port, self.s_port, self.c_seq, self.s_seq, self.ACK, b"", self.t)
        self.t += 0.003

    def c2s(self, payload, dt=0.004, ts=None):
        self.t = ts if ts is not None else self.t + dt
        self._emit(self.c_ip, self.s_ip, self.c_port, self.s_port, self.c_seq, self.s_seq, self.PSH | self.ACK, payload, self.t)
        self.c_seq += len(payload)

    def s2c(self, payload, dt=0.004, ts=None):
        self.t = ts if ts is not None else self.t + dt
        self._emit(self.s_ip, self.c_ip, self.s_port, self.c_port, self.s_seq, self.c_seq, self.PSH | self.ACK, payload, self.t)
        self.s_seq += len(payload)

    def close(self, dt=0.005):
        self.t += dt
        self._emit(self.c_ip, self.s_ip, self.c_port, self.s_port, self.c_seq, self.s_seq, self.FIN | self.ACK, b"", self.t)
        self.c_seq += 1
        self.t += 0.002
        self._emit(self.s_ip, self.c_ip, self.s_port, self.c_port, self.s_seq, self.c_seq, self.FIN | self.ACK, b"", self.t)
        self.s_seq += 1
        self.t += 0.002
        self._emit(self.c_ip, self.s_ip, self.c_port, self.s_port, self.c_seq, self.s_seq, self.ACK, b"", self.t)


# --- ASN.1 DER / GSSAPI / SPNEGO helpers ---
def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


OID_SPNEGO = bytes([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02])
OID_NTLMSSP = bytes([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a])


def wrap_spnego_init(ntlm_blob: bytes) -> bytes:
    mech_types = der_tlv(0xa0, der_tlv(0x30, OID_NTLMSSP))
    mech_token = der_tlv(0xa2, der_tlv(0x04, ntlm_blob))
    neg_init = der_tlv(0xa0, der_tlv(0x30, mech_types + mech_token))
    return der_tlv(0x60, OID_SPNEGO + neg_init)


def wrap_spnego_resp(ntlm_blob: bytes, neg_state: int = 1, include_mech: bool = True) -> bytes:
    parts = der_tlv(0xa0, der_tlv(0x0a, bytes([neg_state])))
    if include_mech:
        parts += der_tlv(0xa1, OID_NTLMSSP)
    if ntlm_blob:
        parts += der_tlv(0xa2, der_tlv(0x04, ntlm_blob))
    return der_tlv(0xa1, der_tlv(0x30, parts))


# --- NTLMSSP Message Builders ---
NTLMSSP_SIG = b"NTLMSSP\x00"


def ntlm_type1(workstation="", domain=""):
    flags = 0xe2088297
    ws_b = workstation.encode("ascii")
    dom_b = domain.encode("ascii")
    offset = 32
    dom_sec = struct.pack("<HHI", len(dom_b), len(dom_b), offset if dom_b else 0)
    offset += len(dom_b)
    ws_sec = struct.pack("<HHI", len(ws_b), len(ws_b), offset if ws_b else 0)
    return NTLMSSP_SIG + struct.pack("<II", 1, flags) + dom_sec + ws_sec + dom_b + ws_b


def ntlm_type2(server_challenge: bytes, target_name="CORP", nb_computer="SERVER01", dns_domain="corp.local", dns_computer="server01.corp.local"):
    assert len(server_challenge) == 8
    flags = 0xe28a8215
    tname_b = target_name.encode("utf-16le")

    def av(av_id, val_str):
        b = val_str.encode("utf-16le")
        return struct.pack("<HH", av_id, len(b)) + b

    tinfo = (
        av(2, target_name)
        + av(1, nb_computer)
        + av(4, dns_domain)
        + av(3, dns_computer)
        + struct.pack("<HH", 0, 0)
    )
    off_tname = 56
    off_tinfo = off_tname + len(tname_b)
    version = struct.pack("<BBHBBBB", 10, 0, 17763, 0, 0, 0, 15)
    hdr = (
        NTLMSSP_SIG
        + struct.pack("<I", 2)
        + struct.pack("<HHI", len(tname_b), len(tname_b), off_tname)
        + struct.pack("<I", flags)
        + server_challenge
        + b"\x00" * 8
        + struct.pack("<HHI", len(tinfo), len(tinfo), off_tinfo)
        + version
    )
    return hdr + tname_b + tinfo


def ntlm_type3(domain: str, user: str, workstation: str, server_challenge: bytes, secret_seed: bytes):
    flags = 0xe2888215
    dom_b = domain.encode("utf-16le")
    usr_b = user.encode("utf-16le")
    ws_b = workstation.encode("utf-16le")
    lm_resp = b"\x00" * 24

    client_chal = hashlib.md5(secret_seed + server_challenge).digest()[:8]
    nt_proof = hmac.new(secret_seed, server_challenge + client_chal, hashlib.md5).digest()
    blob = struct.pack("<BBHIQ", 1, 1, 0, 0, 134100000000000000) + client_chal + b"\x00" * 8
    nt_resp = nt_proof + blob

    off = 72
    def sec(b):
        nonlocal off
        s = struct.pack("<HHI", len(b), len(b), off)
        off += len(b)
        return s

    s_lm = sec(lm_resp)
    s_nt = sec(nt_resp)
    s_dom = sec(dom_b)
    s_usr = sec(usr_b)
    s_ws = sec(ws_b)
    s_sk = struct.pack("<HHI", 0, 0, off)
    version = struct.pack("<BBHBBBB", 10, 0, 19041, 0, 0, 0, 15)

    hdr = (
        NTLMSSP_SIG
        + struct.pack("<I", 3)
        + s_lm + s_nt + s_dom + s_usr + s_ws + s_sk
        + struct.pack("<I", flags)
        + version
    )
    return hdr + lm_resp + nt_resp + dom_b + usr_b + ws_b


# --- SMB2 Framing Helpers ---
def nbss(smb_bytes: bytes) -> bytes:
    return struct.pack(">I", len(smb_bytes)) + smb_bytes


def make_smb2_hdr(cmd, msg_id, flags=0, status=0, tree_id=0, session_id=0, credits=1):
    return struct.pack(
        "<4sHHIHHIIQIIQ16s",
        b"\xfeSMB",
        64,
        1,
        status,
        cmd,
        credits,
        flags,
        0,
        msg_id,
        0xfeff,
        tree_id,
        session_id,
        b"\x00" * 16,
    )


def smb2_neg_req(msg_id):
    body = struct.pack("<HHHHI16sQHH", 36, 2, 1, 0, 0x7f, b"\x11" * 16, 0, 0x0210, 0x0300)
    return nbss(make_smb2_hdr(0, msg_id, flags=0) + body)


def smb2_neg_resp(msg_id, sign_required=False):
    sec_mode = 0x03 if sign_required else 0x01
    sec_buf = der_tlv(0x60, OID_SPNEGO + der_tlv(0xa0, der_tlv(0x30, der_tlv(0xa0, der_tlv(0x30, OID_NTLMSSP)))))
    sec_off = 64 + 64
    body = struct.pack(
        "<HHHH16sIIIIQQHHI",
        65, sec_mode, 0x0300, 0,
        b"\x22" * 16, 0x07,
        1048576, 1048576, 1048576,
        134100000000000000, 134099900000000000,
        sec_off, len(sec_buf), 0,
    )
    return nbss(make_smb2_hdr(0, msg_id, flags=1) + body + sec_buf)


def smb2_sess_req(msg_id, sec_blob, session_id=0):
    sec_off = 64 + 24
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, sec_off, len(sec_blob), 0)
    return nbss(make_smb2_hdr(1, msg_id, flags=0, session_id=session_id) + body + sec_blob)


def smb2_sess_resp(msg_id, status, sec_blob, session_id):
    sec_off = 64 + 8
    body = struct.pack("<HHHH", 9, 0, sec_off, len(sec_blob))
    return nbss(make_smb2_hdr(1, msg_id, flags=1, status=status, session_id=session_id) + body + sec_blob)


def smb2_tree_req(msg_id, session_id, unc_path):
    path_b = unc_path.encode("utf-16le")
    path_off = 64 + 8
    body = struct.pack("<HHHH", 9, 0, path_off, len(path_b))
    return nbss(make_smb2_hdr(3, msg_id, flags=0, session_id=session_id) + body + path_b)


def smb2_tree_resp(msg_id, session_id, tree_id, share_type=1):
    body = struct.pack("<HBBIII", 16, share_type, 0, 0, 0, 0x001f01ff)
    return nbss(make_smb2_hdr(3, msg_id, flags=1, session_id=session_id, tree_id=tree_id) + body)


def smb2_create_req(msg_id, session_id, tree_id, filename):
    name_b = filename.encode("utf-16le")
    name_off = 64 + 56
    body = struct.pack(
        "<HBBIQQIIIIIHHII",
        57, 0, 0, 2, 0, 0,
        0x00120089, 0x00000080, 0x00000007, 1, 0x00000040,
        name_off, len(name_b), 0, 0,
    )
    return nbss(make_smb2_hdr(5, msg_id, flags=0, session_id=session_id, tree_id=tree_id) + body + name_b)


def smb2_create_resp(msg_id, session_id, tree_id, file_id_lo):
    body = struct.pack(
        "<HBBIQQQQQQIIQQII",
        89, 0, 0, 1,
        134100000000000000, 134100000000000000, 134100000000000000, 134100000000000000,
        65536, 49152, 0x80, 0,
        file_id_lo, 0x1000 + file_id_lo, 0, 0
    )
    return nbss(make_smb2_hdr(5, msg_id, flags=1, session_id=session_id, tree_id=tree_id) + body)


def run_smb_ntlm_flow(c_ip, c_port, s_ip, start_ts, sign_required, server_chal, domain, user, ws, server_nb, server_dns, share_path, create_files=None, seed=b"secret"):
    st = TCPStream(c_ip, c_port, s_ip, 445, start_ts)
    st.c2s(smb2_neg_req(0))
    st.s2c(smb2_neg_resp(0, sign_required=sign_required))

    t1 = wrap_spnego_init(ntlm_type1(ws, domain))
    st.c2s(smb2_sess_req(1, t1))

    t2 = wrap_spnego_resp(ntlm_type2(server_chal, domain, server_nb, "corp.local", server_dns), neg_state=1)
    sess_id = 0x0000310000000000 + c_port
    st.s2c(smb2_sess_resp(1, 0xc0000016, t2, sess_id))

    t3 = wrap_spnego_resp(ntlm_type3(domain, user, ws, server_chal, seed), neg_state=0, include_mech=False)
    st.c2s(smb2_sess_req(2, t3, session_id=sess_id))

    st.s2c(smb2_sess_resp(2, 0x00000000, wrap_spnego_resp(b"", neg_state=0, include_mech=False), sess_id))

    st.c2s(smb2_tree_req(3, sess_id, share_path))
    st.s2c(smb2_tree_resp(3, sess_id, tree_id=1, share_type=1))

    mid = 4
    if create_files:
        for idx, fn in enumerate(create_files, start=1):
            st.c2s(smb2_create_req(mid, sess_id, 1, fn))
            st.s2c(smb2_create_resp(mid, sess_id, 1, idx))
            mid += 1

    st.close()
    return st.t


# =====================================================================
# PHASE A: Benign Baseline NTLM Auth (Signing Required = True)
# =====================================================================
run_smb_ntlm_flow(
    "10.10.31.14", 49812, "10.10.31.20", start_ts=1.000,
    sign_required=True,
    server_chal=bytes.fromhex("a1b2c3d4e5f60718"),
    domain="CORP", user="d.patel", ws="WKSTN-FIN04",
    server_nb="FILESRV01", server_dns="filesrv01.corp.local",
    share_path=r"\\10.10.31.20\SharedDocs",
    create_files=["Q4_Budget_Summary.xlsx"],
    seed=b"d.patel-ntlm-hash"
)

run_smb_ntlm_flow(
    "10.10.31.14", 49825, "10.10.31.10", start_ts=4.500,
    sign_required=True,
    server_chal=bytes.fromhex("2468ace013579bdf"),
    domain="CORP", user="d.patel", ws="WKSTN-FIN04",
    server_nb="DC01", server_dns="dc01.corp.local",
    share_path=r"\\10.10.31.10\SYSVOL",
    create_files=[r"corp.local\Policies\gpo_manifest.xml"],
    seed=b"d.patel-ntlm-hash"
)

# =====================================================================
# PHASE B: HTTP NTLM Credential-Harvesting Trap (Responder fixed challenge 1122334455667788)
# =====================================================================
http_st = TCPStream("10.10.31.45", 51204, "10.10.31.99", 80, start_ts=12.000)
http_st.c2s(b"GET /intranet/payroll_update.docx HTTP/1.1\r\nHost: 10.10.31.99\r\nUser-Agent: Microsoft-WebDAV-MiniRedir/10.0.19041\r\n\r\n")
http_st.s2c(b"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-IIS/10.0\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n")

http_t1_b64 = base64.b64encode(ntlm_type1("WKSTN-DEV09", "CORP")).decode()
http_st.c2s(f"GET /intranet/payroll_update.docx HTTP/1.1\r\nHost: 10.10.31.99\r\nAuthorization: NTLM {http_t1_b64}\r\n\r\n".encode())

resp_chal = bytes.fromhex("1122334455667788")
http_t2_b64 = base64.b64encode(ntlm_type2(resp_chal, "CORP", "INTRANET-FAKE", "corp.local", "intranet.corp.local")).decode()
http_st.s2c(f"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-IIS/10.0\r\nWWW-Authenticate: NTLM {http_t2_b64}\r\nContent-Length: 0\r\n\r\n".encode())

http_t3_b64 = base64.b64encode(ntlm_type3("CORP", "m.santos", "WKSTN-DEV09", resp_chal, b"m.santos-ntlm-hash")).decode()
http_st.c2s(f"GET /intranet/payroll_update.docx HTTP/1.1\r\nHost: 10.10.31.99\r\nAuthorization: NTLM {http_t3_b64}\r\n\r\n".encode())
http_st.s2c(b"HTTP/1.1 403 Forbidden\r\nServer: Microsoft-IIS/10.0\r\nContent-Length: 0\r\n\r\n")
http_st.close()

# =====================================================================
# PHASE C: Live SMB-to-SMB NTLM Relay (10.10.31.45 -> 10.10.31.99 -> 10.10.31.30 UNSIGNED)
# =====================================================================
relay_chal = bytes.fromhex("9f4e2a7c810bd355")
victim_to_relay = TCPStream("10.10.31.45", 52110, "10.10.31.99", 445, start_ts=22.000)
relay_to_target = TCPStream("10.10.31.99", 58902, "10.10.31.30", 445, start_ts=22.008)

victim_to_relay.c2s(smb2_neg_req(0), ts=22.018)
relay_to_target.c2s(smb2_neg_req(0), ts=22.022)
relay_to_target.s2c(smb2_neg_resp(0, sign_required=False), ts=22.027)
victim_to_relay.s2c(smb2_neg_resp(0, sign_required=False), ts=22.033)

relayed_t1 = ntlm_type1("WKSTN-DEV09", "CORP")
victim_to_relay.c2s(smb2_sess_req(1, wrap_spnego_init(relayed_t1)), ts=22.042)
relay_to_target.c2s(smb2_sess_req(1, wrap_spnego_init(relayed_t1)), ts=22.049)

relayed_t2 = ntlm_type2(relay_chal, "CORP", "APPSRV02", "corp.local", "appsrv02.corp.local")
sess_target = 0x0000319900000030
sess_victim = 0x0000314500000099
relay_to_target.s2c(smb2_sess_resp(1, 0xc0000016, wrap_spnego_resp(relayed_t2, neg_state=1), sess_target), ts=22.058)
victim_to_relay.s2c(smb2_sess_resp(1, 0xc0000016, wrap_spnego_resp(relayed_t2, neg_state=1), sess_victim), ts=22.069)

relayed_t3 = ntlm_type3("CORP", "m.santos", "WKSTN-DEV09", relay_chal, b"m.santos-ntlm-hash")
victim_to_relay.c2s(smb2_sess_req(2, wrap_spnego_resp(relayed_t3, neg_state=0, include_mech=False), session_id=sess_victim), ts=22.081)
relay_to_target.c2s(smb2_sess_req(2, wrap_spnego_resp(relayed_t3, neg_state=0, include_mech=False), session_id=sess_target), ts=22.090)

relay_to_target.s2c(smb2_sess_resp(2, 0x00000000, wrap_spnego_resp(b"", neg_state=0, include_mech=False), sess_target), ts=22.099)
victim_to_relay.s2c(smb2_sess_resp(2, 0xc000006d, wrap_spnego_resp(b"", neg_state=2, include_mech=False), sess_victim), ts=22.107)
victim_to_relay.close(dt=0.010)

relay_to_target.c2s(smb2_tree_req(3, sess_target, r"\\10.10.31.30\ADMIN$"), ts=22.130)
relay_to_target.s2c(smb2_tree_resp(3, sess_target, tree_id=1, share_type=1), ts=22.138)
relay_to_target.c2s(smb2_create_req(4, sess_target, 1, r"Temp\SAM.save"), ts=22.160)
relay_to_target.s2c(smb2_create_resp(4, sess_target, 1, 101), ts=22.168)
relay_to_target.c2s(smb2_create_req(5, sess_target, 1, r"Temp\SYSTEM.save"), ts=22.185)
relay_to_target.s2c(smb2_create_resp(5, sess_target, 1, 102), ts=22.193)
relay_to_target.close(dt=0.015)

# =====================================================================
# PHASE D: Pass-the-Hash (PtH) Multi-Host Admin Spray (ZERO Kerberos port 88!)
# =====================================================================
pth_targets = [
    ("10.10.31.31", 59101, 38.000, False, "4a1c8803ef2190b4", "SQLSRV01",    "sqlsrv01.corp.local",    r"\\10.10.31.31\ADMIN$", [r"Temp\sql_creds.tmp"]),
    ("10.10.31.32", 59102, 39.150, False, "5b2d9914f032a1c5", "BACKUPSRV01", "backupsrv01.corp.local", r"\\10.10.31.32\ADMIN$", [r"Temp\backup_keys.xml"]),
    ("10.10.31.33", 59103, 40.300, False, "6c3eaa250143b2d6", "WEBAPP03",    "webapp03.corp.local",    r"\\10.10.31.33\C$",     [r"inetpub\wwwroot\web.config"]),
    ("10.10.31.34", 59104, 41.450, True,  "7d4fbb361254c3e7", "BUILDSRV04",  "buildsrv04.corp.local",  r"\\10.10.31.34\ADMIN$", [r"Temp\ntds_dump.dit", r"Temp\SYSTEM.hiv"]),
]

for ip, sport, ts, sign_req, chal_hex, nb, dns, share, files in pth_targets:
    run_smb_ntlm_flow(
        "10.10.31.99", sport, ip, start_ts=ts,
        sign_required=sign_req,
        server_chal=bytes.fromhex(chal_hex),
        domain="CORP", user="svc_backup_adm", ws="DESKTOP-PTH01",
        server_nb=nb, server_dns=dns,
        share_path=share,
        create_files=files,
        seed=b"svc_backup_adm-stolen-nt-hash"
    )

RECORDS.sort(key=lambda r: r[0])
write_pcapng(OUT_PCAP, RECORDS)
print(f"Wrote {OUT_PCAP} ({len(RECORDS)} packets)")
