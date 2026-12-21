#!/usr/bin/env python3
"""
Generate authentic Active Directory Domain Controller Abuse PCAPNG for Lesson 34:
  lesson34_dc_abuse_dcsync.pcapng
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 34: Hunting Domain Controller Abuse: LDAP Enumeration, BloodHound Noise & DCSync
Pure Python standard library (zero external dependencies).

Enterprise AD Topology (10.30.10.0/24, realm CORP.LOCAL):
  - 10.30.10.10  DC01.corp.local         (Primary Domain Controller)
  - 10.30.10.11  DC02.corp.local         (Authorized Secondary Domain Controller)
  - 10.30.10.25  HR-APP-01.corp.local    (Legitimate HR / App Server)
  - 10.30.10.30  FIN-SRV-30.corp.local   (Internal Finance Server)
  - 10.30.10.31  ENG-WKS-31.corp.local   (Internal Engineering Workstation)
  - 10.30.10.88  WKSTN-DEV-88.corp.local (Compromised Attacker Workstation)

Forensic Tracks:
  Track 0 - Healthy Baseline:
    * HR-APP-01 (10.30.10.25) -> DC01 (10.30.10.10:389) single narrow LDAP lookup (sAMAccountName=a.okafor)
    * Authorized DC02 (10.30.10.11) -> DC01 (10.30.10.10) TCP 135 EPM + TCP 49668 DRSUAPI (DsBind + DsGetNCChanges)
  Track 1 - Suspicious LDAP Enumeration Burst (10.30.10.88 -> 10.30.10.10:389):
    * 6 rapid high-signal ASN.1 BER LDAP searchRequest queries (adminCount=1, servicePrincipalName=*,
      userAccountControl DONT_REQ_PREAUTH 4194304, trustedDomain, group+nTSecurityDescriptor, computer) + bulk searchResEntry bursts
  Track 2 - BloodHound / SharpHound Multi-Host Noise (10.30.10.88 -> 5 hosts in < 2.5s):
    * Rapid fan-out of DCE/RPC bindings to SAMR, LSARPC, and SRVSVC across 10.30.10.10, .11, .25, .30, .31
  Track 3 - Unauthorized DCSync Attack (10.30.10.88 -> 10.30.10.10):
    * Non-DC workstation hits TCP 135 EPM + TCP 49668 DRSUAPI (DsBind opnum 0, DsCrackNames opnum 12 for krbtgt & Administrator,
      and 2x DsGetNCChanges opnum 3 replicating krbtgt and Administrator hashes)
"""
import os, socket, struct, uuid

OUT_PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson34_dc_abuse_dcsync.pcapng")

MAC = {
    "10.30.10.10": bytes.fromhex("005056a11010"),
    "10.30.10.11": bytes.fromhex("005056a11011"),
    "10.30.10.25": bytes.fromhex("005056a11025"),
    "10.30.10.30": bytes.fromhex("005056a11030"),
    "10.30.10.31": bytes.fromhex("005056a11031"),
    "10.30.10.88": bytes.fromhex("005056a11088"),
}

# ---- Pure Python Ethernet / IPv4 / TCP / PCAPNG writer ----
def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

ip_id = 4000

def build_tcp_frame(src_ip: str, sport: int, dst_ip: str, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    global ip_id
    ip_id = (ip_id + 1) & 0xFFFF
    s_b = socket.inet_aton(src_ip)
    d_b = socket.inet_aton(dst_ip)
    tcp_hdr_no_csum = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 64240, 0, 0)
    pseudo = struct.pack("!4s4sBBH", s_b, d_b, 0, 6, len(tcp_hdr_no_csum) + len(payload))
    tcp_csum = checksum(pseudo + tcp_hdr_no_csum + payload)
    tcp_seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 64240, tcp_csum, 0) + payload
    total_len = 20 + len(tcp_seg)
    ip_hdr_no_csum = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, 6, 0, s_b, d_b)
    ip_csum = checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, 6, ip_csum, s_b, d_b)
    eth_hdr = MAC[dst_ip] + MAC[src_ip] + b"\x08\x00"
    return eth_hdr + ip_hdr + tcp_seg

def pcapng_block(btype: int, body: bytes) -> bytes:
    pad = (4 - (len(body) % 4)) % 4
    total_len = 12 + len(body) + pad
    return struct.pack("<II", btype, total_len) + body + (b"\x00" * pad) + struct.pack("<I", total_len)

class PcapNgFlowWriter:
    def __init__(self, path: str, start_ts: float = 1766275200.0):
        self.path = path
        self.t = start_ts
        self.frames = []

    def _emit(self, raw_frame: bytes, dt: float = 0.002):
        self.t += dt
        self.frames.append((self.t, raw_frame))

    def open_tcp(self, src_ip: str, sport: int, dst_ip: str, dport: int, dt: float = 0.01):
        c_seq = 100000 + len(self.frames) * 1000
        s_seq = 500000 + len(self.frames) * 1000
        self._emit(build_tcp_frame(src_ip, sport, dst_ip, dport, c_seq, 0, 0x02), dt)  # SYN
        c_seq += 1
        self._emit(build_tcp_frame(dst_ip, dport, src_ip, sport, s_seq, c_seq, 0x12), 0.001)  # SYN-ACK
        s_seq += 1
        self._emit(build_tcp_frame(src_ip, sport, dst_ip, dport, c_seq, s_seq, 0x10), 0.001)  # ACK
        return {"src": src_ip, "dst": dst_ip, "sport": sport, "dport": dport, "c_seq": c_seq, "s_seq": s_seq}

    def c2s(self, f: dict, payload: bytes, dt: float = 0.005):
        self._emit(build_tcp_frame(f["src"], f["sport"], f["dst"], f["dport"], f["c_seq"], f["s_seq"], 0x18, payload), dt)
        f["c_seq"] += len(payload)

    def s2c(self, f: dict, payload: bytes, dt: float = 0.004):
        self._emit(build_tcp_frame(f["dst"], f["dport"], f["src"], f["sport"], f["s_seq"], f["c_seq"], 0x18, payload), dt)
        f["s_seq"] += len(payload)

    def close_tcp(self, f: dict, dt: float = 0.005):
        self._emit(build_tcp_frame(f["src"], f["sport"], f["dst"], f["dport"], f["c_seq"], f["s_seq"], 0x11), dt)
        f["c_seq"] += 1
        self._emit(build_tcp_frame(f["dst"], f["dport"], f["src"], f["sport"], f["s_seq"], f["c_seq"], 0x11), 0.001)
        f["s_seq"] += 1
        self._emit(build_tcp_frame(f["src"], f["sport"], f["dst"], f["dport"], f["c_seq"], f["s_seq"], 0x10), 0.001)

    def save(self):
        shb = pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = pcapng_block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
        with open(self.path, "wb") as fp:
            fp.write(shb)
            fp.write(idb)
            for ts, raw in self.frames:
                ts_us = int(round(ts * 1_000_000))
                ts_hi = (ts_us >> 32) & 0xFFFFFFFF
                ts_lo = ts_us & 0xFFFFFFFF
                epb_body = struct.pack("<IIIII", 0, ts_hi, ts_lo, len(raw), len(raw)) + raw
                fp.write(pcapng_block(0x00000006, epb_body))
        return len(self.frames)

# ---- ASN.1 BER helpers for LDAPv3 ----
def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + ber_len(len(val)) + val

def ber_int(v: int) -> bytes:
    if v == 0:
        b = b"\x00"
    else:
        nbytes = (v.bit_length() + 8) // 8
        b = v.to_bytes(nbytes, "big", signed=True)
    return ber_tlv(0x02, b)

def ber_enum(v: int) -> bytes:
    return ber_tlv(0x0A, bytes([v]))

def ber_bool(v: bool) -> bytes:
    return ber_tlv(0x01, b"\xff" if v else b"\x00")

def ber_oct(s) -> bytes:
    b = s.encode("utf-8") if isinstance(s, str) else s
    return ber_tlv(0x04, b)

def ber_seq(items) -> bytes:
    return ber_tlv(0x30, b"".join(items))

def ber_set(items) -> bytes:
    return ber_tlv(0x31, b"".join(items))

def ldap_msg(msg_id: int, op: bytes) -> bytes:
    return ber_seq([ber_int(msg_id), op])

def ldap_bind_req(msg_id: int, dn: str, pw: str = "") -> bytes:
    body = ber_int(3) + ber_oct(dn) + ber_tlv(0x80, pw.encode("utf-8"))
    return ldap_msg(msg_id, ber_tlv(0x60, body))

def ldap_bind_resp(msg_id: int) -> bytes:
    body = ber_enum(0) + ber_oct("") + ber_oct("")
    return ldap_msg(msg_id, ber_tlv(0x61, body))

def ldap_filter_eq(attr: str, val: str) -> bytes:
    return ber_tlv(0xA3, ber_oct(attr) + ber_oct(val))

def ldap_filter_present(attr: str) -> bytes:
    return ber_tlv(0x87, attr.encode("utf-8"))

def ldap_filter_extensible(rule_oid: str, attr: str, val: str) -> bytes:
    return ber_tlv(0xA9,
        ber_tlv(0x81, rule_oid.encode("utf-8")) +
        ber_tlv(0x82, attr.encode("utf-8")) +
        ber_tlv(0x83, val.encode("utf-8"))
    )

def ldap_search_req(msg_id: int, base_dn: str, flt: bytes, attrs: list) -> bytes:
    body = (
        ber_oct(base_dn) +
        ber_enum(2) +   # wholeSubtree
        ber_enum(0) +   # neverDerefAliases
        ber_int(0) +
        ber_int(0) +
        ber_bool(False) +
        flt +
        ber_seq([ber_oct(a) for a in attrs])
    )
    return ldap_msg(msg_id, ber_tlv(0x63, body))

def ldap_search_entry(msg_id: int, dn: str, attrs_dict: dict) -> bytes:
    partial_attrs = []
    for k, vals in attrs_dict.items():
        partial_attrs.append(ber_seq([ber_oct(k), ber_set([ber_oct(v) for v in vals])]))
    body = ber_oct(dn) + ber_seq(partial_attrs)
    return ldap_msg(msg_id, ber_tlv(0x64, body))

def ldap_search_done(msg_id: int) -> bytes:
    body = ber_enum(0) + ber_oct("") + ber_oct("")
    return ldap_msg(msg_id, ber_tlv(0x65, body))

def ldap_unbind_req(msg_id: int) -> bytes:
    return ldap_msg(msg_id, ber_tlv(0x42, b""))

# ---- DCE/RPC v5.0 Connection-Oriented helpers ----
UUID_EPM     = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
UUID_DRSUAPI = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
UUID_SAMR    = "12345778-1234-abcd-ef00-0123456789ac"
UUID_LSARPC  = "12345778-1234-abcd-ef00-0123456789ab"
UUID_SRVSVC  = "4b324fc8-1670-01d3-1278-5a47bf6ee188"
UUID_NDR     = "8a885d04-1ceb-11c9-9fe8-08002b104860"

def uuid_le(u_str: str) -> bytes:
    return uuid.UUID(u_str).bytes_le

def dcerpc_bind(call_id: int, iface_uuid: str, ver_maj: int = 4, ver_min: int = 0) -> bytes:
    ctx = (
        struct.pack("<HBB", 0, 1, 0) +
        uuid_le(iface_uuid) + struct.pack("<HH", ver_maj, ver_min) +
        uuid_le(UUID_NDR) + struct.pack("<HH", 2, 0)
    )
    body = struct.pack("<HHIBBBx", 4280, 4280, 0, 1, 0, 0) + ctx
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB I H H I", 5, 0, 11, 0x03, 0x00000010, frag_len, 0, call_id)
    return hdr + body

def dcerpc_bind_ack(call_id: int, sec_addr: str = "49668") -> bytes:
    sec_b = sec_addr.encode("ascii") + b"\x00"
    pad = (4 - ((2 + len(sec_b)) % 4)) % 4
    res = struct.pack("<HH", 0, 0) + uuid_le(UUID_NDR) + struct.pack("<HH", 2, 0)
    body = (
        struct.pack("<HHIH", 4280, 4280, 0x00010001, len(sec_b)) +
        sec_b + (b"\x00" * pad) +
        struct.pack("<BBH", 1, 0, 0) + res
    )
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB I H H I", 5, 0, 12, 0x03, 0x00000010, frag_len, 0, call_id)
    return hdr + body

def dcerpc_request(call_id: int, opnum: int, stub: bytes) -> bytes:
    frag_len = 24 + len(stub)
    hdr = struct.pack("<BBBB I H H I I H H", 5, 0, 0, 0x03, 0x00000010, frag_len, 0, call_id, len(stub), 0, opnum)
    return hdr + stub

def dcerpc_response(call_id: int, stub: bytes) -> bytes:
    frag_len = 24 + len(stub)
    hdr = struct.pack("<BBBB I H H I I H B B", 5, 0, 2, 0x03, 0x00000010, frag_len, 0, call_id, len(stub), 0, 0, 0)
    return hdr + stub

def ndr_utf16_str(s: str) -> bytes:
    b = (s + "\x00").encode("utf-16le")
    nchars = len(s) + 1
    return struct.pack("<III", nchars, 0, nchars) + b

def stub_epm_map_req() -> bytes:
    return struct.pack("<II", 0, 0) + (b"\x00" * 20) + struct.pack("<I", 1)

def stub_epm_map_resp() -> bytes:
    return (b"\x00" * 20) + struct.pack("<IIIII", 0, 1, 0, 0, 0)

def stub_drsuapi_dsbind_req() -> bytes:
    return struct.pack("<II", 0, 0)

def stub_drsuapi_dsbind_resp() -> bytes:
    return struct.pack("<I", 0) + (b"\x11\x22\x33\x44" + b"\x00" * 16) + struct.pack("<I", 0)

def stub_drsuapi_dscracknames_req(target_name: str) -> bytes:
    h = b"\x11\x22\x33\x44" + b"\x00" * 16
    req1 = struct.pack("<IIIIIII", 1252, 1033, 0, 0xFFFFFFF9, 0xFFFFFFFB, 1, 0x00020000)
    arr = struct.pack("<II", 1, 0x00020004) + ndr_utf16_str(target_name)
    return h + struct.pack("<II", 1, 1) + req1 + arr

def stub_drsuapi_dscracknames_resp() -> bytes:
    return struct.pack("<IIII", 1, 1, 0, 0)

def stub_drsuapi_dsgetncchanges_req(target_guid: str) -> bytes:
    # DRSUAPI DsGetNCChanges (opnum 3) Request V5 — exact NDR layout for TShark 4.4.19
    h = b"\x11\x22\x33\x44" + b"\x00" * 16
    # level=5, switch_is=5, plus 4-byte alignment padding to 8-byte boundary (since Req5 contains uint64)
    hdr = h + struct.pack("<III", 5, 5, 0)
    dsa_dest = uuid_le("11111111-2222-3333-4444-555555555555")
    inv_src  = uuid_le("00000000-0000-0000-0000-000000000000")
    # pNC = unique ptr 0x00020000 (deferred after fixed fields, or inline? Wait: in NDR, pointer referent is deferred!)
    # Fixed fields of Req5:
    #   dsa_dest(16) + inv_src(16) + pNC_ptr(4) + 4-byte pad for uint64 Highwatermark(24)
    #   + pUpToDateVec_ptr(4=NULL) + replica_flags(4) + max_object_count(4) + max_ndr_size(4) + extended_op(4) + fsmo_info(8)
    fixed = (
        dsa_dest + inv_src +
        struct.pack("<II", 0x00020000, 0) +   # pNC ptr + 4-byte align for Highwatermark (8-byte aligned)
        struct.pack("<QQQ", 0, 0, 0) +        # Highwatermark (tmp_highest_usn, reserved_usn, highest_usn)
        struct.pack("<IIIII", 0, 0x00000060, 1, 0x00A00000, 6) +  # uptodateness=NULL, flags, max_obj, max_ndr, ext_op
        struct.pack("<Q", 0)                  # fsmo_info
    )
    # Deferred pNC (drsuapi_DsReplicaObjectIdentifier):
    #   ndr_size(4) + ndr_size_sid(4) + guid(16) + sid(28) + name_len(4) + dn(conformant varying? or utf16z)
    # Let's include minimal DsReplicaObjectIdentifier with target_guid and dn="DC=corp,DC=local"
    pnc = (
        struct.pack("<II", 58, 0) +
        uuid_le(target_guid) +
        (b"\x00" * 28) +
        struct.pack("<II", 0, 1) +
        b"\x00\x00\x00\x00"
    )
    return hdr + fixed + pnc

def main():
    os.makedirs(os.path.dirname(OUT_PCAP), exist_ok=True)
    fw = PcapNgFlowWriter(OUT_PCAP)

    # =========================================================================
    # TRACK 0: HEALTHY BASELINE
    # 0a. HR-APP-01 (10.30.10.25) -> DC01 (10.30.10.10:389) single narrow LDAP lookup
    # =========================================================================
    f0 = fw.open_tcp("10.30.10.25", 51420, "10.30.10.10", 389, dt=0.50)
    fw.c2s(f0, ldap_bind_req(1, "CN=svc_hrapp,OU=ServiceAccounts,DC=corp,DC=local", "HRApp!2026"))
    fw.s2c(f0, ldap_bind_resp(1))
    fw.c2s(f0, ldap_search_req(2, "OU=Employees,DC=corp,DC=local",
           ldap_filter_eq("sAMAccountName", "a.okafor"),
           ["displayName", "mail", "department", "title"]), dt=0.05)
    fw.s2c(f0, ldap_search_entry(2, "CN=Amara Okafor,OU=Employees,DC=corp,DC=local", {
        "displayName": ["Amara Okafor"],
        "mail": ["a.okafor@corp.local"],
        "department": ["Human Resources"],
        "title": ["HR Operations Lead"],
    }))
    fw.s2c(f0, ldap_search_done(2))
    fw.c2s(f0, ldap_unbind_req(3))
    fw.close_tcp(f0)

    # 0b. Authorized DC02 (10.30.10.11) -> DC01 (10.30.10.10) EPM + DRSUAPI replication
    f0_epm = fw.open_tcp("10.30.10.11", 52100, "10.30.10.10", 135, dt=1.20)
    fw.c2s(f0_epm, dcerpc_bind(1, UUID_EPM, 3, 0))
    fw.s2c(f0_epm, dcerpc_bind_ack(1, "135"))
    fw.c2s(f0_epm, dcerpc_request(2, 3, stub_epm_map_req()))
    fw.s2c(f0_epm, dcerpc_response(2, stub_epm_map_resp()))
    fw.close_tcp(f0_epm)

    f0_drs = fw.open_tcp("10.30.10.11", 52101, "10.30.10.10", 49668, dt=0.08)
    fw.c2s(f0_drs, dcerpc_bind(1, UUID_DRSUAPI, 4, 0))
    fw.s2c(f0_drs, dcerpc_bind_ack(1, "49668"))
    fw.c2s(f0_drs, dcerpc_request(2, 0, stub_drsuapi_dsbind_req()))
    fw.s2c(f0_drs, dcerpc_response(2, stub_drsuapi_dsbind_resp()))
    fw.c2s(f0_drs, dcerpc_request(3, 3, stub_drsuapi_dsgetncchanges_req("aaaaaaaa-0000-0000-0000-000000000001")), dt=0.05)
    fw.close_tcp(f0_drs)

    # =========================================================================
    # TRACK 1: SUSPICIOUS LDAP ENUMERATION BURST (10.30.10.88 -> 10.30.10.10:389)
    # =========================================================================
    f1 = fw.open_tcp("10.30.10.88", 54110, "10.30.10.10", 389, dt=2.00)
    fw.c2s(f1, ldap_bind_req(1, "CN=d.mensah,OU=Engineering,DC=corp,DC=local", "EngPass2026!"))
    fw.s2c(f1, ldap_bind_resp(1))

    # Query 1: (adminCount=1)
    fw.c2s(f1, ldap_search_req(2, "DC=corp,DC=local",
           ldap_filter_eq("adminCount", "1"),
           ["sAMAccountName", "memberOf", "nTSecurityDescriptor", "pwdLastSet"]), dt=0.04)
    for dn, sam in [
        ("CN=Administrator,CN=Users,DC=corp,DC=local", "Administrator"),
        ("CN=Domain Admins,CN=Users,DC=corp,DC=local", "Domain Admins"),
        ("CN=Enterprise Admins,CN=Users,DC=corp,DC=local", "Enterprise Admins"),
        ("CN=svc_backup_admin,OU=ServiceAccounts,DC=corp,DC=local", "svc_backup_admin"),
        ("CN=krbtgt,CN=Users,DC=corp,DC=local", "krbtgt"),
    ]:
        fw.s2c(f1, ldap_search_entry(2, dn, {"sAMAccountName": [sam], "adminCount": ["1"]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(2))

    # Query 2: (servicePrincipalName=*)
    fw.c2s(f1, ldap_search_req(3, "DC=corp,DC=local",
           ldap_filter_present("servicePrincipalName"),
           ["sAMAccountName", "servicePrincipalName", "pwdLastSet"]), dt=0.06)
    for dn, sam, spn in [
        ("CN=svc_mssql,OU=ServiceAccounts,DC=corp,DC=local", "svc_mssql", "MSSQLSvc/FIN-SRV-30.corp.local:1433"),
        ("CN=svc_iis_erp,OU=ServiceAccounts,DC=corp,DC=local", "svc_iis_erp", "HTTP/erp.corp.local"),
        ("CN=svc_backup_admin,OU=ServiceAccounts,DC=corp,DC=local", "svc_backup_admin", "BACKUP/dc01.corp.local"),
    ]:
        fw.s2c(f1, ldap_search_entry(3, dn, {"sAMAccountName": [sam], "servicePrincipalName": [spn]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(3))

    # Query 3: (userAccountControl:1.2.840.113556.1.4.803:=4194304)
    fw.c2s(f1, ldap_search_req(4, "DC=corp,DC=local",
           ldap_filter_extensible("1.2.840.113556.1.4.803", "userAccountControl", "4194304"),
           ["sAMAccountName", "userAccountControl", "pwdLastSet"]), dt=0.06)
    fw.s2c(f1, ldap_search_entry(4, "CN=svc_legacy_scan,OU=ServiceAccounts,DC=corp,DC=local",
           {"sAMAccountName": ["svc_legacy_scan"], "userAccountControl": ["4260352"]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(4))

    # Query 4: (objectClass=trustedDomain)
    fw.c2s(f1, ldap_search_req(5, "DC=corp,DC=local",
           ldap_filter_eq("objectClass", "trustedDomain"),
           ["trustPartner", "trustDirection", "trustType", "nTSecurityDescriptor"]), dt=0.06)
    fw.s2c(f1, ldap_search_entry(5, "CN=partner.corp.local,CN=System,DC=corp,DC=local",
           {"trustPartner": ["partner.corp.local"], "trustDirection": ["3"]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(5))

    # Query 5: (objectCategory=group)
    fw.c2s(f1, ldap_search_req(6, "DC=corp,DC=local",
           ldap_filter_eq("objectCategory", "group"),
           ["sAMAccountName", "member", "nTSecurityDescriptor", "objectSid"]), dt=0.06)
    for dn, sam in [
        ("CN=Domain Admins,CN=Users,DC=corp,DC=local", "Domain Admins"),
        ("CN=Account Operators,CN=Builtin,DC=corp,DC=local", "Account Operators"),
        ("CN=Backup Operators,CN=Builtin,DC=corp,DC=local", "Backup Operators"),
        ("CN=Remote Desktop Users,CN=Builtin,DC=corp,DC=local", "Remote Desktop Users"),
    ]:
        fw.s2c(f1, ldap_search_entry(6, dn, {"sAMAccountName": [sam], "member": ["CN=svc_backup_admin,OU=ServiceAccounts,DC=corp,DC=local"]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(6))

    # Query 6: (objectCategory=computer)
    fw.c2s(f1, ldap_search_req(7, "DC=corp,DC=local",
           ldap_filter_eq("objectCategory", "computer"),
           ["dNSHostName", "operatingSystem", "nTSecurityDescriptor"]), dt=0.06)
    for cn, host in [
        ("DC01", "DC01.corp.local"),
        ("DC02", "DC02.corp.local"),
        ("HR-APP-01", "HR-APP-01.corp.local"),
        ("FIN-SRV-30", "FIN-SRV-30.corp.local"),
        ("ENG-WKS-31", "ENG-WKS-31.corp.local"),
    ]:
        fw.s2c(f1, ldap_search_entry(7, f"CN={cn},OU=Computers,DC=corp,DC=local", {"dNSHostName": [host]}), dt=0.003)
    fw.s2c(f1, ldap_search_done(7))

    fw.c2s(f1, ldap_unbind_req(8))
    fw.close_tcp(f1)

    # =========================================================================
    # TRACK 2: BLOODHOUND / SHARPHOUND MULTI-HOST FAN-OUT (< 2.5s across 5 hosts)
    # =========================================================================
    targets = ["10.30.10.10", "10.30.10.11", "10.30.10.25", "10.30.10.30", "10.30.10.31"]
    sport_base = 55200
    for idx, tip in enumerate(targets):
        fs = fw.open_tcp("10.30.10.88", sport_base + idx * 3, tip, 49669, dt=0.12)
        fw.c2s(fs, dcerpc_bind(1, UUID_SAMR, 1, 0), dt=0.02)
        fw.s2c(fs, dcerpc_bind_ack(1, "49669"), dt=0.01)
        fw.close_tcp(fs)

        fl = fw.open_tcp("10.30.10.88", sport_base + idx * 3 + 1, tip, 49670, dt=0.08)
        fw.c2s(fl, dcerpc_bind(1, UUID_LSARPC, 0, 0), dt=0.02)
        fw.s2c(fl, dcerpc_bind_ack(1, "49670"), dt=0.01)
        fw.close_tcp(fl)

        fv = fw.open_tcp("10.30.10.88", sport_base + idx * 3 + 2, tip, 49671, dt=0.08)
        fw.c2s(fv, dcerpc_bind(1, UUID_SRVSVC, 3, 0), dt=0.02)
        fw.s2c(fv, dcerpc_bind_ack(1, "49671"), dt=0.01)
        fw.close_tcp(fv)

    # =========================================================================
    # TRACK 3: UNAUTHORIZED DCSYNC ATTACK (10.30.10.88 -> 10.30.10.10)
    # =========================================================================
    f3_epm = fw.open_tcp("10.30.10.88", 56400, "10.30.10.10", 135, dt=1.50)
    fw.c2s(f3_epm, dcerpc_bind(1, UUID_EPM, 3, 0))
    fw.s2c(f3_epm, dcerpc_bind_ack(1, "135"))
    fw.c2s(f3_epm, dcerpc_request(2, 3, stub_epm_map_req()))
    fw.s2c(f3_epm, dcerpc_response(2, stub_epm_map_resp()))
    fw.close_tcp(f3_epm)

    f3_drs = fw.open_tcp("10.30.10.88", 56401, "10.30.10.10", 49668, dt=0.06)
    fw.c2s(f3_drs, dcerpc_bind(1, UUID_DRSUAPI, 4, 0))
    fw.s2c(f3_drs, dcerpc_bind_ack(1, "49668"))
    fw.c2s(f3_drs, dcerpc_request(2, 0, stub_drsuapi_dsbind_req()), dt=0.03)
    fw.s2c(f3_drs, dcerpc_response(2, stub_drsuapi_dsbind_resp()), dt=0.02)
    fw.c2s(f3_drs, dcerpc_request(3, 12, stub_drsuapi_dscracknames_req("CORP\\krbtgt")), dt=0.04)
    fw.s2c(f3_drs, dcerpc_response(3, stub_drsuapi_dscracknames_resp()), dt=0.02)
    fw.c2s(f3_drs, dcerpc_request(4, 12, stub_drsuapi_dscracknames_req("CORP\\Administrator")), dt=0.04)
    fw.s2c(f3_drs, dcerpc_response(4, stub_drsuapi_dscracknames_resp()), dt=0.02)
    fw.c2s(f3_drs, dcerpc_request(5, 3, stub_drsuapi_dsgetncchanges_req("deadbeef-0000-0000-0000-000000000502")), dt=0.05)
    fw.c2s(f3_drs, dcerpc_request(6, 3, stub_drsuapi_dsgetncchanges_req("deadbeef-0000-0000-0000-000000000500")), dt=0.05)
    fw.close_tcp(f3_drs)

    total = fw.save()
    print(f"Wrote {OUT_PCAP} ({total} frames)")

if __name__ == "__main__":
    main()
