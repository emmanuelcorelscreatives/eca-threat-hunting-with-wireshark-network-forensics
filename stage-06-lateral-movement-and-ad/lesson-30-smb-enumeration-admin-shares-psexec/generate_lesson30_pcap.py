#!/usr/bin/env python3
"""
Generate realistic enterprise SMB2 + DCE-RPC PsExec Lateral Movement incident PCAPNG
for Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 30: Hunting SMB Enumeration, Admin Shares (ADMIN$, C$, IPC$) & PsExec Execution
Pure Python standard library (zero external dependencies).
"""
import os, socket, struct, uuid

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson30_smb_psexec.pcapng")

# Hosts on corporate subnet 10.10.30.0/24
SRV_IP, SRV_MAC = "10.10.30.25", "00:50:56:30:00:25"   # SRV-APP01 (target file/app server)
BEN_IP, BEN_MAC = "10.10.30.15", "00:50:56:30:00:15"   # WKSTN-FIN15 (benign workstation)
ATK_IP, ATK_MAC = "10.10.30.42", "00:50:56:30:00:42"   # WKSTN-OPS42 (compromised pivot)

BASE_TIME = 1766235600.0  # 2025-12-20 13:00:00 UTC


def mac_bytes(m: str) -> bytes:
    return bytes(int(x, 16) for x in m.split(":"))


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_eth_ip_tcp(src_mac, dst_mac, src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b""):
    s_ip = socket.inet_aton(src_ip)
    d_ip = socket.inet_aton(dst_ip)
    tcp_hdr_no_ck = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 65535, 0, 0)
    pseudo = struct.pack("!4s4sBBH", s_ip, d_ip, 0, 6, len(tcp_hdr_no_ck) + len(payload))
    tcp_ck = ip_checksum(pseudo + tcp_hdr_no_ck + payload)
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 65535, tcp_ck, 0)
    tot_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr_no_ck = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, (seq & 0xFFFF), 0x4000, 64, 6, 0, s_ip, d_ip)
    ip_ck = ip_checksum(ip_hdr_no_ck)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot_len, (seq & 0xFFFF), 0x4000, 64, 6, ip_ck, s_ip, d_ip)
    eth = mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", 0x0800)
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


TCP_FIN, TCP_SYN, TCP_ACK, TCP_PSH = 0x01, 0x02, 0x10, 0x08


class TcpStream:
    def __init__(self, cli_ip, cli_mac, cli_port, srv_ip, srv_mac, srv_port, start_t, pkts):
        self.cli_ip, self.cli_mac, self.cli_port = cli_ip, cli_mac, cli_port
        self.srv_ip, self.srv_mac, self.srv_port = srv_ip, srv_mac, srv_port
        self.cseq = 100000 + cli_port
        self.sseq = 500000 + cli_port
        self.t = start_t
        self.pkts = pkts
        self.msg_id = 0
        self.session_id = 0

    def _emit(self, c2s, flags, payload=b"", dt=0.004):
        self.t += dt
        if c2s:
            raw = build_eth_ip_tcp(self.cli_mac, self.srv_mac, self.cli_ip, self.srv_ip,
                                   self.cli_port, self.srv_port, self.cseq, self.sseq, flags, payload)
            self.cseq += len(payload) + (1 if (flags & (TCP_SYN | TCP_FIN)) else 0)
        else:
            raw = build_eth_ip_tcp(self.srv_mac, self.cli_mac, self.srv_ip, self.cli_ip,
                                   self.srv_port, self.cli_port, self.sseq, self.cseq, flags, payload)
            self.sseq += len(payload) + (1 if (flags & (TCP_SYN | TCP_FIN)) else 0)
        self.pkts.append((self.t, raw))

    def handshake(self):
        self._emit(True, TCP_SYN, dt=0.010)
        self._emit(False, TCP_SYN | TCP_ACK, dt=0.002)
        self._emit(True, TCP_ACK, dt=0.001)

    def close_tcp(self):
        self._emit(True, TCP_FIN | TCP_ACK, dt=0.015)
        self._emit(False, TCP_FIN | TCP_ACK, dt=0.002)
        self._emit(True, TCP_ACK, dt=0.001)

    def smb2_exchange(self, cmd, req_body, resp_body, tree_id=0, dt_req=0.08, dt_resp=0.004):
        mid = self.msg_id
        self.msg_id += 1
        req_hdr = smb2_header(cmd, mid, tree_id=tree_id, session_id=self.session_id, is_resp=False)
        resp_hdr = smb2_header(cmd, mid, tree_id=tree_id, session_id=self.session_id, is_resp=True)
        self._emit(True, TCP_PSH | TCP_ACK, nbss(req_hdr + req_body), dt=dt_req)
        self._emit(False, TCP_PSH | TCP_ACK, nbss(resp_hdr + resp_body), dt=dt_resp)


def nbss(payload: bytes) -> bytes:
    n = len(payload)
    return b"\x00" + n.to_bytes(3, "big") + payload


def smb2_header(cmd, msg_id, tree_id=0, session_id=0, is_resp=False, status=0):
    flags = 0x00000001 if is_resp else 0x00000000
    return struct.pack(
        "<4sHHIHHIIQIIQ16s",
        b"\xfeSMB", 64, 1, status, cmd, 1, flags, 0,
        msg_id, 0xFEFF, tree_id, session_id, b"\x00" * 16
    )


def smb2_negotiate_req():
    client_guid = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
    return struct.pack("<HHHHI16sQHH", 36, 2, 1, 0, 0, client_guid, 0, 0x0210, 0x0300)


def smb2_negotiate_resp():
    srv_guid = uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").bytes_le
    return struct.pack(
        "<HHHH16sIIIIQQHHI",
        65, 1, 0x0300, 0, srv_guid, 0, 65536, 65536, 65536,
        133791636000000000, 133791000000000000, 128, 0, 0
    )


def smb2_tree_connect_req(path: str):
    buf = path.encode("utf-16-le")
    return struct.pack("<HHHH", 9, 0, 72, len(buf)) + buf


def smb2_tree_connect_resp(is_pipe=False):
    stype = 2 if is_pipe else 1
    return struct.pack("<HBBIII", 16, stype, 0, 0, 0, 0x001F01FF)


def smb2_tree_disconnect():
    return struct.pack("<HH", 4, 0)


def smb2_create_req(filename: str, disposition=1, desired_access=0x0012019F):
    buf = filename.encode("utf-16-le")
    return struct.pack(
        "<HBBIQQIIIIIHHII",
        57, 0, 0, 2, 0, 0,
        desired_access, 0x80, 7, disposition, 0,
        120, len(buf), 0, 0
    ) + buf


def smb2_create_resp(file_id: bytes, action=1, eof=0):
    return struct.pack(
        "<HBBIQQQQQQII16sII",
        89, 0, 0, action,
        133791636000000000, 133791636000000000, 133791636000000000, 133791636000000000,
        eof, eof, 0x80, 0, file_id, 0, 0
    ) + b"\x00"


def smb2_write_req(file_id: bytes, data: bytes, offset=0):
    return struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), offset, file_id, 0, 0, 0, 0, 0) + data


def smb2_write_resp(count: int):
    return struct.pack("<HHIHH", 17, 0, count, 0, 0) + b"\x00\x00\x00\x00"


def smb2_read_req(file_id: bytes, length=256, offset=0):
    return struct.pack("<HBBIQ16sIIIHH", 49, 0, 0, length, offset, file_id, 0, 0, 0, 0, 0) + b"\x00"


def smb2_read_resp(data: bytes):
    return struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data


def smb2_setinfo_delete_req(file_id: bytes):
    return struct.pack("<HBBIHHI16s", 33, 1, 13, 1, 96, 0, 0, file_id) + b"\x01"


def smb2_setinfo_resp():
    return struct.pack("<H", 2)


def smb2_close_req(file_id: bytes):
    return struct.pack("<HHI16s", 24, 0, 0, file_id)


def smb2_close_resp(eof=0):
    return struct.pack(
        "<HHIQQQQQQI",
        60, 0, 0,
        133791636000000000, 133791636000000000, 133791636000000000, 133791636000000000,
        eof, eof, 0x80
    )


def dcerpc_bind(iface_uuid: str, ver_major: int, call_id: int) -> bytes:
    ndr_uuid = uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860").bytes_le
    if_bytes = uuid.UUID(iface_uuid).bytes_le
    ctx_item = struct.pack("<HBx16sHH16sI", 0, 1, if_bytes, ver_major, 0, ndr_uuid, 2)
    body = struct.pack("<HHIBxxx", 4280, 4280, 0, 1) + ctx_item
    frag_len = 16 + len(body)
    hdr = struct.pack("<BBBB4sHHI", 5, 0, 11, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id)
    return hdr + body


def dcerpc_request(opnum: int, call_id: int, stub: bytes) -> bytes:
    frag_len = 24 + len(stub)
    hdr = struct.pack("<BBBB4sHHIIHH", 5, 0, 0, 0x03, b"\x10\x00\x00\x00", frag_len, 0, call_id, len(stub), 0, opnum)
    return hdr + stub


def ndr_wstr(txt: str, ptr=None) -> bytes:
    u = (txt + "\x00").encode("utf-16-le")
    n = len(txt) + 1
    pad = (4 - (len(u) % 4)) % 4
    hdr = (struct.pack("<I", ptr) if ptr is not None else b"") + struct.pack("<III", n, 0, n)
    return hdr + u + b"\x00" * pad


def fid(n: int) -> bytes:
    return struct.pack("<QQ", 0x3000000000000000 + n, n)


def build_pcap():
    pkts = []

    # 1. BENIGN BASELINE: WKSTN-FIN15 (10.10.30.15) -> SRV-APP01 (10.10.30.25)
    ben = TcpStream(BEN_IP, BEN_MAC, 51204, SRV_IP, SRV_MAC, 445, BASE_TIME, pkts)
    ben.handshake()
    ben.smb2_exchange(0x0000, smb2_negotiate_req(), smb2_negotiate_resp(), dt_req=0.05)
    ben.session_id = 0x0000000000001015
    ben.smb2_exchange(0x0003, smb2_tree_connect_req(r"\\10.10.30.25\SharedDocs"), smb2_tree_connect_resp(False), tree_id=1, dt_req=0.12)
    f_doc = fid(1)
    ben.smb2_exchange(0x0005, smb2_create_req("Q4_Budget_Summary.xlsx", disposition=1), smb2_create_resp(f_doc, eof=4096), tree_id=1, dt_req=0.15)
    ben.smb2_exchange(0x0008, smb2_read_req(f_doc, 128), smb2_read_resp(b"PK\x03\x04Q4 Budget Summary - Emmanuel Corels Academy Finance Dept"), tree_id=1, dt_req=0.10)
    ben.smb2_exchange(0x0006, smb2_close_req(f_doc), smb2_close_resp(4096), tree_id=1, dt_req=0.20)
    ben.smb2_exchange(0x0004, smb2_tree_disconnect(), smb2_tree_disconnect(), tree_id=1, dt_req=0.10)
    ben.close_tcp()

    # 2. ATTACKER LATERAL MOVEMENT: WKSTN-OPS42 (10.10.30.42) -> SRV-APP01 (10.10.30.25)
    atk = TcpStream(ATK_IP, ATK_MAC, 54321, SRV_IP, SRV_MAC, 445, BASE_TIME + 4.5, pkts)
    atk.handshake()
    atk.smb2_exchange(0x0000, smb2_negotiate_req(), smb2_negotiate_resp(), dt_req=0.05)
    atk.session_id = 0x0000000000002042

    # Phase A: SMB Enumeration & Admin Shares
    atk.smb2_exchange(0x0003, smb2_tree_connect_req(r"\\10.10.30.25\IPC$"), smb2_tree_connect_resp(True), tree_id=1, dt_req=0.25)

    f_srvsvc = fid(10)
    atk.smb2_exchange(0x0005, smb2_create_req("srvsvc", disposition=1), smb2_create_resp(f_srvsvc), tree_id=1, dt_req=0.30)
    bind_srvsvc = dcerpc_bind("4b324fc8-1670-01d3-1278-5a47bf6ee188", 3, 1)
    atk.smb2_exchange(0x0009, smb2_write_req(f_srvsvc, bind_srvsvc), smb2_write_resp(len(bind_srvsvc)), tree_id=1, dt_req=0.08)
    atk.smb2_exchange(0x0006, smb2_close_req(f_srvsvc), smb2_close_resp(), tree_id=1, dt_req=0.12)

    f_samr = fid(11)
    atk.smb2_exchange(0x0005, smb2_create_req("samr", disposition=1), smb2_create_resp(f_samr), tree_id=1, dt_req=0.35)
    bind_samr = dcerpc_bind("12345778-1234-abcd-ef00-0123456789ac", 1, 2)
    atk.smb2_exchange(0x0009, smb2_write_req(f_samr, bind_samr), smb2_write_resp(len(bind_samr)), tree_id=1, dt_req=0.08)
    atk.smb2_exchange(0x0006, smb2_close_req(f_samr), smb2_close_resp(), tree_id=1, dt_req=0.12)

    f_lsarpc = fid(12)
    atk.smb2_exchange(0x0005, smb2_create_req("lsarpc", disposition=1), smb2_create_resp(f_lsarpc), tree_id=1, dt_req=0.30)
    bind_lsarpc = dcerpc_bind("12345778-1234-abcd-ef00-0123456789ab", 0, 3)
    atk.smb2_exchange(0x0009, smb2_write_req(f_lsarpc, bind_lsarpc), smb2_write_resp(len(bind_lsarpc)), tree_id=1, dt_req=0.08)
    atk.smb2_exchange(0x0006, smb2_close_req(f_lsarpc), smb2_close_resp(), tree_id=1, dt_req=0.12)

    atk.smb2_exchange(0x0003, smb2_tree_connect_req(r"\\10.10.30.25\C$"), smb2_tree_connect_resp(False), tree_id=2, dt_req=0.45)
    f_cprobe = fid(13)
    atk.smb2_exchange(0x0005, smb2_create_req(r"Windows\System32\config\SAM", disposition=1, desired_access=0x00120089), smb2_create_resp(f_cprobe, eof=65536), tree_id=2, dt_req=0.20)
    atk.smb2_exchange(0x0006, smb2_close_req(f_cprobe), smb2_close_resp(65536), tree_id=2, dt_req=0.15)

    atk.smb2_exchange(0x0003, smb2_tree_connect_req(r"\\10.10.30.25\ADMIN$"), smb2_tree_connect_resp(False), tree_id=3, dt_req=0.50)

    # Phase B: PsExec Remote Execution Chain
    f_psexec = fid(20)
    atk.smb2_exchange(0x0005, smb2_create_req("PSEXESVC.exe", disposition=5, desired_access=0x0013019F), smb2_create_resp(f_psexec, action=2, eof=0), tree_id=3, dt_req=0.60)
    pe_payload = (
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
        b"\xb8\x00\x00\x00\x00\x00\x00\x00@\x00\x00\x00\x00\x00\x00\x00"
        b"This program cannot be run in DOS mode.\r\n$"
        + b"\x00" * 16 + b"PE\x00\x00\x4c\x01\x03\x00PSEXESVC_REMOTE_EXEC_BINARY_PAYLOAD" + b"\x90" * 128
    )
    atk.smb2_exchange(0x0009, smb2_write_req(f_psexec, pe_payload, offset=0), smb2_write_resp(len(pe_payload)), tree_id=3, dt_req=0.10)
    atk.smb2_exchange(0x0006, smb2_close_req(f_psexec), smb2_close_resp(len(pe_payload)), tree_id=3, dt_req=0.15)

    # Open svcctl on IPC$ -> Bind -> CreateServiceW (opnum 12) -> StartServiceW (opnum 19)
    f_svcctl = fid(21)
    atk.smb2_exchange(0x0005, smb2_create_req("svcctl", disposition=1), smb2_create_resp(f_svcctl), tree_id=1, dt_req=0.35)
    bind_svcctl = dcerpc_bind("367abb81-9844-35f1-ad32-98f038001003", 2, 10)
    atk.smb2_exchange(0x0009, smb2_write_req(f_svcctl, bind_svcctl), smb2_write_resp(len(bind_svcctl)), tree_id=1, dt_req=0.08)

    sc_handle = b"\x00\x00\x00\x00" + uuid.UUID("12345678-1234-5678-1234-567812345678").bytes_le
    svc_stub = (
        sc_handle
        + ndr_wstr("PSEXESVC")
        + ndr_wstr("PSEXESVC", ptr=0x00020000)
        + struct.pack("<IIII", 0x000F01FF, 0x10, 0x03, 0x01)
        + ndr_wstr(r"%SystemRoot%\PSEXESVC.exe")
        + struct.pack("<IIIIIII", 0, 0, 0, 0, 0, 0, 0)
    )
    req_create_svc = dcerpc_request(12, 11, svc_stub)
    atk.smb2_exchange(0x0009, smb2_write_req(f_svcctl, req_create_svc), smb2_write_resp(len(req_create_svc)), tree_id=1, dt_req=0.12)

    start_stub = sc_handle + struct.pack("<II", 0, 0)
    req_start_svc = dcerpc_request(19, 12, start_stub)
    atk.smb2_exchange(0x0009, smb2_write_req(f_svcctl, req_start_svc), smb2_write_resp(len(req_start_svc)), tree_id=1, dt_req=0.12)
    atk.smb2_exchange(0x0006, smb2_close_req(f_svcctl), smb2_close_resp(), tree_id=1, dt_req=0.10)

    # Interactive PsExec named pipes
    f_stdin, f_stdout, f_stderr = fid(22), fid(23), fid(24)
    atk.smb2_exchange(0x0005, smb2_create_req("PSEXESVC-WKSTN-OPS42-stdin",  disposition=1), smb2_create_resp(f_stdin),  tree_id=1, dt_req=0.40)
    atk.smb2_exchange(0x0005, smb2_create_req("PSEXESVC-WKSTN-OPS42-stdout", disposition=1), smb2_create_resp(f_stdout), tree_id=1, dt_req=0.06)
    atk.smb2_exchange(0x0005, smb2_create_req("PSEXESVC-WKSTN-OPS42-stderr", disposition=1), smb2_create_resp(f_stderr), tree_id=1, dt_req=0.06)

    cmd1 = b"whoami /all && hostname\r\n"
    atk.smb2_exchange(0x0009, smb2_write_req(f_stdin, cmd1), smb2_write_resp(len(cmd1)), tree_id=1, dt_req=0.35)
    out1 = b"nt authority\\system\r\nSRV-APP01\r\n"
    atk.smb2_exchange(0x0008, smb2_read_req(f_stdout, 256), smb2_read_resp(out1), tree_id=1, dt_req=0.15)

    cmd2 = b'net group "Domain Admins" /domain\r\n'
    atk.smb2_exchange(0x0009, smb2_write_req(f_stdin, cmd2), smb2_write_resp(len(cmd2)), tree_id=1, dt_req=0.45)
    out2 = b"Members: Administrator, svc_backup_admin, secops_da\r\n"
    atk.smb2_exchange(0x0008, smb2_read_req(f_stdout, 256), smb2_read_resp(out2), tree_id=1, dt_req=0.18)

    atk.smb2_exchange(0x0006, smb2_close_req(f_stdin),  smb2_close_resp(), tree_id=1, dt_req=0.25)
    atk.smb2_exchange(0x0006, smb2_close_req(f_stdout), smb2_close_resp(), tree_id=1, dt_req=0.05)
    atk.smb2_exchange(0x0006, smb2_close_req(f_stderr), smb2_close_resp(), tree_id=1, dt_req=0.05)

    # Cleanup: Delete PSEXESVC.exe via SetInfo FileDispositionInformation
    f_del = fid(25)
    atk.smb2_exchange(0x0005, smb2_create_req("PSEXESVC.exe", disposition=1, desired_access=0x00010080), smb2_create_resp(f_del, eof=len(pe_payload)), tree_id=3, dt_req=0.40)
    atk.smb2_exchange(0x0011, smb2_setinfo_delete_req(f_del), smb2_setinfo_resp(), tree_id=3, dt_req=0.08)
    atk.smb2_exchange(0x0006, smb2_close_req(f_del), smb2_close_resp(), tree_id=3, dt_req=0.08)

    atk.smb2_exchange(0x0004, smb2_tree_disconnect(), smb2_tree_disconnect(), tree_id=3, dt_req=0.15)
    atk.smb2_exchange(0x0004, smb2_tree_disconnect(), smb2_tree_disconnect(), tree_id=2, dt_req=0.05)
    atk.smb2_exchange(0x0004, smb2_tree_disconnect(), smb2_tree_disconnect(), tree_id=1, dt_req=0.05)
    atk.close_tcp()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    write_pcapng(OUT, pkts)
    print(f"Wrote {OUT} with {len(pkts)} packets")


if __name__ == "__main__":
    build_pcap()
