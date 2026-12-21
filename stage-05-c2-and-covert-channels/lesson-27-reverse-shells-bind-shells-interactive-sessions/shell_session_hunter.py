#!/usr/bin/env python3
"""
shell_session_hunter.py
Threat-hunting script for Emmanuel Corels Academy — Stage 5 · Lesson 27.
Detects Cleartext Reverse Shells, Internal Bind Shells, and Encrypted TLS Reverse Shells
by correlating TCP SYN direction, TLS SNI presence, PSH/ACK packet-size asymmetry,
and human-paced interactive command-response turn-arounds.
"""
import ipaddress
import statistics
import subprocess
import sys
from collections import defaultdict

CORP_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in CORP_NETS)
    except ValueError:
        return False


def run_tshark(pcap: str):
    cmd = [
        "tshark", "-r", pcap, "-Y", "tcp",
        "-T", "fields", "-E", "separator=|",
        "-e", "tcp.stream",
        "-e", "frame.time_relative",
        "-e", "ip.src",
        "-e", "tcp.srcport",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "tcp.flags.syn",
        "-e", "tcp.flags.ack",
        "-e", "tcp.flags.push",
        "-e", "tcp.len",
        "-e", "tls.handshake.type",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.record.content_type",
    ]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode()
    streams = defaultdict(list)
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        if len(parts) < 13 or not parts[0]:
            continue
        sid = int(parts[0])
        streams[sid].append({
            "t": float(parts[1]),
            "src": parts[2],
            "sport": int(parts[3]),
            "dst": parts[4],
            "dport": int(parts[5]),
            "syn": parts[6] == "1" or parts[6].lower() == "true",
            "ack": parts[7] == "1" or parts[7].lower() == "true",
            "psh": parts[8] == "1" or parts[8].lower() == "true",
            "len": int(parts[9]) if parts[9] else 0,
            "tls_hs": parts[10],
            "tls_sni": parts[11],
            "tls_ct": parts[12],
        })
    return streams


def analyze_stream(sid: int, pkts: list[dict]):
    syn_pkt = next((p for p in pkts if p["syn"] and not p["ack"]), pkts[0])
    initiator = syn_pkt["src"]
    responder = syn_pkt["dst"]
    dport = syn_pkt["dport"]
    duration = pkts[-1]["t"] - pkts[0]["t"]

    if is_internal(initiator) and not is_internal(responder):
        direction = "OUTBOUND"
    elif is_internal(initiator) and is_internal(responder):
        direction = "INTERNAL_INBOUND"
    else:
        direction = "EXTERNAL_INBOUND"

    has_tls = any(p["tls_hs"] or p["tls_ct"] for p in pkts)
    sni = next((p["tls_sni"] for p in pkts if p["tls_sni"]), "NONE")

    data_pkts = []
    for p in pkts:
        if p["psh"] and p["len"] > 0:
            if has_tls and "23" not in p["tls_ct"].split(","):
                continue
            side = "INIT" if p["src"] == initiator else "RESP"
            data_pkts.append((p["t"], side, p["len"]))

    rev_turns = []   # RESP sends tiny cmd -> INIT replies with larger stdout (Reverse Shell)
    bind_turns = []  # INIT sends tiny cmd -> RESP replies with larger stdout (Bind Shell)

    for i in range(len(data_pkts) - 1):
        t1, side1, len1 = data_pkts[i]
        t2, side2, len2 = data_pkts[i + 1]
        dt_reply = t2 - t1
        dt_think = (t1 - data_pkts[i - 1][0]) if i > 0 else 5.0
        if side1 != side2 and len1 <= 80 and 0.0 <= dt_reply < 1.0 and dt_think >= 1.5:
            if side1 == "RESP":
                rev_turns.append((len1, len2, dt_think, dt_reply))
            else:
                bind_turns.append((len1, len2, dt_think, dt_reply))

    if len(rev_turns) >= 3:
        cmd_med = statistics.median(x[0] for x in rev_turns)
        out_med = statistics.median(x[1] for x in rev_turns)
        verdict = "ALERT: REVERSE_SHELL_TLS" if has_tls else "ALERT: REVERSE_SHELL_CLEARTEXT"
        turns = len(rev_turns)
    elif len(bind_turns) >= 3:
        cmd_med = statistics.median(x[0] for x in bind_turns)
        out_med = statistics.median(x[1] for x in bind_turns)
        verdict = "ALERT: BIND_SHELL_TLS" if has_tls else "ALERT: BIND_SHELL_CLEARTEXT"
        turns = len(bind_turns)
    else:
        init_lens = [x[2] for x in data_pkts if x[1] == "INIT"]
        resp_lens = [x[2] for x in data_pkts if x[1] == "RESP"]
        cmd_med = statistics.median(init_lens) if init_lens else 0
        out_med = statistics.median(resp_lens) if resp_lens else 0
        verdict = "CLEAN"
        turns = 0

    return {
        "sid": sid,
        "initiator": initiator,
        "responder": f"{responder}:{dport}",
        "direction": direction,
        "tls": "YES" if has_tls else "NO",
        "sni": sni if has_tls else "-",
        "dur": duration,
        "psh_cnt": len(data_pkts),
        "turns": turns,
        "cmd_med": int(cmd_med),
        "out_med": int(out_med),
        "verdict": verdict,
    }


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <pcapng>", file=sys.stderr)
        sys.exit(1)
    pcap = sys.argv[1]
    streams = run_tshark(pcap)
    print("=" * 118)
    print(f"SHELL SESSION HUNTER — {pcap}")
    print("=" * 118)
    hdr = f"{'STR':>3}  {'SYN INITIATOR':<14} {'RESPONDER:PORT':<20} {'DIRECTION':<16} {'TLS':<4} {'SNI':<16} {'DUR':>6} {'TURNS':>5} {'CMD_B':>5} {'OUT_B':>5}  {'VERDICT'}"
    print(hdr)
    print("-" * 118)
    alerts = 0
    for sid in sorted(streams):
        r = analyze_stream(sid, streams[sid])
        if r["verdict"].startswith("ALERT"):
            alerts += 1
        print(
            f"{r['sid']:>3}  {r['initiator']:<14} {r['responder']:<20} {r['direction']:<16} "
            f"{r['tls']:<4} {r['sni']:<16} {r['dur']:>5.1f}s {r['turns']:>5} "
            f"{r['cmd_med']:>5} {r['out_med']:>5}  {r['verdict']}"
        )
    print("-" * 118)
    print(f"SUMMARY: Analyzed {len(streams)} TCP streams | Flagged {alerts} malicious interactive shell sessions | {len(streams) - alerts} CLEAN")


if __name__ == "__main__":
    main()
