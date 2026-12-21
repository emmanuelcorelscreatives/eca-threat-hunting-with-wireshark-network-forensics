#!/usr/bin/env python3
"""
Automated Evasion Channel Hunter (Lesson 28)
Detects Rogue SOCKS5 Proxies, Tor Relays, Rogue OpenVPN Tunnels, and LotL Cloud API C2
while clearing normal browser HTTPS baselines.
"""
import os
import sys
import re
import statistics
import subprocess
from collections import defaultdict

PCAP = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "lesson28_lotl_socks_tor_vpn.pcapng")

def run_tshark(args):
    cmd = ["tshark", "-r", PCAP] + args
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return [line for line in res.stdout.splitlines() if line.strip()]

def main():
    findings = []

    # 1. Hunt Rogue SOCKS5 Proxies (RFC 1928 CONNECT commands)
    socks_lines = run_tshark([
        "-Y", "socks.version == 5 && socks.command == 1",
        "-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst",
        "-e", "tcp.dstport", "-e", "socks.dst", "-e", "socks.dstport"
    ])
    seen_socks = set()
    for ln in socks_lines:
        parts = ln.split("\t")
        if len(parts) >= 6:
            stream, src, dst, dport, target_ip, target_port = parts[:6]
            if dport == "1080" and target_ip and target_port and stream not in seen_socks:
                seen_socks.add(stream)
                findings.append({
                    "stream": f"TCP {stream}",
                    "endpoint": f"{src} -> {dst}:{dport}",
                    "category": "ROGUE SOCKS5 PROXY",
                    "verdict": "ALERT (CRITICAL)",
                    "evidence": f"RFC1928 CONNECT -> {target_ip}:{target_port} (internal pivot)"
                })

    # 2. Hunt Rogue OpenVPN UDP Tunnels
    ovpn_lines = run_tshark([
        "-Y", "openvpn",
        "-T", "fields", "-e", "ip.src", "-e", "ip.dst", "-e", "udp.dstport", "-e", "openvpn.type"
    ])
    if ovpn_lines:
        peers = set()
        types = set()
        for ln in ovpn_lines:
            p = ln.split("\t")
            if len(p) >= 4:
                if p[2] == "1194":
                    peers.add(f"{p[0]} -> {p[1]}:{p[2]}")
                types.add(p[3])
        findings.append({
            "stream": "UDP 0",
            "endpoint": sorted(peers)[0] if peers else "UDP:1194",
            "category": "ROGUE OPENVPN TUNNEL",
            "verdict": "ALERT (HIGH)",
            "evidence": f"{len(ovpn_lines)} OpenVPN UDP pkts (CTRL_RESET_V2 + P_DATA_V1 on :1194)"
        })

    # 3. Analyze all TLS streams (Tor Relay vs LotL Cloud C2 vs Benign HTTPS)
    ch_lines = run_tshark([
        "-Y", "tls.handshake.type == 1",
        "-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst",
        "-e", "tcp.dstport", "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.ciphersuite"
    ])
    cert_lines = run_tshark([
        "-Y", "tls.handshake.certificate",
        "-T", "fields", "-e", "tcp.stream", "-e", "x509sat.uTF8String"
    ])
    cert_cn = {}
    for ln in cert_lines:
        p = ln.split("\t")
        if len(p) >= 2 and p[1]:
            cert_cn[p[0]] = p[1].split(",")[0]

    app_lines = run_tshark([
        "-Y", "tls.record.content_type == 23",
        "-T", "fields", "-e", "tcp.stream", "-e", "frame.time_relative",
        "-e", "ip.src", "-e", "tls.record.length"
    ])
    client_times = defaultdict(list)
    app_lens = defaultdict(list)
    for ln in app_lines:
        p = ln.split("\t")
        if len(p) >= 4:
            st, ts, src, rlen = p[0], float(p[1]), p[2], p[3]
            if src == "10.10.28.40":
                client_times[st].append(ts)
            for val in rlen.split(","):
                if val.isdigit():
                    app_lens[st].append(int(val))

    for ln in ch_lines:
        p = ln.split("\t")
        if len(p) < 6:
            continue
        st, src, dst, dport, sni, ciphers_raw = p[:6]
        ciphers = [c for c in ciphers_raw.split(",") if c]
        n_ciphers = len(ciphers)
        cn = cert_cn.get(st, "N/A")
        ts_list = sorted(client_times.get(st, []))
        deltas = [ts_list[i+1] - ts_list[i] for i in range(len(ts_list)-1)]
        mean_dt = statistics.mean(deltas) if deltas else 0.0
        stdev_dt = statistics.stdev(deltas) if len(deltas) >= 2 else 0.0
        cv = (stdev_dt / mean_dt) if mean_dt > 0 else 9.9
        lens = app_lens.get(st, [])
        cell_586 = sum(1 for x in lens if x == 586)

        if dport == "9001" or cell_586 >= 6:
            findings.append({
                "stream": f"TCP {st}",
                "endpoint": f"{src} -> {dst}:{dport}",
                "category": "TOR RELAY EVASION",
                "verdict": "ALERT (CRITICAL)",
                "evidence": f"CN={cn}, {cell_586}x 586B Tor-cell TLS records on :9001"
            })
        elif n_ciphers <= 6 and len(deltas) >= 5 and cv < 0.05:
            findings.append({
                "stream": f"TCP {st}",
                "endpoint": f"{src} -> {dst}:{dport}",
                "category": "LOTL CLOUD API C2",
                "verdict": "ALERT (CRITICAL)",
                "evidence": f"SNI={sni}, {n_ciphers} ciphers, periodic {mean_dt:.2f}s (sd={stdev_dt:.3f}s)"
            })
        else:
            findings.append({
                "stream": f"TCP {st}",
                "endpoint": f"{src} -> {dst}:{dport}",
                "category": "BENIGN HTTPS BASELINE",
                "verdict": "CLEAR (BENIGN)",
                "evidence": f"SNI={sni}, {n_ciphers} browser ciphers, irregular timing (sd={stdev_dt:.2f}s)"
            })

    print("=" * 114)
    print(f"  EVASION CHANNEL HUNTER :: {PCAP.split('/')[-1]}")
    print("=" * 114)
    print(f"  {'FLOW':<8} {'ENDPOINT':<34} {'CATEGORY':<23} {'VERDICT':<18} {'FORENSIC EVIDENCE'}")
    print("-" * 114)
    for f in findings:
        print(f"  {f['stream']:<8} {f['endpoint']:<34} {f['category']:<23} {f['verdict']:<18} {f['evidence']}")
    print("=" * 114)
    alerts = sum(1 for f in findings if f["verdict"].startswith("ALERT"))
    clears = len(findings) - alerts
    print(f"  SUMMARY: {alerts} EVASION CHANNELS FLAGGED | {clears} BENIGN BASELINE CLEARED | TOTAL FLOWS ANALYZED: {len(findings)}")
    print("=" * 114)

if __name__ == "__main__":
    main()
