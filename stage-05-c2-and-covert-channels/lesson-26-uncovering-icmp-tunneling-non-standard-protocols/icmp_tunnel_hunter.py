#!/usr/bin/env python3
"""ICMP Tunnel & Ping-Data Payload Hunter (Lesson 26)
Pairs ICMP Echo Request (Type 8) and Echo Reply (Type 0) packets by
(client_ip, server_ip, icmp.ident, icmp.seq), measures payload lengths,
calculates Request vs. Reply payload asymmetry, and scores Shannon entropy.
"""
import collections
import math
import subprocess
import sys

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def main():
    pcap = sys.argv[1] if len(sys.argv) > 1 else "lesson26_icmp_tunnel_abuse.pcapng"
    cmd = [
        "tshark", "-r", pcap, "-Y", "icmp.type == 8 || icmp.type == 0",
        "-T", "fields", "-E", "separator=|",
        "-e", "ip.src", "-e", "ip.dst", "-e", "icmp.type",
        "-e", "icmp.ident", "-e", "icmp.seq", "-e", "data.data",
    ]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)

    # Key each echo exchange by (client_ip, server_ip, ident, seq)
    reqs = {}
    reps = {}
    for line in out.strip().splitlines():
        parts = line.split("|")
        if len(parts) < 6:
            continue
        src, dst, itype, ident, seq, hexdata = parts[:6]
        payload = bytes.fromhex(hexdata.replace(":", "")) if hexdata else b""
        if itype == "8":
            reqs[(src, dst, ident, seq)] = payload
        elif itype == "0":
            reps[(dst, src, ident, seq)] = payload

    # Aggregate per (client_ip, server_ip) conversation
    conv = collections.defaultdict(list)
    for key, req_data in reqs.items():
        client, server, ident, seq = key
        rep_data = reps.get(key)
        if rep_data is not None:
            conv[(client, server)].append((req_data, rep_data))

    print(f"{'CLIENT -> SERVER':34s} {'PAIRS':>5s} {'AVG_REQ':>8s} {'MAX_REQ':>8s} {'AVG_REP':>8s} {'ASYM_%':>8s} {'ENTROPY':>8s}  VERDICT")
    print("-" * 108)
    for (client, server), pairs in sorted(conv.items()):
        n = len(pairs)
        req_lens = [len(a) for a, _ in pairs]
        rep_lens = [len(b) for _, b in pairs]
        mismatches = sum(1 for a, b in pairs if a != b)
        asym_pct = (mismatches / n) * 100.0
        avg_ent = sum(shannon_entropy(a) for a, _ in pairs) / n
        avg_req = sum(req_lens) / n
        max_req = max(req_lens)
        avg_rep = sum(rep_lens) / n
        alert = (asym_pct > 10.0) or (max_req > 64 and avg_ent > 4.8)
        verdict = "ALERT: ICMP_TUNNEL" if alert else "CLEAN"
        label = f"{client} -> {server}"
        print(f"{label:34s} {n:5d} {avg_req:7.1f}B {max_req:7d}B {avg_rep:7.1f}B {asym_pct:7.1f}% {avg_ent:8.3f}  {verdict}")

if __name__ == "__main__":
    main()
