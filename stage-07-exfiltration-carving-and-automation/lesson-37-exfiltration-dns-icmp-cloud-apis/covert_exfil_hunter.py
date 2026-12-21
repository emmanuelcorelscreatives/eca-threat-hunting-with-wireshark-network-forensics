#!/usr/bin/env python3
"""covert_exfil_hunter.py — Automated Multi-Channel Covert Exfiltration Hunter
Detects:
  1. DNS Subdomain Tunneling (high Shannon entropy + long query labels)
  2. ICMP Echo Request Payload Smuggling (oversized Type 8 + request/reply byte asymmetry)
  3. Disguised Cloud Storage API Uploads (unauthorized cloud SNI + outbound TLS byte asymmetry)
"""
import argparse
import collections
import math
import subprocess
import sys

CLOUD_STORAGE_SUFFIXES = (
    ".s3.amazonaws.com",
    ".blob.core.windows.net",
    ".storage.googleapis.com",
    ".r2.cloudflarestorage.com",
    ".backblazeb2.com",
)

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def run_tshark(pcap: str, display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows

def hunt_dns(pcap: str):
    rows = run_tshark(pcap, "dns.flags.response == 0 && dns.qry.name", ["ip.src", "dns.qry.name"])
    by_base = collections.defaultdict(list)
    for r in rows:
        if len(r) < 2:
            continue
        src, qname = r[0], r[1].rstrip(".")
        parts = qname.split(".")
        if len(parts) < 2:
            continue
        base = ".".join(parts[-2:])
        sub = ".".join(parts[:-2])
        by_base[(src, base)].append((qname, sub))

    print("=== [1] DNS SUBDOMAIN TUNNELING AUDIT ===")
    print(f"{'Source IP':<15} {'Base Domain':<28} {'Queries':>7} {'AvgLen':>7} {'Entropy':>8}  Status")
    alerts = []
    for (src, base), items in sorted(by_base.items()):
        avg_len = sum(len(q) for q, _ in items) / len(items)
        all_subs = "".join(sub.replace(".", "") for _, sub in items)
        ent = shannon_entropy(all_subs)
        flagged = (avg_len >= 40.0 and ent >= 3.3)
        status = "CRITICAL (DNS TUNNEL)" if flagged else "BENIGN"
        print(f"{src:<15} {base:<28} {len(items):>7} {avg_len:>7.1f} {ent:>8.2f}  {status}")
        if flagged:
            alerts.append((src, base, len(items), avg_len, ent))
    return alerts

def hunt_icmp(pcap: str):
    rows = run_tshark(pcap, "icmp.type == 8 || icmp.type == 0", ["ip.src", "ip.dst", "icmp.type", "data.len"])
    req_bytes = collections.defaultdict(int)
    req_cnt = collections.defaultdict(int)
    rep_bytes = collections.defaultdict(int)
    rep_cnt = collections.defaultdict(int)

    for r in rows:
        if len(r) < 4:
            continue
        src, dst, itype, dlen = r[0], r[1], r[2], int(r[3]) if r[3].isdigit() else 0
        if itype == "8":
            req_bytes[(src, dst)] += dlen
            req_cnt[(src, dst)] += 1
        elif itype == "0":
            rep_bytes[(dst, src)] += dlen
            rep_cnt[(dst, src)] += 1

    print("\n=== [2] ICMP PAYLOAD SMUGGLING AUDIT ===")
    print(f"{'Source IP':<15} {'Dest IP':<15} {'ReqPkts':>7} {'AvgReqB':>8} {'ReqBytes':>9} {'RepBytes':>9} {'Ratio':>7}  Status")
    alerts = []
    for pair in sorted(req_cnt.keys()):
        src, dst = pair
        rb = req_bytes[pair]
        rc = req_cnt[pair]
        pb = rep_bytes[pair]
        avg_req = rb / rc if rc else 0.0
        ratio = rb / max(pb, 1)
        flagged = (avg_req > 100.0 and ratio >= 5.0)
        status = "CRITICAL (ICMP SMUGGLING)" if flagged else "BENIGN"
        print(f"{src:<15} {dst:<15} {rc:>7} {avg_req:>8.1f} {rb:>9} {pb:>9} {ratio:>6.1f}x  {status}")
        if flagged:
            alerts.append((src, dst, rc, rb, pb, ratio))
    return alerts

def hunt_cloud_tls(pcap: str):
    sni_rows = run_tshark(pcap, "tls.handshake.extensions_server_name",
                          ["tcp.stream", "ip.src", "ip.dst", "tls.handshake.extensions_server_name"])
    stream_meta = {}
    for r in sni_rows:
        if len(r) >= 4:
            stream_meta[r[0]] = (r[1], r[2], r[3])

    tcp_rows = run_tshark(pcap, "tcp.len > 0", ["tcp.stream", "ip.src", "tcp.len"])
    out_b = collections.defaultdict(int)
    in_b = collections.defaultdict(int)
    for r in tcp_rows:
        if len(r) < 3 or r[0] not in stream_meta:
            continue
        st, src, tlen = r[0], r[1], int(r[2])
        client_ip = stream_meta[st][0]
        if src == client_ip:
            out_b[st] += tlen
        else:
            in_b[st] += tlen

    print("\n=== [3] DISGUISED CLOUD STORAGE API UPLOAD AUDIT ===")
    print(f"{'Stream':>6} {'Client IP':<13} {'TLS SNI':<40} {'OutBytes':>9} {'InBytes':>9} {'Ratio':>8}  Status")
    alerts = []
    for st in sorted(stream_meta.keys(), key=int):
        client_ip, server_ip, sni = stream_meta[st]
        ob, ib = out_b[st], in_b[st]
        ratio = ob / max(ib, 1)
        is_cloud = any(sni.endswith(suf) for suf in CLOUD_STORAGE_SUFFIXES)
        flagged = is_cloud and ratio >= 10.0 and ob >= 50000
        status = "CRITICAL (CLOUD EXFIL)" if flagged else "BENIGN"
        print(f"{st:>6} {client_ip:<13} {sni:<40} {ob:>9} {ib:>9} {ratio:>7.1f}x  {status}")
        if flagged:
            alerts.append((st, client_ip, server_ip, sni, ob, ib, ratio))
    return alerts

def main():
    ap = argparse.ArgumentParser(description="Multi-Channel Covert Exfiltration Hunter")
    ap.add_argument("pcap", help="Path to PCAP/PCAPNG file")
    args = ap.parse_args()

    dns_alerts = hunt_dns(args.pcap)
    icmp_alerts = hunt_icmp(args.pcap)
    cloud_alerts = hunt_cloud_tls(args.pcap)

    total = len(dns_alerts) + len(icmp_alerts) + len(cloud_alerts)
    print(f"\n=== SUMMARY: {total} COVERT EXFILTRATION CHANNELS FLAGGED (DNS={len(dns_alerts)}, ICMP={len(icmp_alerts)}, CLOUD_TLS={len(cloud_alerts)}) ===")

if __name__ == "__main__":
    main()
