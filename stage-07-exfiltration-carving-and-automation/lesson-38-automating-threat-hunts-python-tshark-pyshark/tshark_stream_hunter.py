#!/usr/bin/env python3
"""Lab 1: Streaming tshark -T fields IOC hunter (constant memory, high speed)."""
import json
import subprocess
import sys
import time

PCAP = sys.argv[1] if len(sys.argv) > 1 else "captures/finance_vlan_02.pcapng"
WATCHLIST_PATH = sys.argv[2] if len(sys.argv) > 2 else "ioc_watchlist.json"

def load_watchlist(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def hunt_pcap(pcap_path, wl):
    t0 = time.perf_counter()
    cmd = [
        "tshark", "-r", pcap_path, "-n",
        "-T", "fields", "-E", "separator=\t",
        "-e", "frame.number",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "dns.qry.name",
        "-e", "dns.flags.response",
        "-e", "http.user_agent",
        "-e", "http.request.uri",
        "-e", "tls.handshake.extensions_server_name",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    frames = 0
    hits = []
    for line in proc.stdout:
        frames += 1
        cols = line.rstrip("\n").split("\t")
        while len(cols) < 8:
            cols.append("")
        fnum, src, dst, dns_q, dns_resp, ua, uri, sni = cols[:8]

        # 1. Malicious IPs (src or dst)
        for ip_val in (src, dst):
            if ip_val in wl["malicious_ips"]:
                meta = wl["malicious_ips"][ip_val]
                hits.append((fnum, meta["severity"], "IP", ip_val, src, dst, meta["mitre"], meta["label"]))

        # 2. Malicious DNS query domains
        if dns_q and dns_resp in ("0", "False") and dns_q.lower() in wl["malicious_domains"]:
            meta = wl["malicious_domains"][dns_q.lower()]
            hits.append((fnum, meta["severity"], "DNS", dns_q, src, dst, meta["mitre"], meta["label"]))

        # 3. Malicious TLS SNI
        if sni and sni.lower() in wl["malicious_domains"]:
            meta = wl["malicious_domains"][sni.lower()]
            hits.append((fnum, meta["severity"], "TLS_SNI", sni, src, dst, meta["mitre"], meta["label"]))

        # 4. Malicious HTTP User-Agents
        for bad_ua, meta in wl["malicious_user_agents"].items():
            if ua and bad_ua in ua:
                hits.append((fnum, meta["severity"], "HTTP_UA", ua, src, dst, meta["mitre"], meta["label"]))

        # 5. Malicious HTTP URI substrings
        for bad_uri, meta in wl["malicious_uri_substrings"].items():
            if uri and bad_uri in uri:
                hits.append((fnum, meta["severity"], "HTTP_URI", uri, src, dst, meta["mitre"], meta["label"]))

    proc.wait()
    elapsed = time.perf_counter() - t0
    return frames, hits, elapsed

if __name__ == "__main__":
    wl = load_watchlist(WATCHLIST_PATH)
    frames, hits, elapsed = hunt_pcap(PCAP, wl)
    print(f"=== TSHARK STREAM HUNTER: {PCAP} ===")
    print(f"Frames scanned: {frames} | Total IOC hits: {len(hits)} | Elapsed: {elapsed:.3f}s")
    print(f"{'FRAME':>5}  {'SEVERITY':<8}  {'TYPE':<8}  {'MATCHED_IOC':<26}  {'SRC -> DST':<31}  {'MITRE'}")
    print("-" * 98)
    by_type = {}
    for fnum, sev, itype, ioc, src, dst, mitre, label in hits:
        by_type[itype] = by_type.get(itype, 0) + 1
        if itype != "IP":
            print(f"{fnum:>5}  {sev:<8}  {itype:<8}  {ioc:<26}  {src + ' -> ' + dst:<31}  {mitre}")
    print("-" * 98)
    print("Hit breakdown by IOC type:", ", ".join(f"{k}={v}" for k, v in sorted(by_type.items())))
