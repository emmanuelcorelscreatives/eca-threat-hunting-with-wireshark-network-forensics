#!/usr/bin/env python3
"""Lab 2: Layered protocol inspection with pyshark.FileCapture on dmz_web_03.pcapng."""
import json
import sys
import time
import pyshark

PCAP = sys.argv[1] if len(sys.argv) > 1 else "captures/dmz_web_03.pcapng"
WATCHLIST_PATH = sys.argv[2] if len(sys.argv) > 2 else "ioc_watchlist.json"

def inspect_with_pyshark(pcap_path, wl):
    t0 = time.perf_counter()
    cap = pyshark.FileCapture(
        pcap_path,
        display_filter="http.request || (dns.qry.name && dns.flags.response == 0)",
        keep_packets=False,
    )
    inspected = 0
    alerts = []

    for pkt in cap:
        inspected += 1
        fnum = pkt.number
        src = pkt.ip.src if hasattr(pkt, "ip") else "-"
        dst = pkt.ip.dst if hasattr(pkt, "ip") else "-"

        if hasattr(pkt, "http"):
            method = getattr(pkt.http, "request_method", "")
            uri = getattr(pkt.http, "request_uri", "")
            ua = getattr(pkt.http, "user_agent", "")
            for bad_ua, meta in wl["malicious_user_agents"].items():
                if bad_ua in ua:
                    alerts.append((fnum, meta["severity"], "HTTP_UA", f"{method} {ua}", src, dst, meta["mitre"]))
            for bad_uri, meta in wl["malicious_uri_substrings"].items():
                if bad_uri in uri:
                    alerts.append((fnum, meta["severity"], "HTTP_URI", f"{method} {uri}", src, dst, meta["mitre"]))

        if hasattr(pkt, "dns"):
            qname = getattr(pkt.dns, "qry_name", "").lower()
            if qname in wl["malicious_domains"]:
                meta = wl["malicious_domains"][qname]
                alerts.append((fnum, meta["severity"], "DNS_QRY", qname, src, dst, meta["mitre"]))

    cap.close()
    elapsed = time.perf_counter() - t0
    return inspected, alerts, elapsed

if __name__ == "__main__":
    with open(WATCHLIST_PATH, "r", encoding="utf-8") as f:
        wl = json.load(f)
    inspected, alerts, elapsed = inspect_with_pyshark(PCAP, wl)
    print(f"=== PYSHARK DEEP INSPECTOR: {PCAP} ===")
    print(f"Filtered packets inspected: {inspected} | Alerts: {len(alerts)} | Elapsed: {elapsed:.3f}s")
    print(f"{'FRAME':>5}  {'SEVERITY':<8}  {'TYPE':<8}  {'EVIDENCE':<30}  {'SRC -> DST':<31}  {'MITRE'}")
    print("-" * 102)
    for fnum, sev, itype, ev, src, dst, mitre in alerts:
        print(f"{fnum:>5}  {sev:<8}  {itype:<8}  {ev:<30}  {src + ' -> ' + dst:<31}  {mitre}")
