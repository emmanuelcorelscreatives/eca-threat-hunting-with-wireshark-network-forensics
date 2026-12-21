#!/usr/bin/env python3
"""Lab 3: Multi-PCAP Batch IOC Scanner & SOC Triage Report Generator."""
import glob
import json
import os
import subprocess
import sys
import time

CAP_DIR = sys.argv[1] if len(sys.argv) > 1 else "captures"
WATCHLIST_PATH = sys.argv[2] if len(sys.argv) > 2 else "ioc_watchlist.json"
REPORT_OUT = sys.argv[3] if len(sys.argv) > 3 else "soc_triage_report.json"

SEV_RANK = {"CRITICAL": 3, "HIGH": 2, "CLEAN": 1}

def scan_capture(pcap_path, wl):
    cmd = [
        "tshark", "-r", pcap_path, "-n",
        "-T", "fields", "-E", "separator=\t",
        "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
        "-e", "dns.qry.name", "-e", "dns.flags.response",
        "-e", "http.request.method", "-e", "http.user_agent", "-e", "http.request.uri",
        "-e", "tls.handshake.extensions_server_name",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    frames = 0
    findings = []
    unique_iocs = set()
    mitre_ids = set()
    crit_count = 0
    high_count = 0

    for line in proc.stdout:
        frames += 1
        cols = line.rstrip("\n").split("\t")
        while len(cols) < 9:
            cols.append("")
        fnum, src, dst, dns_q, dns_resp, http_meth, ua, uri, sni = cols[:9]

        def record(itype, val, meta):
            nonlocal crit_count, high_count
            if meta["severity"] == "CRITICAL":
                crit_count += 1
            elif meta["severity"] == "HIGH":
                high_count += 1
            unique_iocs.add(f"{itype}:{val}")
            mitre_ids.add(meta["mitre"])
            findings.append({
                "frame": int(fnum),
                "severity": meta["severity"],
                "type": itype,
                "indicator": val,
                "src": src,
                "dst": dst,
                "mitre": meta["mitre"],
                "label": meta["label"],
            })

        for ip_val in (src, dst):
            if ip_val in wl["malicious_ips"]:
                record("IP", ip_val, wl["malicious_ips"][ip_val])
        if dns_q and dns_resp in ("0", "False") and dns_q.lower() in wl["malicious_domains"]:
            record("DNS", dns_q.lower(), wl["malicious_domains"][dns_q.lower()])
        if sni and sni.lower() in wl["malicious_domains"]:
            record("TLS_SNI", sni.lower(), wl["malicious_domains"][sni.lower()])
        for bad_ua, meta in wl["malicious_user_agents"].items():
            if ua and bad_ua in ua:
                record("HTTP_UA", bad_ua, meta)
        for bad_uri, meta in wl["malicious_uri_substrings"].items():
            if http_meth and uri and bad_uri in uri:
                record("HTTP_URI", bad_uri, meta)

    proc.wait()
    top_sev = "CRITICAL" if crit_count else ("HIGH" if high_count else "CLEAN")
    return {
        "capture": os.path.basename(pcap_path),
        "frames_scanned": frames,
        "status": top_sev,
        "total_hits": len(findings),
        "critical_hits": crit_count,
        "high_hits": high_count,
        "unique_iocs": sorted(unique_iocs),
        "mitre_techniques": sorted(mitre_ids),
        "findings": findings,
    }

if __name__ == "__main__":
    t0 = time.perf_counter()
    with open(WATCHLIST_PATH, "r", encoding="utf-8") as f:
        wl = json.load(f)

    pcaps = sorted(glob.glob(os.path.join(CAP_DIR, "*.pcapng")))
    results = [scan_capture(p, wl) for p in pcaps]
    results.sort(key=lambda r: (SEV_RANK[r["status"]], r["critical_hits"], r["total_hits"]), reverse=True)
    elapsed = time.perf_counter() - t0

    report = {
        "watchlist": wl["watchlist_name"],
        "captures_scanned": len(results),
        "total_frames": sum(r["frames_scanned"] for r in results),
        "total_hits": sum(r["total_hits"] for r in results),
        "elapsed_seconds": round(elapsed, 3),
        "triage_results": results,
    }
    with open(REPORT_OUT, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"=== SOC BATCH IOC TRIAGE ({wl['watchlist_name']}) ===")
    print(f"Captures: {len(results)} | Total Frames: {report['total_frames']} | Total Hits: {report['total_hits']} | Elapsed: {elapsed:.3f}s")
    print(f"{'CAPTURE':<25} {'STATUS':<9} {'FRAMES':>6} {'HITS':>5} {'CRIT':>5} {'HIGH':>5}  {'MITRE TECHNIQUES'}")
    print("-" * 88)
    for r in results:
        mitre_str = ", ".join(r["mitre_techniques"]) if r["mitre_techniques"] else "None"
        print(f"{r['capture']:<25} {r['status']:<9} {r['frames_scanned']:>6} {r['total_hits']:>5} {r['critical_hits']:>5} {r['high_hits']:>5}  {mitre_str}")
    print("-" * 88)
    for r in results:
        if r["unique_iocs"]:
            print(f"  [{r['capture']}] Unique IOCs ({len(r['unique_iocs'])}): {', '.join(r['unique_iocs'])}")
        else:
            print(f"  [{r['capture']}] CLEAN - 0 false positives")
    print(f"Saved JSON report -> {REPORT_OUT}")
