#!/usr/bin/env python3
"""
exfil_ratio_hunter.py — Automated Asymmetric Flow & Low-and-Slow Exfiltration Hunter
Emmanuel Corels Academy | Wireshark Mastery Lesson 36

Computes for every external TCP conversation from internal subnet 10.50.20.0/24:
  - Bytes-Out, Bytes-In, Out/In Ratio, Outbound Share %
  - Flow Duration, Peak 10-Second Outbound Throughput
  - Inter-Chunk Interval Mean, StdDev, and Coefficient of Variation (CV)
Classifies:
  - NORMAL_INBOUND
  - HIGH_VOLUME_BURST_EXFIL
  - LOW_AND_SLOW_DRIP_EXFIL
"""
import argparse
import math
import subprocess
import sys
from collections import defaultdict

INTERNAL_PREFIX = "10.50.20."

def run_tshark(pcap_path: str):
    cmd = [
        "tshark", "-r", pcap_path,
        "-Y", "tcp",
        "-T", "fields",
        "-e", "tcp.stream",
        "-e", "frame.time_relative",
        "-e", "ip.src",
        "-e", "tcp.srcport",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "frame.len",
        "-e", "tcp.len",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 8 or not parts[0]:
            continue
        rows.append({
            "stream": int(parts[0]),
            "t": float(parts[1]),
            "src": parts[2],
            "sport": int(parts[3]),
            "dst": parts[4],
            "dport": int(parts[5]),
            "flen": int(parts[6]),
            "tlen": int(parts[7]) if parts[7] else 0,
        })
    return rows

def analyze(pcap_path: str):
    rows = run_tshark(pcap_path)
    streams = defaultdict(list)
    for r in rows:
        streams[r["stream"]].append(r)

    findings = []
    for sid in sorted(streams.keys()):
        pkts = streams[sid]
        # Identify internal client vs external server
        first = pkts[0]
        if first["src"].startswith(INTERNAL_PREFIX):
            client_ip, client_port = first["src"], first["sport"]
            server_ip, server_port = first["dst"], first["dport"]
        else:
            client_ip, client_port = first["dst"], first["dport"]
            server_ip, server_port = first["src"], first["sport"]

        bytes_out = 0
        bytes_in = 0
        pkts_out = 0
        pkts_in = 0
        out_payload_times = []
        bucket_out = defaultdict(int)

        for p in pkts:
            if p["src"] == client_ip:
                bytes_out += p["flen"]
                pkts_out += 1
                bucket_out[int(p["t"] // 10)] += p["flen"]
                if p["tlen"] > 0:
                    out_payload_times.append(p["t"])
            else:
                bytes_in += p["flen"]
                pkts_in += 1

        duration = pkts[-1]["t"] - pkts[0]["t"]
        total_bytes = bytes_out + bytes_in
        out_share = (bytes_out / total_bytes * 100.0) if total_bytes else 0.0
        ratio = (bytes_out / bytes_in) if bytes_in else float("inf")
        peak_10s = max(bucket_out.values()) if bucket_out else 0

        # Group back-to-back payload segments (< 1.0s gap from previous segment) into logical outbound chunks
        chunk_starts = []
        prev_t = None
        for t in out_payload_times:
            if prev_t is None or (t - prev_t) >= 1.0:
                chunk_starts.append(t)
            prev_t = t

        intervals = [chunk_starts[i] - chunk_starts[i - 1] for i in range(1, len(chunk_starts))]
        if len(intervals) >= 3:
            mean_iv = sum(intervals) / len(intervals)
            var_iv = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
            std_iv = math.sqrt(var_iv)
            cv = (std_iv / mean_iv) if mean_iv > 0 else 1.0
        else:
            mean_iv, std_iv, cv = 0.0, 0.0, None

        # Classification & Risk Score
        score = 0
        if ratio >= 10.0 and bytes_out >= 250000 and peak_10s >= 200000:
            label = "HIGH_VOLUME_BURST_EXFIL"
            score = 100
        elif ratio >= 10.0 and len(chunk_starts) >= 10 and cv is not None and cv < 0.10:
            label = "LOW_AND_SLOW_DRIP_EXFIL"
            score = 100
        else:
            label = "NORMAL_INBOUND"
            score = 5

        findings.append({
            "stream": sid,
            "client": f"{client_ip}:{client_port}",
            "server": f"{server_ip}:{server_port}",
            "bytes_out": bytes_out,
            "bytes_in": bytes_in,
            "pkts_out": pkts_out,
            "pkts_in": pkts_in,
            "ratio": ratio,
            "out_share": out_share,
            "duration": duration,
            "peak_10s": peak_10s,
            "chunks": len(chunk_starts),
            "mean_iv": mean_iv,
            "cv": cv,
            "label": label,
            "score": score,
        })

    print("=" * 98)
    print("  EMMANUEL CORELS ACADEMY | ASYMMETRIC FLOW & DATA EXFILTRATION HUNTER (exfil_ratio_hunter.py)")
    print("=" * 98)
    print(f"Target PCAP: {pcap_path}  |  External TCP Streams Analyzed: {len(findings)}\n")

    hdr = f"{'STR':<4} {'INTERNAL HOST':<20} {'EXTERNAL DEST':<21} {'OUT(B)':>9} {'IN(B)':>8} {'OUT/IN':>7} {'OUT%':>6} {'DUR(s)':>7} {'PK10s(B)':>9} {'CHKS':>4} {'IV(s)':>6} {'CV':>6}"
    print(hdr)
    print("-" * len(hdr))
    for f in findings:
        cv_s = f"{f['cv']:.4f}" if f["cv"] is not None else "   n/a"
        iv_s = f"{f['mean_iv']:5.2f}" if f["mean_iv"] > 0 else "  n/a"
        print(
            f"{f['stream']:<4} {f['client']:<20} {f['server']:<21} "
            f"{f['bytes_out']:>9,} {f['bytes_in']:>8,} {f['ratio']:>6.2f}x {f['out_share']:>5.1f}% "
            f"{f['duration']:>7.2f} {f['peak_10s']:>9,} {f['chunks']:>4} {iv_s:>6} {cv_s:>6}"
        )

    print("\n--- VERDICT & RISK CLASSIFICATION ---")
    max_score = max(f["score"] for f in findings) if findings else 0
    for f in findings:
        sev = "[CRITICAL]" if f["score"] >= 80 else "[BASELINE]"
        print(f"  Stream {f['stream']} | {f['client']} -> {f['server']} | {f['label']:<24} | Score: {f['score']:>3}/100 {sev}")

    print(f"\nOVERALL INCIDENT RISK SCORE: {max_score}/100 [{'CRITICAL' if max_score >= 80 else 'LOW'}]")
    print("\n--- 4-STEP EGRESS RATIO & DLP CONTAINMENT PLAYBOOK ---")
    print("  [1] ISOLATE COMPROMISED SOURCES: Quarantine 10.50.20.40 (DB Server) & 10.50.20.77 (R&D Workstation).")
    print("  [2] BLOCK EXFIL EGRESS DESTINATIONS: Sinkhole/deny 203.0.113.99:443 & 198.51.100.88:8443 at firewall.")
    print("  [3] DEPLOY RATIO + CADENCE SIEM RULES: Alert on Out/In Ratio > 10:1 AND Low-CV (<0.10) steady drips.")
    print("  [4] ENFORCE EGRESS ALLOWLISTING & DLP: Block direct server internet egress; route via TLS-inspecting proxy.")
    print("=" * 98)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap", nargs="?", default="lesson36_exfiltration_flows.pcapng")
    args = ap.parse_args()
    analyze(args.pcap)
