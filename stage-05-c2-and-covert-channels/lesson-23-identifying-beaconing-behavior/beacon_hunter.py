#!/usr/bin/env python3
"""
beacon_hunter.py - Statistical C2 Beaconing Detector for PCAP/PCAPNG captures.
Computes per-destination SYN inter-arrival deltas, mean interval, jitter %,
Interval Coefficient of Variation (CV), Payload Size CV, and a 0-100 Beacon Score.
Part of Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery (Lesson 23).
"""
import statistics
import subprocess
import sys
from collections import defaultdict

def extract_syn_times(pcap):
    cmd = [
        "tshark", "-r", pcap,
        "-Y", "tcp.flags.syn == 1 && tcp.flags.ack == 0",
        "-T", "fields", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "frame.time_epoch"
    ]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    flows = defaultdict(list)
    for line in out.strip().splitlines():
        parts = line.split("\t")
        if len(parts) == 4 and parts[3]:
            src, dst, dport, ts = parts
            flows[(src, dst, dport)].append(float(ts))
    return flows

def extract_outbound_payload_sizes(pcap):
    cmd = [
        "tshark", "-r", pcap,
        "-Y", "tcp.len > 0",
        "-T", "fields", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tcp.len"
    ]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    # Sum outbound bytes per (stream, src, dst, dport)
    stream_bytes = defaultdict(int)
    for line in out.strip().splitlines():
        parts = line.split("\t")
        if len(parts) == 5 and parts[4]:
            stream, src, dst, dport, length = parts
            stream_bytes[(stream, src, dst, dport)] += int(length)
    flow_sizes = defaultdict(list)
    for (_, src, dst, dport), total_b in stream_bytes.items():
        flow_sizes[(src, dst, dport)].append(total_b)
    return flow_sizes

def score_beacon(int_cv, pay_cv, count):
    # Timing regularity (0-55 pts): lower Interval CV -> stronger periodicity
    if int_cv <= 0.05:
        t_score = 55.0
    elif int_cv <= 0.30:
        t_score = 55.0 - ((int_cv - 0.05) / 0.25) * 15.0
    elif int_cv <= 0.80:
        t_score = 40.0 - ((int_cv - 0.30) / 0.50) * 32.0
    else:
        t_score = max(0.0, 8.0 - (int_cv - 0.80) * 6.0)

    # Payload uniformity (0-35 pts): lower Payload CV -> uniform check-in heartbeats
    if pay_cv <= 0.05:
        p_score = 35.0
    elif pay_cv <= 0.25:
        p_score = 35.0 - ((pay_cv - 0.05) / 0.20) * 15.0
    elif pay_cv <= 0.70:
        p_score = 20.0 - ((pay_cv - 0.25) / 0.45) * 15.0
    else:
        p_score = max(0.0, 5.0 - (pay_cv - 0.70) * 5.0)

    # Persistence bonus (0-10 pts): sustained check-in count
    c_score = min(10.0, (count / 15.0) * 10.0)
    return round(min(100.0, t_score + p_score + c_score), 1)

def verdict(score):
    if score >= 85.0:
        return "CRITICAL"
    if score >= 65.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW/BENIGN"

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <capture.pcapng>")
        sys.exit(1)
    pcap = sys.argv[1]
    syn_flows = extract_syn_times(pcap)
    pay_flows = extract_outbound_payload_sizes(pcap)

    rows = []
    for key, times in syn_flows.items():
        if len(times) < 4:
            continue
        times.sort()
        deltas = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        mean_dt = statistics.mean(deltas)
        std_dt = statistics.stdev(deltas)
        int_cv = std_dt / mean_dt if mean_dt > 0 else 9.99
        jitter_pct = ((max(deltas) - min(deltas)) / (2.0 * mean_dt) * 100.0) if mean_dt > 0 else 0.0

        sizes = pay_flows.get(key, [0])
        mean_sz = statistics.mean(sizes)
        std_sz = statistics.stdev(sizes) if len(sizes) > 1 else 0.0
        pay_cv = std_sz / mean_sz if mean_sz > 0 else 0.0

        sc = score_beacon(int_cv, pay_cv, len(times))
        rows.append((sc, key, len(times), mean_dt, min(deltas), max(deltas), jitter_pct, int_cv, mean_sz, pay_cv, verdict(sc)))

    rows.sort(key=lambda r: r[0], reverse=True)
    hdr = f"{'DESTINATION':22s} {'SYNs':>4s} {'MEAN_DT':>8s} {'MIN-MAX_DT':>13s} {'JITTER':>7s} {'INT_CV':>7s} {'OUT_B':>7s} {'PAY_CV':>7s} {'SCORE':>6s}  {'VERDICT'}"
    print(hdr)
    print("-" * len(hdr))
    for sc, (_, dst, dport), cnt, mdt, mind, maxd, jpct, icv, msz, pcv, verd in rows:
        dest = f"{dst}:{dport}"
        rng_str = f"{mind:.1f}-{maxd:.1f}s"
        print(f"{dest:22s} {cnt:4d} {mdt:7.2f}s {rng_str:>13s} {jpct:6.1f}% {icv:7.3f} {msz:7.1f} {pcv:7.3f} {sc:6.1f}  {verd}")

if __name__ == "__main__":
    main()
