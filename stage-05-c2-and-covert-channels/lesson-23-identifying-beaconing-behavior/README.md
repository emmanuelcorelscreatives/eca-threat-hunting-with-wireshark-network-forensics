# Stage 5 · Lesson 23 — Identifying Beaconing Behavior: Interval Analysis, Jitter, Payload Sizes & I/O Graphs

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Overview
Modern Command & Control (C2) implants encrypt payloads over TLS 1.3 and blend into standard ports like TCP/443. This lab teaches how to unmask both strict metronomic beacons and jittered modern C2 frameworks (Cobalt Strike / Sliver) by stacking four telemetry signals:
1. **Outbound TCP SYN Inter-Arrival Deltas** (`frame.time_delta_displayed`)
2. **Coefficient of Variation (CV = stdev / mean)** across timing intervals and payload sizes
3. **Idle Check-In Payload Uniformity** (`tcp.len > 0`)
4. **30-Second I/O Graph Bucketing** (`tshark -z io,stat,30` & Wireshark GUI `Statistics -> I/O Graphs`)

## Included Lab Files
- `lesson23_c2_beaconing_hunt.pcapng` — 1,014-packet, 845.81-second enterprise capture from workstation `10.10.20.45` containing:
  - **Strict 60s C2 Beacon:** `198.51.100.77:443` (15 SYNs, 60.05s mean, 0.3% jitter, Interval CV `0.002`, 128B uniform payload, Score `100.0 CRITICAL`)
  - **Jittered 30s ±20% C2 Beacon:** `203.0.113.88:8443` (28 SYNs, 30.04s mean, 18.6% jitter, Interval CV `0.120`, 192–208B payload, Score `95.8 CRITICAL`)
  - **Chaotic Human Web Browsing:** `172.217.14.206:443` (Score `18.2 LOW/BENIGN`) & `151.101.1.69:443` (Score `17.7 LOW/BENIGN`)
- `beacon_hunter.py` — Reusable Python statistical C2 beacon scorer using `tshark`
- `commands.sh` — Exact commands demonstrated in Lesson 23
- `ground_truth_outputs.txt` — Verified literal outputs from all lab commands

## Quick Start
```bash
bash commands.sh
```
