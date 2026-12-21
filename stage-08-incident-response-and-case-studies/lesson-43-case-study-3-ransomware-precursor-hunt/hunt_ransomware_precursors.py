#!/usr/bin/env python3
"""Automated Ransomware Precursor Detector for Lesson 43.
Parses a PCAPNG with tshark, correlates internal recon, SMB2 lateral movement,
and staged HTTP exfiltration, and writes a chronological SIEM JSON alert report."""
import json, subprocess, sys

PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson43_ransomware_precursor.pcapng"
OUT  = sys.argv[2] if len(sys.argv) > 2 else "cs3_ransomware_precursor_report.json"

def run_tshark(display_filter, fields):
    cmd = ["tshark", "-r", PCAP, "-t", "ud", "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows

def fmt_ts(raw_ts):
    return raw_ts.split(".")[0] + " UTC"

events = []

# Identify TCP streams carrying full SMB2 sessions so we separate sweep probes from lateral sessions
smb_streams = {r[0] for r in run_tshark("smb2", ["tcp.stream"]) if r}

# 1. Internal DNS discovery by patient-zero workstation
for r in run_tshark("dns.flags.response == 0 && dns.qry.name contains corp.local",
                    ["frame.number", "frame.time", "ip.src", "dns.qry.name"]):
    if len(r) >= 4 and r[2] == "10.40.10.22":
        events.append({
            "stage": "1_INTERNAL_RECON",
            "frame": int(r[0]), "utc_time": fmt_ts(r[1]),
            "src": r[2], "indicator": f"DNS lookup {r[3]}"
        })

# 2. AD (LDAP 389 / Kerberos 88) & SMB 445 subnet sweep probes (non-SMB2-session SYNs)
for r in run_tshark("tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 88 || tcp.dstport == 389 || tcp.dstport == 445)",
                    ["frame.number", "frame.time", "ip.src", "ip.dst", "tcp.dstport", "tcp.stream"]):
    if len(r) >= 6 and r[2] == "10.40.10.22" and r[5] not in smb_streams:
        events.append({
            "stage": "1_INTERNAL_RECON",
            "frame": int(r[0]), "utc_time": fmt_ts(r[1]),
            "src": r[2], "dst": r[3], "port": int(r[4]),
            "indicator": f"TCP SYN probe to {r[3]}:{r[4]}"
        })

# 3. SMB2 Lateral Movement (Tree Connect & Create file staging/access)
for r in run_tshark("smb2.cmd == 3 || smb2.cmd == 5",
                    ["frame.number", "frame.time", "ip.src", "ip.dst", "smb2.cmd", "smb2.tree", "smb2.filename"]):
    if len(r) >= 5 and r[2] == "10.40.10.22":
        tree = (r[5] if len(r) > 5 else "").replace("\\\\", "\\")
        fname = r[6] if len(r) > 6 else ""
        action = f"SMB2 TreeConnect {tree}" if r[4] == "3" else f"SMB2 Create/Open {tree}\\{fname}"
        events.append({
            "stage": "2_SMB_LATERAL_MOVEMENT",
            "frame": int(r[0]), "utc_time": fmt_ts(r[1]),
            "src": r[2], "dst": r[3], "indicator": action
        })

# 4. Staged Outbound Exfiltration (HTTP POST)
for r in run_tshark("http.request.method == POST",
                    ["frame.number", "frame.time", "ip.src", "ip.dst", "tcp.dstport", "http.request.uri", "http.content_length"]):
    if len(r) >= 7:
        events.append({
            "stage": "3_STAGED_EXFILTRATION",
            "frame": int(r[0]), "utc_time": fmt_ts(r[1]),
            "src": r[2], "dst": f"{r[3]}:{r[4]}",
            "indicator": f"HTTP POST {r[5]} ({r[6]} bytes)"
        })

events.sort(key=lambda e: e["frame"])
report = {
    "case_study": "Case Study 3 - Ransomware Precursor Hunt",
    "pcap": PCAP,
    "patient_zero": "10.40.10.22",
    "total_precursor_events": len(events),
    "containment_verdict": "CONTAIN_BEFORE_ENCRYPTION: Isolate 10.40.10.22, block 198.51.100.77, quarantine svc_stage.exe on 10.40.20.11",
    "timeline": events,
}
with open(OUT, "w") as f:
    json.dump(report, f, indent=2)

print(f"Ransomware Precursor Report written to {OUT}")
print(f"Patient Zero : {report['patient_zero']}")
print(f"Total Events : {report['total_precursor_events']}")
print(f"Verdict      : {report['containment_verdict']}")
for ev in events:
    print(f"  [Frame {ev['frame']:3d}] {ev['utc_time']} | {ev['stage']:22s} | {ev['indicator']}")
