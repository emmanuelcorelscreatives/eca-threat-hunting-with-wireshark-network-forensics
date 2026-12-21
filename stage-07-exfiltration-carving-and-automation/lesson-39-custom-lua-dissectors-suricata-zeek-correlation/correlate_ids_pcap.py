#!/usr/bin/env python3
"""correlate_ids_pcap.py - Correlate Suricata eve.json + Zeek conn.log + Lua-dissected PCAP."""
import json
import subprocess
import sys

EVE_FILE  = sys.argv[1] if len(sys.argv) > 1 else "suricata_eve.json"
ZEEK_FILE = sys.argv[2] if len(sys.argv) > 2 else "zeek_conn.log"
PCAP_FILE = sys.argv[3] if len(sys.argv) > 3 else "lesson39_custom_c2_ids.pcapng"
LUA_FILE  = sys.argv[4] if len(sys.argv) > 4 else "ecac2_dissector.lua"
OUT_JSON  = "correlated_incident_report.json"

# 1. Load Suricata alerts
alerts = []
with open(EVE_FILE) as f:
    for line in f:
        ev = json.loads(line)
        if ev.get("event_type") == "alert":
            alerts.append(ev)

# 2. Load Zeek conn.log indexed by 5-tuple
zeek_conns = {}
fields = []
with open(ZEEK_FILE) as f:
    for line in f:
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#") or not line:
            continue
        vals = line.split("\t")
        row = dict(zip(fields, vals))
        key = (row["id.orig_h"], int(row["id.orig_p"]), row["id.resp_h"], int(row["id.resp_p"]), row["proto"].upper())
        zeek_conns[key] = row

# 3. Pivot into tshark with our custom Lua dissector for each alert
OPCODE_NAMES = {"1": "HEARTBEAT", "2": "EXEC_CMD", "3": "EXFIL_CHUNK"}
report = {"alerts_processed": len(alerts), "incidents": []}

print("=== UNIFIED SOC CORRELATION TIMELINE (SURICATA + ZEEK + LUA TSHARK) ===")
for ev in alerts:
    key = (ev["src_ip"], int(ev["src_port"]), ev["dest_ip"], int(ev["dest_port"]), ev["proto"].upper())
    z = zeek_conns.get(key, {})
    al = ev["alert"]
    sig_id = al["signature_id"]
    sig_name = al["signature"]

    # Query tshark with Lua dissector for ECAC2 packets matching this 5-tuple
    filt = f"(ip.addr == {ev['src_ip']} and ip.addr == {ev['dest_ip']} and udp.port == {ev['dest_port']})"
    cmd = [
        "tshark", "-X", f"lua_script:{LUA_FILE}", "-r", PCAP_FILE, "-Y", filt,
        "-T", "fields", "-E", "separator=|",
        "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
        "-e", "ecac2.opcode", "-e", "ecac2.session_id", "-e", "ecac2.payload", "-e", "data.data"
    ]
    out = subprocess.check_output(cmd, text=True).strip().splitlines()

    ecac2_frames = []
    raw_samples = []
    for ln in out:
        parts = ln.split("|")
        fno, src, dst, op, sid, pl, raw_hex = (parts + [""]*7)[:7]
        if op:
            ecac2_frames.append({
                "frame": int(fno), "src": src, "dst": dst,
                "opcode": int(op), "opcode_name": OPCODE_NAMES.get(op, "UNKNOWN"),
                "session_id": int(sid), "payload": pl
            })
        elif raw_hex:
            raw_samples.append({"frame": int(fno), "ascii": bytes.fromhex(raw_hex).decode("ascii", errors="replace")})

    verdict = "TRUE_POSITIVE_C2" if ecac2_frames else "FALSE_POSITIVE_BENIGN_TELEMETRY"
    inc = {
        "timestamp": ev["timestamp"],
        "signature_id": sig_id,
        "signature": sig_name,
        "severity": al["severity"],
        "five_tuple": f"{ev['src_ip']}:{ev['src_port']} -> {ev['dest_ip']}:{ev['dest_port']}/{ev['proto']}",
        "zeek_uid": z.get("uid", "-"),
        "zeek_conn_state": z.get("conn_state", "-"),
        "zeek_orig_bytes": int(z.get("orig_bytes", 0)),
        "zeek_resp_bytes": int(z.get("resp_bytes", 0)),
        "zeek_duration_s": float(z.get("duration", 0.0)),
        "verdict": verdict,
        "ecac2_decoded_frames": ecac2_frames,
        "raw_payload_samples": raw_samples[:2],
    }
    report["incidents"].append(inc)

    print(f"\n[SID {sig_id}] {sig_name}")
    print(f"  5-Tuple   : {inc['five_tuple']} | Zeek UID: {inc['zeek_uid']} ({inc['zeek_conn_state']})")
    print(f"  Volume    : orig={inc['zeek_orig_bytes']}B resp={inc['zeek_resp_bytes']}B dur={inc['zeek_duration_s']:.1f}s")
    print(f"  Verdict   : {verdict}")
    if ecac2_frames:
        for fr in ecac2_frames:
            print(f"    Frame #{fr['frame']:2d} | {fr['opcode_name']:11s} | sess={fr['session_id']} | {fr['payload']}")
    else:
        for s in raw_samples[:2]:
            print(f"    Frame #{s['frame']:2d} | Benign ASCII: {s['ascii']}")

with open(OUT_JSON, "w") as f:
    json.dump(report, f, indent=2)
print(f"\nSaved unified SOC report -> {OUT_JSON}")
