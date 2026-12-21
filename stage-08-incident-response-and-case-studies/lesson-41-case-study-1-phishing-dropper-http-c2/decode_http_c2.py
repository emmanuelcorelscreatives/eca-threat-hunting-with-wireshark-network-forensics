#!/usr/bin/env python3
"""Reconstruct HTTP C2 takeover transcript and beacon timing for X-Session-ID: CS1-8841."""
import base64
import json
import os
import subprocess
import sys

PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson41_phishing_http_c2.pcapng"
SESSION_ID = "CS1-8841"
OUT_JSON = "cs1_iocs_and_transcript.json"

def run_tshark(display_filter, fields):
    cmd = ["tshark", "-r", PCAP, "-t", "ud", "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    env = {**os.environ, "TZ": "UTC"}
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, env=env).decode("utf-8", errors="replace")
    return [line.split("\t") for line in out.splitlines() if line.strip()]

def hex_to_text(h):
    h = h.replace(":", "").strip()
    return bytes.fromhex(h).decode("utf-8", errors="replace") if h else ""

# Extract C2 POST requests and their matching HTTP responses via tcp.stream
req_rows = run_tshark(
    'http.request.method == "POST" && http.request.uri == "/api/v2/checkin"',
    ["frame.number", "frame.time", "frame.time_epoch", "tcp.stream", "ip.src", "ip.dst", "tcp.dstport", "http.user_agent", "http.file_data"]
)
resp_rows = run_tshark(
    'http.response.code == 200 && tcp.srcport == 8080',
    ["frame.number", "frame.time", "tcp.stream", "http.file_data"]
)
resp_by_stream = {r[2]: {"frame": int(r[0]), "time": r[1], "body": hex_to_text(r[3])} for r in resp_rows if len(r) >= 4}

transcript = []
epochs = []

print(f"=== HTTP C2 Takeover Reconstruction ({SESSION_ID}) ===")
for r in req_rows:
    frame_no, ts, epoch, stream, src_ip, dst_ip, dst_port, ua, file_hex = (r + [""] * 9)[:9]
    req_json = json.loads(hex_to_text(file_hex))
    out_b64 = req_json.get("output_b64", "")
    decoded_out = base64.b64decode(out_b64).decode("utf-8", errors="replace").strip() if out_b64 else "(initial check-in)"

    resp = resp_by_stream.get(stream, {})
    resp_json = json.loads(resp["body"]) if resp.get("body") else {}
    cmd_b64 = resp_json.get("cmd_b64", "")
    decoded_cmd = base64.b64decode(cmd_b64).decode("utf-8", errors="replace").strip() if cmd_b64 else ""

    epochs.append(float(epoch))
    delta = round(epochs[-1] - epochs[-2], 3) if len(epochs) > 1 else None

    entry = {
        "stream": int(stream),
        "req_frame": int(frame_no),
        "resp_frame": resp.get("frame"),
        "timestamp_utc": ts,
        "inter_arrival_sec": delta,
        "victim_ip": src_ip,
        "c2_server": f"{dst_ip}:{dst_port}",
        "user_agent": ua,
        "stage": req_json.get("stage"),
        "task_id_completed": req_json.get("task_id"),
        "victim_output": decoded_out,
        "next_task_id": resp_json.get("task_id"),
        "attacker_command": decoded_cmd
    }
    transcript.append(entry)

    delta_str = f"+{delta:.3f}s" if delta is not None else "baseline"
    print(f"\n[Stream {stream} | Frame {frame_no} | {ts} | Delta: {delta_str}]")
    print(f"  Victim -> C2 ({src_ip} -> {dst_ip}:{dst_port}) | Stage: {entry['stage']}")
    print(f"  Victim Output : {decoded_out.replace(chr(10), ' | ')}")
    print(f"  C2 Task #{entry['next_task_id']}    : {decoded_cmd}")

intervals = [round(epochs[i] - epochs[i - 1], 3) for i in range(1, len(epochs))]
avg_interval = round(sum(intervals) / len(intervals), 3) if intervals else 0.0

report = {
    "case_study": "Case Study 1: Phishing Link to Malware Dropper & HTTP C2 Takeover",
    "pcap_file": PCAP,
    "session_id": SESSION_ID,
    "victim_ip": "10.90.20.18",
    "victim_user": "CORP\\m.vance",
    "iocs": {
        "phishing_domain": "hr-benefits-portal.net",
        "phishing_ip": "203.0.113.44",
        "dropper_domain": "cdn-docs-delivery.org",
        "dropper_url": "http://cdn-docs-delivery.org/dl/benefits_update_2026.ps1",
        "c2_ip": "198.51.100.77",
        "c2_port": 8080,
        "c2_uri": "/api/v2/checkin",
        "c2_user_agent": "Mozilla/5.0 (Windows NT 10.0; ECA-Agent/4.1)",
        "c2_session_header": "X-Session-ID: CS1-8841"
    },
    "beacon_timing": {
        "beacon_count": len(transcript),
        "intervals_sec": intervals,
        "mean_interval_sec": avg_interval
    },
    "transcript": transcript
}

with open(OUT_JSON, "w") as f:
    json.dump(report, f, indent=2)

print(f"\n=== Beacon Timing Summary ===")
print(f"Beacons: {len(transcript)} | Intervals: {intervals}s | Mean: {avg_interval:.3f}s")
print(f"Saved full IOC & transcript report -> {OUT_JSON}")
