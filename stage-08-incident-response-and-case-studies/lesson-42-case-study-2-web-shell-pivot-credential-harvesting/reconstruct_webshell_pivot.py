#!/usr/bin/env python3
"""Lesson 42 Lab 3: Automated Web-Shell-to-Pivot & Credential Harvesting Reconstructor."""
import base64
import json
import os
import subprocess
import sys
import urllib.parse

PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson42_webshell_pivot_creds.pcapng"
OUT_JSON = "cs2_webshell_pivot_report.json"

def hex_to_text(h):
    h = h.replace(":", "").strip()
    if not h:
        return ""
    try:
        return bytes.fromhex(h).decode("utf-8", errors="replace")
    except ValueError:
        return h

def run_tshark(display_filter, fields):
    env = os.environ.copy()
    env["TZ"] = "UTC"
    cmd = ["tshark", "-r", PCAP, "-t", "ud", "-Y", display_filter, "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True, env=env)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("|"))
    return rows

# 1. Extract HTTP requests & responses
http_reqs = run_tshark(
    "http.request",
    ["frame.number", "frame.time", "ip.src", "ip.dst", "tcp.dstport",
     "http.request.method", "http.request.uri", "http.authorization", "http.file_data"]
)
http_resps = run_tshark(
    "http.response",
    ["frame.number", "frame.time", "ip.src", "ip.dst", "http.response.code", "http.file_data"]
)

# 2. Extract East-West TCP port probes (DMZ 172.16.50.10 -> Internal 10.50.20.25)
probes_raw = run_tshark(
    "ip.addr == 172.16.50.10 and ip.addr == 10.50.20.25 and (tcp.flags.syn == 1 or tcp.flags.reset == 1)",
    ["frame.number", "frame.time", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.flags.str"]
)

timeline = []
webshell_cmds = []
decoded_creds = []
harvested_tokens = []
port_probe_summary = {}

for r in http_reqs:
    fnum, ftime, src, dst, dport, method, uri, auth, fdata_hex = (r + [""]*9)[:9]
    fdata = hex_to_text(fdata_hex)
    if uri.startswith("/admin/upload"):
        timeline.append({
            "stage": "1_INITIAL_EXPLOIT_UPLOAD",
            "frame": int(fnum), "time_utc": ftime,
            "src": src, "dst": f"{dst}:{dport}",
            "detail": f"{method} {uri} (uploaded health_check.php)"
        })
    elif uri.startswith("/uploads/health_check.php") and method == "POST":
        decoded_body = urllib.parse.unquote_plus(fdata)
        webshell_cmds.append({"frame": int(fnum), "time_utc": ftime, "src": src, "command": decoded_body})
        timeline.append({
            "stage": "2_WEBSHELL_EXECUTION",
            "frame": int(fnum), "time_utc": ftime,
            "src": src, "dst": f"{dst}:{dport}",
            "detail": f"{method} {uri} -> {decoded_body}"
        })
    elif auth.startswith("Basic "):
        b64_val = auth.split(" ", 1)[1].strip()
        plain = base64.b64decode(b64_val).decode("utf-8", errors="replace")
        decoded_creds.append({"frame": int(fnum), "time_utc": ftime, "src": src, "dst": f"{dst}:{dport}", "uri": uri, "decoded_basic": plain})
        timeline.append({
            "stage": "4_CREDENTIAL_HARVEST_API",
            "frame": int(fnum), "time_utc": ftime,
            "src": src, "dst": f"{dst}:{dport}",
            "detail": f"{method} {uri} [Basic Auth: {plain}]"
        })
    elif "dl=vault_dump.json" in uri:
        timeline.append({
            "stage": "5_STAGED_EXFILTRATION",
            "frame": int(fnum), "time_utc": ftime,
            "src": src, "dst": f"{dst}:{dport}",
            "detail": f"{method} {uri} (downloaded staged vault dump)"
        })

# Summarize East-West port probes
for r in probes_raw:
    fnum, ftime, src, dst, sport, dport, flags = (r + [""]*7)[:7]
    if src == "10.50.20.25":
        port = int(sport)
        if "S" in flags and "A" in flags:
            status = "OPEN (SYN-ACK)"
        elif "R" in flags:
            status = "CLOSED (RST-ACK)"
        else:
            continue
        if port not in port_probe_summary:
            port_probe_summary[port] = status
            timeline.append({
                "stage": "3_INTERNAL_PIVOT_PROBE",
                "frame": int(fnum), "time_utc": ftime,
                "src": "172.16.50.10", "dst": f"10.50.20.25:{port}",
                "detail": f"TCP probe -> {status}"
            })

# Extract harvested tokens from HTTP JSON responses
for r in http_resps:
    fnum, ftime, src, dst, code, fdata_hex = (r + [""]*6)[:6]
    fdata = hex_to_text(fdata_hex)
    if "ECA-CS2-CREDS-HARVESTED" in fdata:
        try:
            obj = json.loads(fdata)
            if not harvested_tokens:
                harvested_tokens = obj.get("records", [])
        except Exception:
            pass

timeline.sort(key=lambda x: x["frame"])

report = {
    "case_study": "Lesson 42 - Web Shell Compromise, Internal Pivot & Credential Harvesting",
    "pcap_file": PCAP,
    "actors": {
        "external_attacker": "203.0.113.91",
        "compromised_dmz_server": "172.16.50.10",
        "internal_vault_server": "10.50.20.25"
    },
    "webshell_commands": webshell_cmds,
    "internal_port_probes": {str(k): v for k, v in sorted(port_probe_summary.items())},
    "stolen_credentials_reused": decoded_creds,
    "harvested_vault_tokens": harvested_tokens,
    "kill_chain_timeline": timeline
}

with open(OUT_JSON, "w") as f:
    json.dump(report, f, indent=2)

print("=" * 72)
print("  CASE STUDY 2: WEB SHELL TO INTERNAL PIVOT RECONSTRUCTION REPORT")
print("=" * 72)
print(f"Attacker: {report['actors']['external_attacker']}  ->  DMZ: {report['actors']['compromised_dmz_server']}  ->  Internal: {report['actors']['internal_vault_server']}")
print(f"Web Shell Commands Executed ({len(webshell_cmds)}):")
for c in webshell_cmds:
    print(f"  [Frame {c['frame']:3d}] {c['command']}")
print("Internal Port Probes (172.16.50.10 -> 10.50.20.25):")
for p, st in sorted(port_probe_summary.items()):
    print(f"  TCP/{p:<5d} -> {st}")
print("Decoded Stolen Credentials Reused on Internal API:")
for cr in decoded_creds:
    print(f"  [Frame {cr['frame']:3d}] {cr['dst']}{cr['uri']}  =>  {cr['decoded_basic']}")
print(f"Harvested Vault Tokens ({len(harvested_tokens)} records, marker ECA-CS2-CREDS-HARVESTED):")
for tok in harvested_tokens:
    print(f"  - {tok['account']:12s} | {tok['token']} | {tok['scope']}")
print(f"Saved structured JSON report -> {OUT_JSON} ({len(timeline)} kill-chain events)")
