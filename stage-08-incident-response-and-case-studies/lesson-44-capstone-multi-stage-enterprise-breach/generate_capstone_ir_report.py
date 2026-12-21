#!/usr/bin/env python3
"""Capstone Automated Incident Response Report Generator (Lesson 44).
Parses a PCAPNG with tshark, correlates multi-stage IOCs and MITRE ATT&CK tactics,
carves HTTP artifacts with SHA-256 hashes, and writes both SIEM JSON and Executive Markdown IR reports."""
import hashlib, json, os, subprocess, sys

PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson44_capstone_enterprise_breach.pcapng"
CARVE_DIR = "carved_capstone"
OUT_JSON = "capstone_ir_report.json"
OUT_MD = "capstone_ir_report.md"

def run_tshark(display_filter, fields):
    cmd = ["tshark", "-r", PCAP, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode("utf-8", errors="replace")
    rows = []
    for line in out.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    pcap_hash = sha256_file(PCAP)
    pcap_size = os.path.getsize(PCAP)
    pkt_count = int(subprocess.check_output(
        ["tshark", "-r", PCAP, "-T", "fields", "-e", "frame.number"],
        stderr=subprocess.DEVNULL
    ).decode().strip().splitlines()[-1])

    timeline = []
    iocs = {"ips": set(), "domains": set(), "urls": set(), "smb_shares": set(), "smb_files": set(), "hashes": {}}

    for row in run_tshark("dns.flags.response == 0", ["frame.number", "frame.time_relative", "ip.src", "dns.qry.name"]):
        fnum, trel, src, qname = (row + ["", "", "", ""])[:4]
        if "corp-updates" in qname:
            continue
        stage = "Internal Recon" if qname.endswith(".acme.local") else "Initial Access / C2"
        mitre = "T1018" if qname.endswith(".acme.local") else "T1071.004"
        timeline.append({"frame": int(fnum), "t_rel": float(trel), "stage": stage, "mitre": mitre,
                         "src": src, "detail": f"DNS query {qname}"})
        iocs["domains"].add(qname)

    for row in run_tshark("http.request", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.dstport", "http.request.method", "http.host", "http.request.uri"]):
        fnum, trel, src, dst, dport, method, host, uri = (row + [""]*8)[:8]
        if "corp-updates" in host:
            continue
        iocs["ips"].add(dst)
        iocs["urls"].add(f"http://{host}{uri}")
        if uri.startswith("/dl/"):
            stage, mitre = "Initial Access (Dropper)", "T1105"
        elif uri.startswith("/api/v1/checkin"):
            stage, mitre = "Command & Control (Beacon)", "T1071.001"
        elif method == "POST":
            stage, mitre = "Exfiltration Over Web", "T1041"
        else:
            stage, mitre = "HTTP Activity", "T1071.001"
        timeline.append({"frame": int(fnum), "t_rel": float(trel), "stage": stage, "mitre": mitre,
                         "src": src, "dst": f"{dst}:{dport}", "detail": f"{method} {host}{uri}"})

    for row in run_tshark("tcp.flags.reset == 1 && tcp.flags.ack == 1", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.srcport"]):
        fnum, trel, srv, cli, port = (row + [""]*5)[:5]
        timeline.append({"frame": int(fnum), "t_rel": float(trel), "stage": "Internal Port Sweep (RST-ACK)", "mitre": "T1046",
                         "src": cli, "dst": f"{srv}:{port}", "detail": f"Closed port probe rejected by {srv}:{port}"})

    for row in run_tshark("smb2.cmd == 3 && smb2.flags.response == 0", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "smb2.tree"]):
        fnum, trel, src, dst, tree = (row + [""]*5)[:5]
        iocs["smb_shares"].add(tree)
        timeline.append({"frame": int(fnum), "t_rel": float(trel), "stage": "Lateral Movement (SMB2 Share)", "mitre": "T1021.002",
                         "src": src, "dst": dst, "detail": f"SMB2 Tree Connect {tree}"})

    for row in run_tshark("smb2.cmd == 5 && smb2.flags.response == 0", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "smb2.filename"]):
        fnum, trel, src, dst, fname = (row + [""]*5)[:5]
        iocs["smb_files"].add(fname)
        stage = "Remote Service Staging" if fname.endswith(".exe") else "Data Collection"
        mitre = "T1569.002" if fname.endswith(".exe") else "T1039"
        timeline.append({"frame": int(fnum), "t_rel": float(trel), "stage": stage, "mitre": mitre,
                         "src": src, "dst": dst, "detail": f"SMB2 Create {fname}"})

    os.makedirs(CARVE_DIR, exist_ok=True)
    subprocess.run(["tshark", "-r", PCAP, "-q", "--export-objects", f"http,{CARVE_DIR}"],
                   stderr=subprocess.DEVNULL, check=True)
    carved = []
    for fn in sorted(os.listdir(CARVE_DIR)):
        p = os.path.join(CARVE_DIR, fn)
        if os.path.isfile(p) and fn in ("q4_invoice_loader.ps1", "exec_q4_bundle.tar.gz"):
            h = sha256_file(p)
            sz = os.path.getsize(p)
            carved.append({"file": fn, "bytes": sz, "sha256": h})
            iocs["hashes"][fn] = h

    timeline.sort(key=lambda e: e["frame"])

    report = {
        "incident_id": "ECA-IR-2026-044",
        "evidence": {"pcap": PCAP, "bytes": pcap_size, "packets": pkt_count, "sha256": pcap_hash},
        "patient_zero": "10.60.15.44 (EXEC-WKS-44)",
        "crown_jewel_impacted": "10.60.30.50 (FIN-SRV-50.acme.local)",
        "events_count": len(timeline),
        "carved_artifacts": carved,
        "iocs": {k: sorted(v) if isinstance(v, set) else v for k, v in iocs.items()},
        "timeline": timeline,
        "containment_actions": [
            "Isolate patient zero workstation 10.60.15.44 (EXEC-WKS-44) via EDR immediately.",
            "Block external dropper 203.0.113.140 and C2/exfil server 198.51.100.210 at perimeter firewall and DNS.",
            "Reset compromised privileged credentials and inspect FIN-SRV-50 (10.60.30.50) ADMIN$ for win_audit_svc.exe.",
            "Preserve PCAP and carved artifacts under SHA-256 chain of custody for legal and executive breach notification."
        ]
    }

    with open(OUT_JSON, "w") as f:
        json.dump(report, f, indent=2)

    bt = chr(96)
    md_lines = [
        "# Executive Incident Response Report -- ECA-IR-2026-044",
        "",
        "## 1. Evidence Chain of Custody",
        f"- **Capture File:** {bt}{PCAP}{bt} ({pcap_size} bytes, {pkt_count} packets)",
        f"- **PCAP SHA-256:** {bt}{pcap_hash}{bt}",
        f"- **Patient Zero:** {bt}{report['patient_zero']}{bt}",
        f"- **Impacted Crown-Jewel Server:** {bt}{report['crown_jewel_impacted']}{bt}",
        "",
        "## 2. Carved Forensic Artifacts",
    ]
    for c in carved:
        md_lines.append(f"- {bt}{c['file']}{bt} -- **{c['bytes']} bytes** -- SHA-256: {bt}{c['sha256']}{bt}")
    md_lines += ["", "## 3. Chronological Attack Timeline", "| Frame | Time (s) | Stage | MITRE | Detail |", "|---:|---:|---|---|---|"]
    for ev in timeline:
        md_lines.append(f"| {ev['frame']} | {ev['t_rel']:.2f} | {ev['stage']} | {ev['mitre']} | {ev['detail']} |")
    md_lines += ["", "## 4. Immediate Containment Playbook"]
    for idx, act in enumerate(report["containment_actions"], 1):
        md_lines.append(f"{idx}. {act}")

    with open(OUT_MD, "w") as f:
        f.write("\n".join(md_lines) + "\n")

    print(f"=== CAPSTONE IR REPORT GENERATED ({report['incident_id']}) ===")
    print(f"Evidence: {PCAP} ({pkt_count} packets, {pcap_size} bytes)")
    print(f"Patient Zero: {report['patient_zero']} -> Crown Jewel: {report['crown_jewel_impacted']}")
    print(f"Correlated Events: {len(timeline)} | Carved Key Artifacts: {len(carved)}")
    for c in carved:
        print(f"  ARTIFACT {c['file']:24s} {c['bytes']:5d} bytes  sha256={c['sha256'][:16]}...")
    print(f"Saved: {OUT_JSON} and {OUT_MD}")

if __name__ == "__main__":
    main()
