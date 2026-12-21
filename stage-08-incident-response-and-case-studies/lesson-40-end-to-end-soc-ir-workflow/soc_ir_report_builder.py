#!/usr/bin/env python3
"""Automated SOC Incident Response Timeline & Executive/Technical Report Builder."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

RAW_PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson40_soc_ir_incident.pcapng"
EVIDENCE_PCAP = sys.argv[2] if len(sys.argv) > 2 else "ir_evidence_10_80_10_42.pcapng"
CARVED_DIR = sys.argv[3] if len(sys.argv) > 3 else "carved_artifacts"
TARGET_IP = "10.80.10.42"
C2_IP = "198.51.100.88"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_timeline(pcap_path: str):
    cmd = [
        "tshark", "-r", pcap_path, "-t", "ud",
        "-Y", f"ip.addr == {TARGET_IP} and (dns.qry.name or http.request.method)",
        "-T", "fields", "-E", "separator=|",
        "-e", "frame.number", "-e", "_ws.col.Time", "-e", "ip.src", "-e", "ip.dst",
        "-e", "dns.qry.name", "-e", "dns.a",
        "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri",
    ]
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    events = []
    for line in out.strip().splitlines():
        parts = line.split("|")
        if len(parts) < 9:
            continue
        frame_no, ts, src, dst, qname, dns_a, method, host, uri = parts[:9]
        if qname and not dns_a:
            continue
        if qname and dns_a:
            tactic, tech = "Initial Access", "T1189"
            summary = f"DNS lookup {qname} -> {dns_a}"
        elif method == "GET" and dst == C2_IP:
            tactic, tech = "Initial Access", "T1105"
            summary = f"HTTP GET http://{host}{uri} (stager download)"
        elif method == "GET" and dst == "10.80.10.15":
            tactic, tech = "Collection", "T1005"
            summary = f"HTTP GET http://{host}{uri} (internal finance ledger)"
        elif method == "POST" and uri == "/api/v1/telemetry":
            tactic, tech = "Command & Control", "T1071.001"
            summary = f"HTTP POST http://{host}{uri} (periodic C2 beacon)"
        elif method == "POST" and uri == "/api/v1/upload":
            tactic, tech = "Exfiltration", "T1041"
            summary = f"HTTP POST http://{host}{uri} (staged data exfiltration)"
        else:
            tactic, tech = "Discovery", "T1046"
            summary = f"{method} {host}{uri}".strip()
        events.append({
            "frame": int(frame_no),
            "timestamp_utc": ts[:19],
            "src_ip": src,
            "dst_ip": dst,
            "tactic": tactic,
            "technique": tech,
            "summary": summary,
            "uri": uri or None,
            "domain": qname or None,
        })
    return events


def collect_artifacts(carved_dir: str):
    artifacts = []
    p = Path(carved_dir)
    if p.is_dir():
        for item in sorted(p.iterdir()):
            if item.is_file():
                artifacts.append({
                    "filename": item.name,
                    "size_bytes": item.stat().st_size,
                    "sha256": sha256_file(str(item)),
                })
    return artifacts


def main():
    events = extract_timeline(EVIDENCE_PCAP)
    artifacts = collect_artifacts(CARVED_DIR)
    custody = {
        "raw_capture": {
            "file": os.path.basename(RAW_PCAP),
            "size_bytes": os.path.getsize(RAW_PCAP),
            "sha256": sha256_file(RAW_PCAP),
        },
        "sliced_evidence": {
            "file": os.path.basename(EVIDENCE_PCAP),
            "size_bytes": os.path.getsize(EVIDENCE_PCAP),
            "sha256": sha256_file(EVIDENCE_PCAP),
        },
    }
    iocs = {
        "compromised_host": {"ip": TARGET_IP, "hostname": "FIN-WKSTN-04"},
        "internal_data_source": "10.80.10.15:8080",
        "c2_ips": [C2_IP],
        "c2_domains": sorted({e["domain"] for e in events if e["domain"]}),
        "malicious_uris": sorted({e["uri"] for e in events if e["uri"]}),
        "artifact_sha256": {a["filename"]: a["sha256"] for a in artifacts},
    }
    report = {
        "incident_id": "ECA-IR-2026-040",
        "severity": "HIGH",
        "status": "Contained - Ready for Eradication",
        "chain_of_custody": custody,
        "timeline_event_count": len(events),
        "timeline": events,
        "carved_artifacts": artifacts,
        "iocs": iocs,
    }
    with open("soc_ir_report.json", "w") as f:
        json.dump(report, f, indent=2)

    bt = chr(96)
    md_lines = [
        "# SOC Incident Response Report — ECA-IR-2026-040",
        "",
        "## 1. Executive Summary",
        "- **Severity:** HIGH (Confirmed Internal Data Collection & External Exfiltration)",
        f"- **Compromised Endpoint:** {bt}FIN-WKSTN-04{bt} ({bt}{TARGET_IP}{bt})",
        f"- **External C2 Infrastructure:** {bt}cdn-updates-sync.com{bt} ({bt}{C2_IP}{bt})",
        f"- **Impact:** Synthetic finance ledger ({bt}/finance/q4_ledger.csv{bt}) collected from {bt}10.80.10.15:8080{bt} and exfiltrated via HTTP POST to {bt}198.51.100.88:8080/api/v1/upload{bt}.",
        f"- **Timeline Span:** {bt}{events[0]['timestamp_utc']} UTC{bt} to {bt}{events[-1]['timestamp_utc']} UTC{bt} ({len(events)} key events).",
        "",
        "## 2. Chain of Custody (SHA-256)",
        f"- Raw Capture ({bt}{custody['raw_capture']['file']}{bt}): {bt}{custody['raw_capture']['sha256']}{bt}",
        f"- Sliced Evidence ({bt}{custody['sliced_evidence']['file']}{bt}): {bt}{custody['sliced_evidence']['sha256']}{bt}",
        "",
        "## 3. Chronological MITRE ATT&CK Timeline (UTC)",
        "| Frame | Timestamp (UTC) | Tactic | Technique | Action |",
        "|---:|---|---|---|---|",
    ]
    for e in events:
        md_lines.append(f"| {e['frame']} | {e['timestamp_utc']} | {e['tactic']} | {e['technique']} | {e['summary']} |")

    md_lines += [
        "",
        "## 4. Carved HTTP Artifacts",
        "| Filename | Size (Bytes) | SHA-256 |",
        "|---|---:|---|",
    ]
    for a in artifacts:
        md_lines.append(f"| {bt}{a['filename']}{bt} | {a['size_bytes']} | {bt}{a['sha256']}{bt} |")

    md_lines += [
        "",
        "## 5. Immediate Containment & Remediation",
        f"1. Isolate {bt}FIN-WKSTN-04{bt} ({bt}10.80.10.42{bt}) at the EDR and switch port level.",
        f"2. Block {bt}198.51.100.88{bt} and sinkhole {bt}cdn-updates-sync.com{bt} at perimeter firewall and DNS.",
        f"3. Rotate credentials used on {bt}FIN-WKSTN-04{bt} and audit access logs on {bt}10.80.10.15:8080{bt}.",
        f"4. Preserve {bt}lesson40_soc_ir_incident.pcapng{bt} and {bt}ir_evidence_10_80_10_42.pcapng{bt} with verified SHA-256 hashes.",
        "",
    ]
    with open("soc_ir_executive_report.md", "w") as f:
        f.write("\n".join(md_lines))

    print(f"SOC IR Report generated: {len(events)} timeline events, {len(artifacts)} carved artifacts")
    print("  JSON: soc_ir_report.json")
    print("  MD:   soc_ir_executive_report.md")


if __name__ == "__main__":
    main()
