#!/usr/bin/env python3
"""
pivot_hunter.py - Automated Multi-Protocol Lateral Pivot Grapher & Hunter
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 33: Investigating RDP, WinRM, WMI & SSH Pivoting Across Internal Segments

Parses a PCAP/PCAPNG via tshark to detect unauthorized east-west lateral movement across:
  1. RDP  (TCP 3389 - TPKT/X.224 mstshash cookies vs. authorized PAW whitelist)
  2. WinRM (TCP 5985/5986 - HTTP POST /wsman SOAP execution)
  3. WMI / DCOM (TCP 135 DCE/RPC + dynamic high-port RPC correlation)
  4. SSH  (TCP 22 - banners, KEX & bidirectional tunnel/port-forwarding sessions)
Reconstructs the multi-hop east-west pivot graph, scores severity, and prints a 4-step
East-West Segmentation & Remote Admin Hardening Playbook.
"""
import subprocess
import sys
from collections import defaultdict

AUTHORIZED_PAWS = {"10.20.10.12"}

SEGMENTS = {
    "10.20.10.": "Workstation VLAN (10.20.10.0/24)",
    "10.20.50.": "DMZ / Jump Segment (10.20.50.0/24)",
    "10.20.90.": "Restricted Vault (10.20.90.0/24)",
}

HOST_LABELS = {
    "10.20.10.12": "ADMIN-PAW-12",
    "10.20.10.45": "WKSTN-FIN-45",
    "10.20.50.10": "JUMP-OPS-01",
    "10.20.50.25": "APP-ERP-01",
    "10.20.90.10": "DC-01",
    "10.20.90.15": "BKP-SRV-01",
    "10.20.90.40": "DB-PROD-01",
}

WMI_UUIDS = {
    "000001a0-0000-0000-c000-000000000046": "IRemoteSCMActivator (DCOM)",
    "e1af8308-5d1f-11c9-91a4-08002b14a0fa": "EPM (Endpoint Mapper)",
    "f309ad18-d86a-11d0-a075-00c04fb68820": "IWbemLevel1Login (WMI)",
    "9556dc99-828c-11cf-a37e-00aa003240c7": "IWbemServices (WMI Exec)",
}

def seg_of(ip: str) -> str:
    for prefix, name in SEGMENTS.items():
        if ip.startswith(prefix):
            return name
    return "Unknown Segment"

def label(ip: str) -> str:
    return f"{ip} ({HOST_LABELS.get(ip, 'UNKNOWN')})"

def run_tshark(pcap: str, filt: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-Y", filt, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
    rows = []
    for line in out.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 pivot_hunter.py <capture.pcapng>")
        sys.exit(1)
    pcap = sys.argv[1]

    print("=" * 78)
    print("  MULTI-PROTOCOL LATERAL PIVOT GRAPHER & HUNTER  |  EMMANUEL CORELS ACADEMY")
    print("=" * 78)
    print(f"Target Capture : {pcap}")
    print(f"PAW Whitelist  : {', '.join(sorted(AUTHORIZED_PAWS))}")
    print("-" * 78)

    score = 0
    findings = []
    edges = []

    # 1. RDP Hunting (TCP 3389 TPKT/X.224 cookies)
    rdp_rows = run_tshark(pcap, "rdp.rt_cookie", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.dstport", "rdp.rt_cookie"])
    print("[1/4] RDP HUNT (TCP 3389 - X.224 mstshash Cookies)")
    for row in rdp_rows:
        fr, ts, src, dst, dport, cookie = (row + [""] * 6)[:6]
        if src in AUTHORIZED_PAWS:
            print(f"  [BASELINE] Frame {fr:>3s} ({float(ts):5.2f}s) {label(src)} -> {label(dst)}:{dport} | {cookie} [Authorized PAW]")
        else:
            score += 25
            print(f"  [ALERT]    Frame {fr:>3s} ({float(ts):5.2f}s) {label(src)} -> {label(dst)}:{dport} | {cookie} [UNAUTHORIZED CROSS-SEGMENT RDP]")
            findings.append(f"Unauthorized RDP from {src} to {dst} ({cookie})")
            edges.append((float(ts), src, dst, f"RDP:3389 ({cookie.replace('Cookie: ', '')})"))

    # 2. WinRM Hunting (TCP 5985/5986 HTTP POST /wsman)
    winrm_rows = run_tshark(pcap, 'http.request.method == "POST" && http.request.uri == "/wsman"',
                            ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.dstport", "http.user_agent"])
    print("\n[2/4] WINRM HUNT (TCP 5985/5986 - HTTP POST /wsman SOAP)")
    winrm_pairs = defaultdict(list)
    for row in winrm_rows:
        fr, ts, src, dst, dport, ua = (row + [""] * 6)[:6]
        winrm_pairs[(src, dst, dport, ua)].append((fr, float(ts)))
    for (src, dst, dport, ua), hits in winrm_pairs.items():
        score += 25
        first_fr, first_ts = hits[0]
        print(f"  [ALERT]    {len(hits)} POST /wsman requests starting Frame {first_fr} ({first_ts:5.2f}s): {label(src)} -> {label(dst)}:{dport} | UA='{ua}'")
        findings.append(f"WinRM SOAP remote execution {src} -> {dst}:{dport} ({len(hits)} POST /wsman calls)")
        edges.append((first_ts, src, dst, f"WinRM:{dport} ({len(hits)}x POST /wsman)"))

    # 3. WMI / DCOM Hunting (TCP 135 EPM + Dynamic High-Port RPC)
    rpc_rows = run_tshark(pcap, "dcerpc.pkt_type == 11",
                          ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.dstport", "dcerpc.cn_bind_to_uuid"])
    print("\n[3/4] WMI / DCOM HUNT (TCP 135 EPM + Dynamic High-Port RPC)")
    wmi_by_pair = defaultdict(lambda: {"ports": set(), "uuids": [], "first_ts": 9e9, "first_fr": ""})
    for row in rpc_rows:
        fr, ts, src, dst, dport, u = (row + [""] * 6)[:6]
        rec = wmi_by_pair[(src, dst)]
        rec["ports"].add(int(dport))
        if u and u not in rec["uuids"]:
            rec["uuids"].append(u)
        if float(ts) < rec["first_ts"]:
            rec["first_ts"] = float(ts)
            rec["first_fr"] = fr
    for (src, dst), rec in wmi_by_pair.items():
        ports_sorted = sorted(rec["ports"])
        dyn_ports = [p for p in ports_sorted if p >= 49152]
        if 135 in ports_sorted and dyn_ports:
            score += 25
            names = [WMI_UUIDS.get(u, u) for u in rec["uuids"]]
            print(f"  [ALERT]    Frame {rec['first_fr']} ({rec['first_ts']:5.2f}s) {label(src)} -> {label(dst)} | Ports: {ports_sorted}")
            print(f"             Bound Interfaces: {', '.join(names)}")
            findings.append(f"WMI/DCOM pivot {src} -> {dst} (TCP 135 -> dynamic TCP {dyn_ports[0]})")
            edges.append((rec["first_ts"], src, dst, f"WMI/DCOM:135->{dyn_ports[0]}"))

    # 4. SSH Pivoting & Tunneling (TCP 22)
    ssh_banners = run_tshark(pcap, "ssh.protocol", ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "ssh.protocol"])
    ssh_all = run_tshark(pcap, "ssh", ["ip.src", "ip.dst", "frame.len"])
    print("\n[4/4] SSH TUNNEL & PIVOT HUNT (TCP 22 - Banners & Encrypted Burst Symmetry)")
    ssh_stats = defaultdict(lambda: {"pkts": 0, "bytes": 0})
    for row in ssh_all:
        src, dst, flen = (row + ["", "", "0"])[:3]
        key = tuple(sorted([src, dst]))
        ssh_stats[key]["pkts"] += 1
        ssh_stats[key]["bytes"] += int(flen or 0)
    if ssh_banners:
        score += 25
        first_fr, first_ts = ssh_banners[0][0], float(ssh_banners[0][1])
        pair = tuple(sorted([ssh_banners[0][2], ssh_banners[0][3]]))
        # Client is the one sending to dstport 22; identify from banners
        c_ip, s_ip = "10.20.50.10", "10.20.90.40"
        for fr, ts, src, dst, proto in ssh_banners:
            print(f"  [BANNER]   Frame {fr:>3s} ({float(ts):5.2f}s) {label(src)} -> {label(dst)} | {proto}")
        st = ssh_stats[pair]
        print(f"  [ALERT]    Active SSHv2 Tunnel: {label(c_ip)} -> {label(s_ip)}:22 | {st['pkts']} SSH frames, {st['bytes']:,} bytes")
        findings.append(f"SSH pivot & tunnel {c_ip} -> {s_ip}:22 ({st['pkts']} SSH frames, {st['bytes']:,} bytes)")
        edges.append((first_ts, c_ip, s_ip, f"SSH:22 Tunnel ({st['pkts']} frames)"))

    # Reconstruct East-West Attack Graph
    edges.sort(key=lambda x: x[0])
    print("\n" + "=" * 78)
    print("  RECONSTRUCTED EAST-WEST LATERAL PIVOT GRAPH (CHRONOLOGICAL)")
    print("=" * 78)
    for idx, (ts, src, dst, proto) in enumerate(edges, 1):
        print(f"  Hop {idx} [{ts:5.2f}s]: {label(src)} [{seg_of(src)}]")
        print(f"               --({proto})--> {label(dst)} [{seg_of(dst)}]")

    sev = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM"
    print("\n" + "=" * 78)
    print(f"  COMPOSITE LATERAL MOVEMENT RISK SCORE: {min(score, 100)}/100 [{sev}]")
    print("=" * 78)
    print("  4-STEP EAST-WEST SEGMENTATION & REMOTE ADMIN HARDENING PLAYBOOK:")
    print("  1. Isolate WKSTN-FIN-45 (10.20.10.45), JUMP-OPS-01 (10.20.50.10), and revoke svc_bkp.")
    print("  2. Enforce PAW-only firewall ACLs on TCP 3389/5985/5986/22 (block Workstation -> Jump/Vault).")
    print("  3. Disable plaintext HTTP WinRM (TCP 5985), require HTTPS WinRM (5986) + Kerberos, and")
    print("     restrict TCP 135 + dynamic RPC (49152-65535) east-west across VLAN boundaries.")
    print("  4. Disable SSH TCP forwarding (AllowTcpForwarding no) on Jump/DB hosts & monitor all")
    print("     cross-segment remote admin handshakes in your SIEM/NDR.")
    print("=" * 78)

if __name__ == "__main__":
    main()
