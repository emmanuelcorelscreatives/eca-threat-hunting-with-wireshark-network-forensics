#!/usr/bin/env python3
"""
Automated SMB2 & PsExec Lateral-Movement Threat Hunter
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
Stage 6, Lesson 30
"""
import subprocess
import sys
from collections import defaultdict

ADMIN_SHARES = ("IPC$", "ADMIN$", "C$")
RECON_PIPES = ("srvsvc", "samr", "lsarpc")
EXEC_PIPES = ("svcctl",)
EXEC_EXTS = (".exe", ".dll", ".bat", ".ps1", ".sys")


def run_tshark(pcap: str, display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows


def hunt(pcap: str) -> None:
    print("=" * 74)
    print("  SMB2 & PsExec Lateral-Movement Threat Hunter | Emmanuel Corels Academy")
    print(f"  Target PCAP: {pcap}")
    print("=" * 74)

    scores = defaultdict(int)
    findings = defaultdict(list)

    # 1. SMB2 Signing Posture Audit
    neg_rows = run_tshark(
        pcap,
        "smb2.cmd == 0 && smb2.flags.response == 1",
        ["frame.number", "ip.src", "ip.dst", "smb2.sec_mode.sign_enabled", "smb2.sec_mode.sign_required"],
    )
    unsigned_servers = set()
    for fr, srv, cli, en, req in neg_rows:
        if req.lower() == "false":
            unsigned_servers.add(srv)

    # 2. Administrative Share Tree Connects
    tc_rows = run_tshark(
        pcap,
        "smb2.cmd == 3 && smb2.flags.response == 0",
        ["frame.number", "ip.src", "ip.dst", "smb2.tree"],
    )
    for fr, src, dst, tree in tc_rows:
        norm_tree = tree.replace("\\\\", "\\")
        share = norm_tree.rstrip("\\").split("\\")[-1].upper()
        if share in ADMIN_SHARES:
            pts = 15 if share == "IPC$" else 25
            scores[(src, dst)] += pts
            findings[(src, dst)].append(f"[Frame {fr:>3}] Admin Share Tree Connect: {norm_tree} (+{pts})")

    # 3. Sensitive Named Pipes, Executable Drops & PsExec Interactive Pipes
    cr_rows = run_tshark(
        pcap,
        "smb2.cmd == 5 && smb2.flags.response == 0",
        ["frame.number", "ip.src", "ip.dst", "smb2.tree", "smb2.filename", "smb2.create.disposition"],
    )
    for fr, src, dst, tree, fname, disp in cr_rows:
        fl = fname.replace("\\\\", "\\").lower()
        share = tree.replace("\\\\", "\\").rstrip("\\").split("\\")[-1].upper()
        if fl in RECON_PIPES:
            scores[(src, dst)] += 10
            findings[(src, dst)].append(f"[Frame {fr:>3}] Recon Named Pipe Opened: {fname} (+10)")
        elif fl in EXEC_PIPES:
            scores[(src, dst)] += 30
            findings[(src, dst)].append(f"[Frame {fr:>3}] Service Control Manager Pipe: {fname} (+30)")
        elif "psexesvc" in fl and any(p in fl for p in ("stdin", "stdout", "stderr")):
            scores[(src, dst)] += 25
            findings[(src, dst)].append(f"[Frame {fr:>3}] PsExec Interactive Pipe: {fname} (+25)")
        elif share in ("ADMIN$", "C$") and fl.endswith(EXEC_EXTS) and disp == "5":
            scores[(src, dst)] += 40
            findings[(src, dst)].append(f"[Frame {fr:>3}] Executable Staged on {share}: {fname} (+40)")
        elif "system32\\config\\sam" in fl:
            scores[(src, dst)] += 35
            findings[(src, dst)].append(f"[Frame {fr:>3}] Sensitive Hive Probe on {share}: {fname.replace('\\\\\\\\', '\\\\')} (+35)")

    # 4. DCE-RPC SVCCTL Remote Service Creation / Execution
    rpc_rows = run_tshark(
        pcap,
        "svcctl",
        ["frame.number", "ip.src", "ip.dst", "dcerpc.opnum", "_ws.col.info"],
    )
    for fr, src, dst, op, info in rpc_rows:
        scores[(src, dst)] += 35
        findings[(src, dst)].append(f"[Frame {fr:>3}] DCE-RPC SVCCTL opnum={op}: {info} (+35)")

    # 5. Anti-Forensic File Deletion (SetInfo FileDispositionInformation)
    del_rows = run_tshark(
        pcap,
        "smb2.cmd == 17 && smb2.flags.response == 0",
        ["frame.number", "ip.src", "ip.dst", "_ws.col.info"],
    )
    for fr, src, dst, info in del_rows:
        scores[(src, dst)] += 20
        findings[(src, dst)].append(f"[Frame {fr:>3}] Anti-Forensic Cleanup: {info} (+20)")

    print(f"\n[POSTURE] Servers NOT enforcing SMB Signing: {', '.join(sorted(unsigned_servers)) or 'None'}")

    if not scores:
        print("\n[OK] No suspicious SMB lateral-movement activity detected.")
        return

    for (src, dst), total in sorted(scores.items(), key=lambda x: -x[1]):
        sev = "CRITICAL" if total >= 150 else ("HIGH" if total >= 70 else "MEDIUM")
        print(f"\n[ALERT - {sev}] Lateral Movement Pair: {src} -> {dst} | Risk Score: {total}")
        for item in findings[(src, dst)]:
            print(f"    - {item}")
        print(f"\n[SOC ACTION] Isolate {src}, inspect {dst} Event IDs 7045/5145/4624, enforce SMB Signing & block workstation TCP/445.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <capture.pcapng>")
        sys.exit(1)
    hunt(sys.argv[1])
