#!/usr/bin/env python3
"""
dc_abuse_hunter.py - Automated Active Directory Domain Controller Abuse & DCSync Threat Hunter
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery (Lesson 34)
Parses a PCAP/PCAPNG via tshark to detect:
  1. High-risk LDAP enumeration bursts (adminCount, SPN, AS-REP, ACLs, Trusts)
  2. BloodHound / SharpHound multi-host SAMR/LSARPC/SRVSVC fan-out
  3. CRITICAL unauthorized non-DC DRSUAPI DsGetNCChanges (DCSync) replication
"""
import collections, subprocess, sys

AUTHORIZED_DCS = {
    "10.30.10.10": "DC01.corp.local",
    "10.30.10.11": "DC02.corp.local",
}

RECON_UUIDS = {
    "12345778-1234-abcd-ef00-0123456789ac": "SAMR",
    "12345778-1234-abcd-ef00-0123456789ab": "LSARPC",
    "4b324fc8-1670-01d3-1278-5a47bf6ee188": "SRVSVC",
}
DRSUAPI_UUID = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"

HIGH_RISK_LDAP_MARKERS = [
    "adminCount", "servicePrincipalName", "4194304",
    "trustedDomain", "nTSecurityDescriptor",
]

def run_tshark(pcap: str, display_filter: str, fields: list) -> list:
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL).decode("utf-8", errors="replace")
    return [line.split("\t") for line in out.splitlines() if line.strip()]

def main():
    pcap = sys.argv[1] if len(sys.argv) > 1 else "lesson34_dc_abuse_dcsync.pcapng"
    print("=" * 78)
    print("  DOMAIN CONTROLLER ABUSE & DCSYNC THREAT HUNTER  (Emmanuel Corels Academy)")
    print("=" * 78)
    print(f"  Target Capture : {pcap}")
    print(f"  Authorized DCs : {', '.join(f'{ip} ({name})' for ip, name in AUTHORIZED_DCS.items())}")
    print("-" * 78)

    score = 0
    suspect_ips = set()

    # 1. LDAP Enumeration Hunt
    ldap_reqs = run_tshark(pcap, "ldap.protocolOp == 3", [
        "frame.number", "ip.src", "ldap.baseObject", "ldap.attributeDesc",
        "ldap.assertionValue", "ldap.present", "ldap.type", "ldap.matchValue",
        "ldap.AttributeDescription"
    ])
    ldap_entries = run_tshark(pcap, "ldap.protocolOp == 4", ["ip.dst"])
    entries_by_client = collections.Counter(r[0] for r in ldap_entries if r)

    ldap_by_src = collections.defaultdict(list)
    for r in ldap_reqs:
        while len(r) < 9:
            r.append("")
        fnum, src, base, adesc, aval, pres, mtype, mval, attrs = r[:9]
        if adesc:
            flt_str = f"({adesc}={aval})"
        elif pres:
            flt_str = f"({pres}=*)"
        elif mtype:
            flt_str = f"({mtype}:1.2.840.113556.1.4.803:={mval})"
        else:
            flt_str = "(other)"
        risky = any(m in flt_str or m in attrs for m in HIGH_RISK_LDAP_MARKERS)
        ldap_by_src[src].append((fnum, base, flt_str, attrs, risky))

    print("\n[1] LDAP ENUMERATION ANALYSIS (TCP 389)")
    ldap_alert = False
    for src, queries in sorted(ldap_by_src.items()):
        risky_cnt = sum(1 for q in queries if q[4])
        res_cnt = entries_by_client.get(src, 0)
        tag = "[ALERT: RECON BURST]" if risky_cnt >= 3 else "[BASELINE: NORMAL]"
        print(f"  Client {src:<12s} | Queries: {len(queries):2d} | High-Risk: {risky_cnt:2d} | Returned Objects: {res_cnt:2d}  {tag}")
        if risky_cnt >= 3:
            ldap_alert = True
            suspect_ips.add(src)
            for fnum, base, flt_str, attrs, _ in queries:
                print(f"    -> Frame {fnum:>3s} | Filter: {flt_str:<54s} | Attrs: {attrs}")
    if ldap_alert:
        score += 30

    # 2. BloodHound / SharpHound Multi-Host Fan-Out
    binds = run_tshark(pcap, "dcerpc.pkt_type == 11", [
        "frame.number", "frame.time_relative", "ip.src", "ip.dst", "dcerpc.cn_bind_to_uuid"
    ])
    fanout = collections.defaultdict(lambda: {"targets": set(), "ifaces": collections.Counter(), "times": []})
    for r in binds:
        if len(r) < 5:
            continue
        fnum, trel, src, dst, u = r[:5]
        u = u.lower()
        if u in RECON_UUIDS:
            fanout[src]["targets"].add(dst)
            fanout[src]["ifaces"][RECON_UUIDS[u]] += 1
            fanout[src]["times"].append(float(trel))

    print("\n[2] BLOODHOUND / SHARPHOUND MULTI-HOST RPC FAN-OUT (SAMR / LSARPC / SRVSVC)")
    bh_alert = False
    for src, info in sorted(fanout.items()):
        n_hosts = len(info["targets"])
        n_binds = sum(info["ifaces"].values())
        span = (max(info["times"]) - min(info["times"])) if info["times"] else 0.0
        iface_str = ", ".join(f"{k}={v}" for k, v in sorted(info["ifaces"].items()))
        tag = "[ALERT: SHARPHOUND SWEEP]" if n_hosts >= 4 else "[INFO]"
        print(f"  Source {src:<12s} | Targets: {n_hosts} hosts | Binds: {n_binds:2d} ({iface_str}) | Window: {span:.2f}s  {tag}")
        if n_hosts >= 4:
            bh_alert = True
            suspect_ips.add(src)
            print(f"    -> Swept IPs: {', '.join(sorted(info['targets']))}")
    if bh_alert:
        score += 30

    # 3. Unauthorized DCSync Replication Hunt (DRSUAPI)
    drs_binds = run_tshark(pcap, f"dcerpc.cn_bind_to_uuid == {DRSUAPI_UUID}", [
        "frame.number", "ip.src", "ip.dst", "tcp.dstport", "tcp.stream"
    ])
    drs_streams = {r[4]: (r[1], r[2], r[3]) for r in drs_binds if len(r) >= 5}
    drs_ops = run_tshark(pcap, "drsuapi", [
        "frame.number", "ip.src", "ip.dst", "tcp.stream", "dcerpc.pkt_type", "dcerpc.opnum", "_ws.col.info"
    ])
    crack_names = run_tshark(pcap, "drsuapi && dcerpc.opnum == 12 && dcerpc.pkt_type == 0", [
        "frame.number", "ip.src", "drsuapi.drsuapi_DsNameString.str"
    ])

    print("\n[3] DRSUAPI REPLICATION & DCSYNC AUDIT (UUID e3514235-4b06-11d1-ab04-00c04fc2dcd2)")
    dcsync_alert = False
    for stream_id, (src, dst, dport) in sorted(drs_streams.items(), key=lambda x: int(x[0])):
        is_auth = src in AUTHORIZED_DCS
        reqs = [r for r in drs_ops if len(r) >= 7 and r[3] == stream_id and r[4] == "0"]
        getnc = [r for r in reqs if r[5] == "3"]
        crack = [r for r in reqs if r[5] == "12"]
        status = "[AUTHORIZED DC-TO-DC]" if is_auth else "[CRITICAL: UNAUTHORIZED DCSYNC!]"
        print(f"  Stream {stream_id:>2s} | {src:<12s} -> {dst}:{dport} | DsGetNCChanges(op 3): {len(getnc)} | DsCrackNames(op 12): {len(crack)}  {status}")
        if not is_auth and len(getnc) > 0:
            dcsync_alert = True
            suspect_ips.add(src)
            for r in reqs:
                print(f"    -> Frame {r[0]:>3s} | opnum {r[5]:>2s} | {r[6]}")
            for cn in crack_names:
                if len(cn) >= 3 and cn[1] == src and cn[2]:
                    print(f"    -> Target Account Resolved (Frame {cn[0]}): {cn[2]}")
    if dcsync_alert:
        score += 40

    severity = "CRITICAL" if score >= 80 else ("HIGH" if score >= 50 else "LOW")
    print("\n" + "=" * 78)
    print(f"  COMPOSITE THREAT SCORE : {score}/100 [{severity}]")
    print(f"  CONFIRMED ATTACKER IP  : {', '.join(sorted(suspect_ips)) if suspect_ips else 'None'}")
    print("=" * 78)
    print("  4-STEP DOMAIN CONTROLLER & AD REPLICATION HARDENING PLAYBOOK:")
    print("    1. CONTAIN & ROTATE : Isolate 10.30.10.88 immediately; rotate krbtgt TWICE")
    print("                          (10+ hrs apart) and reset Administrator + compromised accounts.")
    print("    2. AUDIT ACL RIGHTS : Remove DS-Replication-Get-Changes & Get-Changes-All")
    print("                          from all non-DC principals on DC=corp,DC=local.")
    print("    3. ENFORCE LDAP/RPC : Require LDAP Signing & Channel Binding; restrict")
    print("                          TCP 135/49152-65535 DRSUAPI replication to DC subnets only.")
    print("    4. DETECT CONTINUOUS: Alert SIEM/NDR on non-DC DRSUAPI opnum 3 (Event 4662)")
    print("                          and rapid SAMR/LSARPC/SRVSVC multi-host fan-out.")
    print("=" * 78)

if __name__ == "__main__":
    main()
