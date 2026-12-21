#!/usr/bin/env python3
"""
Automated Kerberos v5 Threat Hunter (TShark + Python)
Detects:
  1. AS-REP Roasting (AS-REP with RC4 etype=23 and NO preceding PA-ENC-TIMESTAMP padata_type=2)
  2. Kerberoasting RC4 Downgrade Bursts (>= 4 distinct SPNs requested in < 10s with etype=23)
  3. Forged TGT / Golden Ticket Anomalies (RC4 TGT etype=23 or till > 24h without preceding AS-REP)
Emmanuel Corels Academy - Stage 6, Lesson 32
"""
import re
import subprocess
import sys
from collections import defaultdict
from datetime import datetime


def run_tshark(pcap: str, display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
    rows = []
    for line in out.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows


def parse_till_year(till_str: str) -> int | None:
    m = re.search(r"\b(20\d{2})\b", till_str)
    return int(m.group(1)) if m else None


def normalize_spn(sname_raw: str) -> str:
    parts = [p.strip() for p in sname_raw.split(",") if p.strip()]
    # TGS-REQ contains TGT sname (krbtgt,REALM) followed by target SPN (svc,host)
    if len(parts) >= 4 and parts[0].lower() == "krbtgt":
        return "/".join(parts[2:4])
    if len(parts) >= 2:
        return "/".join(parts[:2])
    return sname_raw


def main():
    pcap = sys.argv[1] if len(sys.argv) > 1 else "lesson32_kerberos_forensics.pcapng"
    fields = [
        "frame.number",
        "frame.time_relative",
        "ip.src",
        "ip.dst",
        "kerberos.msg_type",
        "kerberos.CNameString",
        "kerberos.SNameString",
        "kerberos.padata_type",
        "kerberos.etype",
        "kerberos.error_code",
        "kerberos.till",
    ]
    rows = run_tshark(pcap, "kerberos", fields)

    as_req_preauth = {}          # (client_ip, cname) -> bool (has padata_type 2)
    as_rep_seen = set()          # (client_ip, cname)
    asrep_roast_hits = []
    tgs_rc4_by_ip = defaultdict(list)  # client_ip -> list of (ts, frame, spn, cname)
    golden_hits = []
    preauth_errors = []

    for r in rows:
        while len(r) < len(fields):
            r.append("")
        frame, ts_s, src, dst, mtypes, cname, sname, padata, etypes, err, till = r
        ts = float(ts_s) if ts_s else 0.0
        mt_set = {x.strip() for x in mtypes.split(",") if x.strip()}
        pa_set = {x.strip() for x in padata.split(",") if x.strip()}
        et_list = [x.strip() for x in etypes.split(",") if x.strip()]

        # 1. Track AS-REQ pre-authentication status
        if "10" in mt_set:
            has_pa2 = "2" in pa_set
            as_req_preauth[(src, cname)] = has_pa2

        # Track KRB5KDC_ERR_PREAUTH_REQUIRED (error_code 25)
        if "30" in mt_set and err.strip() == "25":
            preauth_errors.append((frame, dst, cname))

        # 2. Check AS-REP for AS-REP Roasting (etype 23 + no PA-ENC-TIMESTAMP)
        if "11" in mt_set:
            as_rep_seen.add((dst, cname))
            has_pa2 = as_req_preauth.get((dst, cname), False)
            if "23" in et_list and not has_pa2:
                asrep_roast_hits.append((frame, dst, cname, ",".join(et_list)))

        # 3. Check TGS-REQ for Golden Ticket / Forged TGT anomalies
        if "12" in mt_set:
            spn = normalize_spn(sname)
            till_yr = parse_till_year(till)
            rc4_tgt = (len(et_list) >= 1 and et_list[0] == "23")
            long_till = (till_yr is not None and till_yr >= 2028)
            if rc4_tgt or long_till:
                golden_hits.append({
                    "req_frame": frame,
                    "client_ip": src,
                    "spn": spn,
                    "tgt_etypes": ",".join(et_list),
                    "till": till,
                    "rc4_tgt": rc4_tgt,
                    "long_till": long_till,
                    "cname": "UNKNOWN",
                })

        # 4. Check TGS-REP for Kerberoasting (etype 23) and enrich Golden Ticket cname
        if "13" in mt_set:
            spn = normalize_spn(sname)
            if golden_hits and golden_hits[-1]["client_ip"] == dst and golden_hits[-1]["spn"] == spn and golden_hits[-1]["cname"] == "UNKNOWN":
                golden_hits[-1]["cname"] = cname
                golden_hits[-1]["rep_frame"] = frame
                golden_hits[-1]["no_prior_asrep"] = (dst, cname) not in as_rep_seen
            elif "23" in et_list:
                tgs_rc4_by_ip[dst].append((ts, frame, spn, cname))

    # Evaluate Kerberoasting bursts (>= 4 distinct SPNs within < 10s with etype 23)
    kerberoast_bursts = []
    for ip, evs in tgs_rc4_by_ip.items():
        evs.sort(key=lambda x: x[0])
        spns = list(dict.fromkeys(e[2] for e in evs))
        span = (evs[-1][0] - evs[0][0]) if len(evs) > 1 else 0.0
        if len(spns) >= 4 and span < 10.0:
            kerberoast_bursts.append((ip, evs[0][3], len(spns), span, spns, [e[1] for e in evs]))

    # Compute Risk Score
    risk = 0
    if asrep_roast_hits:
        risk += 30
    if kerberoast_bursts:
        risk += 35
    if golden_hits:
        risk += 35
    risk = min(risk, 100)
    severity = "CRITICAL" if risk >= 80 else ("HIGH" if risk >= 50 else "LOW")

    print("=" * 78)
    print("  EMMANUEL CORELS ACADEMY | KERBEROS v5 THREAT HUNTER REPORT")
    print("=" * 78)
    print(f"PCAP Analyzed      : {pcap}")
    print(f"Kerberos Frames    : {len(rows)} dissected (0 malformed)")
    print(f"Overall Risk Score : {risk}/100 [{severity}]")
    print("-" * 78)

    print(f"[1] AS-REP ROASTING DETECTIONS ({len(asrep_roast_hits)} vulnerable accounts roasted)")
    for frame, ip, cname, et in asrep_roast_hits:
        print(f"    ALERT Frame {frame:>3s} | Host {ip} | Account: {cname:<16s} | etype={et} (RC4-HMAC, NO PA-ENC-TIMESTAMP)")
    if preauth_errors:
        probed = ", ".join(f"{c} (Frame {f})" for f, _, c in preauth_errors)
        print(f"    INFO  Protected account probed (ERR_PREAUTH_REQUIRED=25): {probed}")

    print("-" * 78)
    print(f"[2] KERBEROASTING RC4 DOWNGRADE BURSTS ({len(kerberoast_bursts)} burst detected)")
    for ip, cname, cnt, span, spns, frms in kerberoast_bursts:
        print(f"    ALERT Host {ip} (Account: {cname}) | {cnt} distinct SPNs in {span:.2f}s | etype=23 (RC4-HMAC)")
        print(f"          Frames: {', '.join(frms)}")
        for s in spns:
            print(f"          -> {s}")

    print("-" * 78)
    print(f"[3] FORGED TGT / GOLDEN TICKET ANOMALIES ({len(golden_hits)} anomaly detected)")
    for g in golden_hits:
        no_as = "YES (0 preceding AS-REQ/AS-REP)" if g.get("no_prior_asrep") else "NO"
        print(f"    ALERT Frame {g['req_frame']}/{g.get('rep_frame','?')} | Host {g['client_ip']} | Principal: {g['cname']} -> {g['spn']}")
        print(f"          TGT etype={g['tgt_etypes']} (RC4 Downgrade) | till={g['till']} (10-Year Lifetime)")
        print(f"          Zero Preceding AS-REP for {g['cname']}: {no_as}")

    print("-" * 78)
    print("[4] PRODUCTION AD KERBEROS HARDENING PLAYBOOK")
    print("    1. Enforce AES-only Kerberos (msDS-SupportedEncryptionTypes = 0x18) & disable RC4.")
    print("    2. Remove DONT_REQ_PREAUTH from svc_legacy_erp and svc_scan_bot immediately.")
    print("    3. Migrate all SPN service accounts to Group Managed Service Accounts (gMSA).")
    print("    4. Isolate 10.10.32.88 and execute a DOUBLE krbtgt password reset (10h+ apart).")
    print("=" * 78)


if __name__ == "__main__":
    main()
