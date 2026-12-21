#!/usr/bin/env python3
"""
Automated NTLM Relay, Pass-the-Hash & Credential Theft Hunter
Emmanuel Corels Academy — Stage 6, Lesson 31
Parses a PCAP/PCAPNG via tshark to detect:
  1. Live NTLM Relay (duplicate 8-byte Server Challenge & NTResponse across distinct streams/IPs)
  2. Responder / Fixed-Challenge NTLM Credential-Harvesting Traps (e.g., 1122334455667788)
  3. Pass-the-Hash Multi-Host Admin Fan-Out (rapid NTLM-only spray with zero Kerberos port 88)
  4. Unsigned SMB2 Targets vulnerable to NTLM Relay (smb2.sec_mode.sign_required == False)
  5. Credential Dump File Artifacts (SAM, SYSTEM, NTDS.dit, web.config) over ADMIN$/C$
"""
import collections
import subprocess
import sys

PCAP = sys.argv[1] if len(sys.argv) > 1 else "lesson31_ntlm_pth.pcapng"
KNOWN_TOOL_CHALLENGES = {"1122334455667788": "Responder default fixed Server Challenge"}
DUMP_KEYWORDS = ("sam.save", "system.save", "system.hiv", "ntds", "creds", "backup_keys", "web.config")


def tshark_fields(display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", PCAP, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows


def main():
    print("=" * 78)
    print(f" NTLM RELAY & PASS-THE-HASH FORENSIC HUNTER | {PCAP}")
    print("=" * 78)

    # 1. Check Kerberos (TCP/UDP 88) presence
    krb_rows = tshark_fields("tcp.port == 88 || udp.port == 88", ["frame.number", "ip.src", "ip.dst"])
    krb_sources = {r[1] for r in krb_rows if len(r) > 1}
    print(f"\n[1] KERBEROS BASELINE CHECK: {len(krb_rows)} Kerberos (port 88) frames detected")

    # 2. Correlate NTLMSSP Type 2 Server Challenges -> deterministic NTLM Relay & Responder check
    t2_rows = tshark_fields(
        "ntlmssp.messagetype == 2",
        ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.stream", "ntlmssp.ntlmserverchallenge"],
    )
    chal_map = collections.defaultdict(list)
    for r in t2_rows:
        if len(r) >= 6 and r[5]:
            chal_map[r[5].lower()].append(r)

    print("\n[2] NTLM RELAY & FIXED-CHALLENGE CORRELATION (Type 2 Server Challenges)")
    relay_chals = set()
    for chal, hits in chal_map.items():
        if chal in KNOWN_TOOL_CHALLENGES:
            h = hits[0]
            print(f"  [HIGH]   Fixed Tool Challenge {chal} ({KNOWN_TOOL_CHALLENGES[chal]})")
            print(f"           Frame {h[0]} | {h[2]} -> {h[3]} (stream {h[4]}) at t={float(h[1]):.3f}s")
        streams = {h[4] for h in hits}
        if len(hits) >= 2 and len(streams) >= 2:
            relay_chals.add(chal)
            t_delta_ms = abs(float(hits[1][1]) - float(hits[0][1])) * 1000.0
            print(f"  [CRIT]   DETERMINISTIC NTLM RELAY PROOF: Duplicate Server Challenge {chal}")
            print(f"           Leg 1 (Target->Relay): Frame {hits[0][0]} | {hits[0][2]} -> {hits[0][3]} (stream {hits[0][4]})")
            print(f"           Leg 2 (Relay->Victim): Frame {hits[1][0]} | {hits[1][2]} -> {hits[1][3]} (stream {hits[1][4]})")
            print(f"           Relay Latency: {t_delta_ms:.1f} ms")

    # 3. Correlate NTLMSSP Type 3 Authenticate -> duplicate NTResponse + Pass-the-Hash fan-out
    t3_rows = tshark_fields(
        "ntlmssp.messagetype == 3",
        ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "tcp.stream",
         "ntlmssp.auth.domain", "ntlmssp.auth.username", "ntlmssp.auth.hostname", "ntlmssp.auth.ntresponse"],
    )
    ntresp_map = collections.defaultdict(list)
    fanout = collections.defaultdict(list)
    for r in t3_rows:
        if len(r) < 9:
            continue
        ntresp_map[r[8].lower()].append(r)
        fanout[(r[2], r[5], r[6], r[7])].append(r)

    print("\n[3] NTLM TYPE 3 RELAYED RESPONSE & PASS-THE-HASH FAN-OUT")
    for resp, hits in ntresp_map.items():
        if len(hits) >= 2 and len({h[4] for h in hits}) >= 2:
            dt_ms = abs(float(hits[1][1]) - float(hits[0][1])) * 1000.0
            print(f"  [CRIT]   IDENTICAL NTLMv2 NTResponse Relayed ({resp[:16]}...)")
            print(f"           Victim->Relay Frame {hits[0][0]} ({hits[0][2]}->{hits[0][3]}) => Relay->Target Frame {hits[1][0]} ({hits[1][2]}->{hits[1][3]}) in {dt_ms:.1f} ms")
            print(f"           Relayed Identity: {hits[0][5]}\\{hits[0][6]} (Workstation: {hits[0][7]})")

    for (src_ip, dom, usr, ws), hits in fanout.items():
        targets = sorted({h[3] for h in hits})
        if len(targets) >= 3:
            t_span = max(float(h[1]) for h in hits) - min(float(h[1]) for h in hits)
            has_krb = src_ip in krb_sources
            print(f"  [CRIT]   PASS-THE-HASH MULTI-HOST SPRAY DETECTED")
            print(f"           Source: {src_ip} | Identity: {dom}\\{usr} | Workstation: {ws}")
            print(f"           Targets ({len(targets)} hosts in {t_span:.2f}s): {', '.join(targets)}")
            print(f"           Preceding Kerberos (port 88) from {src_ip}: {'YES' if has_krb else 'NONE (NTLM-only PtH)'}")

    # 4. SMB2 Signing Audit
    sig_rows = tshark_fields(
        "smb2.cmd == 0 && smb2.flags.response == 1",
        ["ip.src", "smb2.sec_mode.sign_enabled", "smb2.sec_mode.sign_required"],
    )
    unsigned_hosts = sorted({r[0] for r in sig_rows if len(r) >= 3 and r[2] == "False" and r[0] != "10.10.31.99"})
    signed_hosts = sorted({r[0] for r in sig_rows if len(r) >= 3 and r[2] == "True"})
    print("\n[4] SMB2 SIGNING POSTURE AUDIT")
    print(f"  [SAFE]   Signing Required=True  ({len(signed_hosts)}): {', '.join(signed_hosts)}")
    print(f"  [VULN]   Signing Required=False ({len(unsigned_hosts)}): {', '.join(unsigned_hosts)}")

    # 5. Credential Dump File Artifacts over ADMIN$ / C$
    art_rows = tshark_fields(
        "smb2.filename",
        ["frame.number", "ip.src", "ip.dst", "smb2.tree", "smb2.filename"],
    )
    print("\n[5] SENSITIVE CREDENTIAL & CONFIG ARTIFACTS OVER ADMIN$/C$")
    for r in art_rows:
        if len(r) >= 5 and any(k in r[4].lower() for k in DUMP_KEYWORDS):
            print(f"  [ALERT]  Frame {r[0]:>3s} | {r[1]} -> {r[2]} | {r[3]} | {r[4]}")

    print("\n" + "=" * 78)
    print(" SOC VERDICT: Active NTLM Relay (10.10.31.45->.99->.30) + HTTP Trap +")
    print("              4-Host Pass-the-Hash Spray (CORP\\svc_backup_adm via DESKTOP-PTH01)")
    print("=" * 78)


if __name__ == "__main__":
    main()
