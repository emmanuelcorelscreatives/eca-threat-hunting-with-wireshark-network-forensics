#!/usr/bin/env python3
"""
http_c2_hunter.py - Detect Malleable HTTP C2 Profiles, Cookie Entropy Spikes,
Missing Browser Headers, and MIME-Type vs Payload Mismatches in PCAPNG files.
Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
"""
import collections
import math
import re
import subprocess
import sys


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def hex_to_text(hex_str: str) -> str:
    if not hex_str:
        return ""
    try:
        return bytes.fromhex(hex_str.replace(":", "")).decode("latin1")
    except ValueError:
        return hex_str


def run_tshark(pcap: str, display_filter: str, fields: list[str]) -> list[list[str]]:
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("\t"))
    return rows


def analyze(pcap: str) -> None:
    req_rows = run_tshark(
        pcap,
        "http.request",
        [
            "tcp.stream", "ip.dst", "http.host", "http.request.method",
            "http.request.uri", "http.user_agent", "http.accept_language",
            "http.referer", "http.cookie", "http.content_type",
            "http.content_length_header", "http.file_data",
        ],
    )
    resp_rows = run_tshark(
        pcap,
        "http.response",
        [
            "tcp.stream", "http.response.code", "http.content_type",
            "http.content_length_header", "http.file_data",
        ],
    )
    resp_by_stream = {}
    for r in resp_rows:
        r += [""] * (5 - len(r))
        resp_by_stream[r[0]] = {
            "code": r[1],
            "ctype": r[2],
            "clen": int(r[3]) if r[3].isdigit() else 0,
            "body": hex_to_text(r[4]),
        }

    hosts = collections.defaultdict(lambda: {
        "host": "", "reqs": 0, "missing_lang": 0, "missing_ref": 0,
        "cookie_lens": [], "cookie_ents": [], "mime_mismatches": 0,
        "legacy_ua": 0,
    })

    b64_re = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

    for r in req_rows:
        r += [""] * (12 - len(r))
        (stream, dst, host, method, uri, ua, lang, ref, cookie,
         req_ctype, req_clen, req_body_hex) = r
        req_body = hex_to_text(req_body_hex)
        h = hosts[dst]
        h["host"] = host or h["host"]
        h["reqs"] += 1
        if not lang:
            h["missing_lang"] += 1
        if not ref:
            h["missing_ref"] += 1
        if any(tag in ua for tag in ("MSIE 9.0", "MSIE 8.0", "MSIE 7.0")):
            h["legacy_ua"] += 1
        if cookie:
            val = cookie.split("=", 1)[1] if "=" in cookie else cookie
            h["cookie_lens"].append(len(val))
            h["cookie_ents"].append(shannon_entropy(val))

        # Check POST fake-image exfil (image/gif carrying GIF89a + pure Base64 text)
        if method == "POST" and "image/gif" in req_ctype.lower():
            if req_body.startswith("GIF89a") and b64_re.match(req_body[6:]):
                h["mime_mismatches"] += 1

        # Check GET fake-JavaScript response (0-byte empty or pure Base64 blob)
        resp = resp_by_stream.get(stream)
        if resp and "javascript" in resp["ctype"].lower():
            body = resp["body"].strip()
            if resp["clen"] == 0 or (len(body) >= 16 and b64_re.match(body)):
                h["mime_mismatches"] += 1

    print("=" * 100)
    print(f"HTTP MALLEABLE C2 HUNT REPORT :: {pcap}")
    print("=" * 100)
    hdr = f"{'DST_IP':<15} {'HOST':<31} {'REQS':>4} {'NO_LANG':>7} {'MAX_CK':>6} {'MAX_ENT':>7} {'MIME_BAD':>8}  VERDICT"
    print(hdr)
    print("-" * 100)
    for dst, h in sorted(hosts.items()):
        max_len = max(h["cookie_lens"]) if h["cookie_lens"] else 0
        max_ent = max(h["cookie_ents"]) if h["cookie_ents"] else 0.0
        score = 0
        if h["missing_lang"] == h["reqs"] and h["reqs"] >= 3:
            score += 2
        if h["missing_ref"] == h["reqs"] and h["reqs"] >= 3:
            score += 1
        if max_len >= 80 and max_ent >= 4.8:
            score += 3
        if h["mime_mismatches"] >= 2:
            score += 3
        if h["legacy_ua"] >= 3:
            score += 1

        if score >= 6:
            verdict = "CRITICAL (MALLEABLE HTTP C2)"
        elif score >= 3:
            verdict = "SUSPICIOUS (INVESTIGATE)"
        else:
            verdict = "BENIGN (NORMAL BROWSING)"

        print(
            f"{dst:<15} {h['host']:<31} {h['reqs']:>4} {h['missing_lang']:>7} "
            f"{max_len:>6} {max_ent:>7.2f} {h['mime_mismatches']:>8}  {verdict}"
        )
    print("=" * 100)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 http_c2_hunter.py <capture.pcapng>")
        sys.exit(1)
    analyze(sys.argv[1])
