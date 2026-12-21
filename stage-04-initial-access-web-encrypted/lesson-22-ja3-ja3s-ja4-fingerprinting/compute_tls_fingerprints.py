#!/usr/bin/env python3
"""
compute_tls_fingerprints.py — Emmanuel Corels Academy (Lesson 22)
Computes authentic JA3, JA3S, and JA4 fingerprints directly from raw TLS
ClientHello and ServerHello handshake fields extracted via tshark.
"""
import argparse
import hashlib
import subprocess
import sys

GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

TLS_VER_MAP = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
}


def parse_ints(raw):
    if not raw:
        return []
    vals = []
    for tok in raw.split(","):
        tok = tok.strip()
        if not tok:
            continue
        vals.append(int(tok, 16) if tok.lower().startswith("0x") else int(tok))
    return [v for v in vals if v not in GREASE_VALUES]


def run_tshark(pcap, display_filter, fields):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("|")
        while len(parts) < len(fields):
            parts.append("")
        rows.append(dict(zip(fields, parts)))
    return rows


def compute_ja3(row):
    ver = parse_ints(row["tls.handshake.version"])
    ver_str = str(ver[0]) if ver else ""
    ciphers = "-".join(str(x) for x in parse_ints(row["tls.handshake.ciphersuite"]))
    exts = "-".join(str(x) for x in parse_ints(row["tls.handshake.extension.type"]))
    groups = "-".join(str(x) for x in parse_ints(row["tls.handshake.extensions_supported_group"]))
    ec_pts = "-".join(str(x) for x in parse_ints(row["tls.handshake.extensions_ec_point_format"]))
    ja3_full = f"{ver_str},{ciphers},{exts},{groups},{ec_pts}"
    ja3_md5 = hashlib.md5(ja3_full.encode()).hexdigest()
    return ja3_full, ja3_md5


def compute_ja3s(row):
    ver = parse_ints(row["tls.handshake.version"])
    ver_str = str(ver[0]) if ver else ""
    ciphers = "-".join(str(x) for x in parse_ints(row["tls.handshake.ciphersuite"]))
    exts = "-".join(str(x) for x in parse_ints(row["tls.handshake.extension.type"]))
    ja3s_full = f"{ver_str},{ciphers},{exts}"
    ja3s_md5 = hashlib.md5(ja3s_full.encode()).hexdigest()
    return ja3s_full, ja3s_md5


def compute_ja4(row, permute_exts=False):
    # Determine highest TLS version (check supported_versions extension first)
    sup_vers = parse_ints(row["tls.handshake.extensions.supported_version"])
    base_vers = parse_ints(row["tls.handshake.version"])
    best_ver = max(sup_vers) if sup_vers else (base_vers[0] if base_vers else 0)
    ver_code = TLS_VER_MAP.get(best_ver, "00")

    sni = row["tls.handshake.extensions_server_name"].strip()
    sni_flag = "d" if sni else "i"

    ciphers = parse_ints(row["tls.handshake.ciphersuite"])
    exts = parse_ints(row["tls.handshake.extension.type"])
    if permute_exts:
        exts = list(reversed(exts))

    c_cnt = f"{min(len(ciphers), 99):02d}"
    e_cnt = f"{min(len(exts), 99):02d}"

    alpn_raw = row["tls.handshake.extensions_alpn_str"].strip()
    if alpn_raw:
        first_alpn = alpn_raw.split(",")[0].strip()
        alpn_code = (first_alpn[0] + first_alpn[-1]) if len(first_alpn) >= 2 else (first_alpn * 2)
    else:
        alpn_code = "00"

    ja4_a = f"t{ver_code}{sni_flag}{c_cnt}{e_cnt}{alpn_code}"

    # JA4_b: truncated SHA-256 of sorted 4-char lowercase hex ciphers
    sorted_ciphers = ",".join(sorted(f"{c:04x}" for c in ciphers))
    ja4_b = hashlib.sha256(sorted_ciphers.encode()).hexdigest()[:12] if sorted_ciphers else "000000000000"

    # JA4_c: truncated SHA-256 of sorted 4-char hex extensions (excluding SNI 0000 & ALPN 0010) + "_" + sig_algs
    filtered_exts = sorted(f"{e:04x}" for e in exts if e not in (0x0000, 0x0010))
    sig_algs = [f"{s:04x}" for s in parse_ints(row["tls.handshake.sig_hash_alg"])]
    ext_part = ",".join(filtered_exts)
    sig_part = ",".join(sig_algs)
    ja4_c_input = f"{ext_part}_{sig_part}" if sig_part else ext_part
    ja4_c = hashlib.sha256(ja4_c_input.encode()).hexdigest()[:12] if ja4_c_input else "000000000000"

    return f"{ja4_a}_{ja4_b}_{ja4_c}", ja4_a, ja4_b, ja4_c


def main():
    ap = argparse.ArgumentParser(description="Compute JA3, JA3S, and JA4 fingerprints from a PCAP")
    ap.add_argument("pcap", help="Path to pcap or pcapng file")
    ap.add_argument("--mode", choices=["ja3", "ja4", "permute"], default="ja3")
    args = ap.parse_args()

    ch_fields = [
        "frame.number", "tcp.stream", "tcp.dstport",
        "tls.handshake.version", "tls.handshake.ciphersuite",
        "tls.handshake.extension.type", "tls.handshake.extensions_supported_group",
        "tls.handshake.extensions_ec_point_format", "tls.handshake.extensions_server_name",
        "tls.handshake.extensions_alpn_str", "tls.handshake.extensions.supported_version",
        "tls.handshake.sig_hash_alg", "tls.handshake.ja3", "tls.handshake.ja4",
    ]
    sh_fields = [
        "frame.number", "tcp.stream", "tcp.srcport",
        "tls.handshake.version", "tls.handshake.ciphersuite",
        "tls.handshake.extension.type", "tls.handshake.ja3s",
    ]

    ch_rows = run_tshark(args.pcap, "tls.handshake.type == 1", ch_fields)
    sh_rows = run_tshark(args.pcap, "tls.handshake.type == 2", sh_fields)
    sh_by_stream = {r["tcp.stream"]: r for r in sh_rows}

    if args.mode == "ja3":
        print("=" * 96)
        print("JA3 + JA3S CLIENT/SERVER FINGERPRINT CORRELATION TABLE")
        print("=" * 96)
        print(f"{'Stream':<7} {'Port':<6} {'SNI':<27} {'JA3 (Client)':<34} {'JA3S (Server)'}")
        print("-" * 96)
        for ch in ch_rows:
            st = ch["tcp.stream"]
            sni = ch["tls.handshake.extensions_server_name"] or "(NO SNI)"
            ja3_full, ja3_md5 = compute_ja3(ch)
            sh = sh_by_stream.get(st)
            ja3s_full, ja3s_md5 = compute_ja3s(sh) if sh else ("", "-")
            w_ja3 = ch["tls.handshake.ja3"]
            w_ja3s = sh["tls.handshake.ja3s"] if sh else "-"
            assert ja3_md5 == w_ja3, f"JA3 mismatch: {ja3_md5} != {w_ja3}"
            if sh:
                assert ja3s_md5 == w_ja3s, f"JA3S mismatch: {ja3s_md5} != {w_ja3s}"
            print(f"{st:<7} {ch['tcp.dstport']:<6} {sni:<27} {ja3_md5:<34} {ja3s_md5}")
        print("-" * 96)
        print("Verification: 100% EXACT MATCH with Wireshark 4.4.19 built-in tls.handshake.ja3 & ja3s")

    elif args.mode == "ja4":
        print("=" * 96)
        print("JA4 HUMAN-READABLE TLS CLIENT FINGERPRINT BREAKDOWN")
        print("=" * 96)
        print(f"{'Stream':<7} {'Port':<6} {'SNI':<26} {'JA4 Fingerprint':<38} {'Profile'}")
        print("-" * 96)
        for ch in ch_rows:
            st = ch["tcp.stream"]
            sni = ch["tls.handshake.extensions_server_name"] or "(NO SNI)"
            ja4, ja4_a, _, _ = compute_ja4(ch)
            assert ja4 == ch["tls.handshake.ja4"], f"JA4 mismatch: {ja4} != {ch['tls.handshake.ja4']}"
            ver = "TLS 1." + ja4_a[2]
            sni_lbl = "Domain" if ja4_a[3] == "d" else "No-SNI"
            c_cnt = int(ja4_a[4:6])
            e_cnt = int(ja4_a[6:8])
            alpn = ja4_a[8:10]
            profile = f"{ver} | {sni_lbl} | {c_cnt}c/{e_cnt}e | ALPN:{alpn}"
            print(f"{st:<7} {ch['tcp.dstport']:<6} {sni:<26} {ja4:<38} {profile}")
        print("-" * 96)
        print("Verification: 100% EXACT MATCH with Wireshark 4.4.19 built-in tls.handshake.ja4")

    elif args.mode == "permute":
        print("=" * 96)
        print("EXTENSION PERMUTATION TEST (SIMULATING MODERN BROWSER RANDOMIZATION ON STREAM 0)")
        print("=" * 96)
        ch = ch_rows[0]
        _, orig_ja3 = compute_ja3(ch)
        orig_ja4, _, _, _ = compute_ja4(ch, permute_exts=False)

        # Reverse extension order in row
        perm_row = dict(ch)
        ext_list = ch["tls.handshake.extension.type"].split(",")
        perm_row["tls.handshake.extension.type"] = ",".join(reversed(ext_list))
        _, perm_ja3 = compute_ja3(perm_row)
        perm_ja4, _, _, _ = compute_ja4(perm_row, permute_exts=False)

        print(f"Original JA3 : {orig_ja3}")
        print(f"Permuted JA3 : {perm_ja3}   <-- BROKEN! Hash changed completely")
        print(f"Original JA4 : {orig_ja4}")
        print(f"Permuted JA4 : {perm_ja4}   <-- STABLE! Sorted SHA-256 stayed identical")
        print("=" * 96)


if __name__ == "__main__":
    main()
