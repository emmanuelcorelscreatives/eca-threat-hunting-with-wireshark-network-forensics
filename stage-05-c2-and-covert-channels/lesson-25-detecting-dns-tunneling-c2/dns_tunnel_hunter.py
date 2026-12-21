#!/usr/bin/env python3
"""DNS Tunneling & DNS C2 Threat Hunter — scores domains by volume, unique subdomains, length, Shannon entropy, and TXT payloads."""
import collections
import math
import subprocess
import sys

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def root_and_sub(fqdn: str):
    parts = fqdn.strip().rstrip(".").lower().split(".")
    if len(parts) <= 2:
        return ".".join(parts), ""
    return ".".join(parts[-2:]), ".".join(parts[:-2])

def analyze(pcap: str):
    cmd = [
        "tshark", "-r", pcap, "-Y", "dns",
        "-T", "fields",
        "-e", "dns.flags.response",
        "-e", "ip.src",
        "-e", "dns.qry.name",
        "-e", "dns.qry.type",
        "-e", "dns.flags.rcode",
        "-e", "dns.txt",
    ]
    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True)
    stats = collections.defaultdict(lambda: {
        "queries": 0, "subs": set(), "sub_lens": [], "entropies": [],
        "txt_resps": 0, "max_txt": 0, "nxdomains": 0, "hosts": set()
    })
    for line in out.splitlines():
        cols = line.split("\t")
        if len(cols) < 6:
            continue
        is_resp, ip_src, qname, qtype, rcode, txt = cols
        if not qname:
            continue
        root, sub = root_and_sub(qname)
        st = stats[root]
        if is_resp.lower() in ("0", "false"):
            st["queries"] += 1
            st["hosts"].add(ip_src)
            if sub:
                st["subs"].add(sub)
                st["sub_lens"].append(len(sub))
                st["entropies"].append(shannon_entropy(sub))
        else:
            if rcode == "3":
                st["nxdomains"] += 1
            if txt:
                st["txt_resps"] += 1
                st["max_txt"] = max(st["max_txt"], len(txt))

    hdr = f"{'ROOT DOMAIN':24s} {'QRY':>4s} {'UNIQ':>5s} {'AVG_LEN':>7s} {'AVG_ENT':>7s} {'TXT':>4s} {'MAX_TXT':>7s} {'NXD':>4s}  VERDICT"
    print(hdr)
    print("-" * len(hdr))
    rows = sorted(stats.items(), key=lambda kv: (-kv[1]["queries"], kv[0]))
    for dom, st in rows:
        q = st["queries"]
        u = len(st["subs"])
        avg_len = (sum(st["sub_lens"]) / len(st["sub_lens"])) if st["sub_lens"] else 0.0
        avg_ent = (sum(st["entropies"]) / len(st["entropies"])) if st["entropies"] else 0.0
        score = 0
        if u >= 15 and (u / max(q, 1)) >= 0.70:
            score += 2
        if avg_len >= 25.0:
            score += 2
        if avg_ent >= 3.20:
            score += 2
        if st["txt_resps"] >= 10 and st["max_txt"] >= 100:
            score += 2
        verdict = f"ALERT: DNS_C2 (score={score}/8)" if score >= 6 else "CLEAN"
        print(f"{dom:24s} {q:4d} {u:5d} {avg_len:7.1f} {avg_ent:7.2f} {st['txt_resps']:4d} {st['max_txt']:7d} {st['nxdomains']:4d}  {verdict}")

if __name__ == "__main__":
    pcap = sys.argv[1] if len(sys.argv) > 1 else "lesson25_dns_tunneling_c2.pcapng"
    analyze(pcap)
