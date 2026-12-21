# Stage 5 · Lesson 25 — Detecting DNS Tunneling & DNS C2

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab Overview
This lab pack reproduces the exact synthetic DNS Tunneling and DNS Command-and-Control (C2) investigation demonstrated in Stage 5, Lesson 25.

- **Capture File:** `lesson25_dns_tunneling_c2.pcapng` (128 packets, 22 kB, 123.51 seconds)
- **Internal DNS Resolver:** `10.10.25.10` (UDP/53)
- **Compromised Endpoint:** `10.10.25.44` (`FIN-WKS-09`)
- **Rogue Authoritative C2 Domain:** `sync-telemetry-cdn.xyz` (36 queries, 36 unique subdomains, avg length 34.9 chars, avg Shannon entropy 3.41 bits/char, 32 TXT responses up to 136 chars, 2 NXDOMAIN probes -> `ALERT: DNS_C2 (score=8/8)`)
- **Clean Corporate Baseline:** `emmanuelcorels.com` (including legitimate SPF/DMARC TXT records up to 53 chars), `github.com`, `google.com`, `microsoft.com`, `cloudflare.net`, `python.org`, `ubuntu.com`

## Files Included
- `lesson25_dns_tunneling_c2.pcapng` — 100% synthetic lab packet capture
- `dns_tunnel_hunter.py` — 4-signal Python DNS tunneling & C2 scorer
- `commands.sh` — exact `capinfos`, `tshark`, and Python decode commands run in Labs 1–3
- `lab_walkthrough.md` — step-by-step analyst walkthrough and expected outputs

## Quick Start
```bash
chmod +x commands.sh dns_tunnel_hunter.py
./commands.sh
```
