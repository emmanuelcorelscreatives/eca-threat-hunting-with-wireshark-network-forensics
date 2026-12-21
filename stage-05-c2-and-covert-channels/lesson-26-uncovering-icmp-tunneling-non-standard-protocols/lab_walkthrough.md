# Lab Walkthrough — Stage 5 · Lesson 26

**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)

## Lab 1: Capture Triage, ICMP Payload Profiling & Port-Protocol Mismatch
1. `capinfos -c -s -u -a -e lesson26_icmp_tunnel_abuse.pcapng` confirms **69 packets** (10 kB, 126.606s).
2. Profiling `icmp` reveals:
   - `10.10.26.15 -> 8.8.8.8`: 6 Type 8 / 6 Type 0 pairs, fixed **32B** (Windows ping baseline).
   - `10.10.26.22 -> 1.1.1.1`: 6 Type 8 / 6 Type 0 pairs, fixed **40B** `data.len` (64-bit Linux 56B ping minus 16B parsed timestamp).
   - `10.10.26.66 -> 198.51.100.77`: 12 Type 8 requests (**152–192B**) and 12 Type 0 replies (**112–144B**) — oversized and mismatched.
3. Filtering `tcp.port == 443 && http` exposes **4 cleartext HTTP/JSON packets** (frames 52, 53, 55, 56) between `10.10.26.66` and `203.0.113.88` (`POST /api/v1/heartbeat` and `GET /api/v1/task?agent=DEV-SRV-04`).

## Lab 2: Automated Pair Asymmetry & Entropy Hunting
Running `python3 icmp_tunnel_hunter.py lesson26_icmp_tunnel_abuse.pcapng` outputs:
- `10.10.26.15 -> 8.8.8.8`: 6 pairs, 32.0B avg, **0.0% asymmetry**, 4.438 entropy -> `CLEAN`
- `10.10.26.22 -> 1.1.1.1`: 6 pairs, 40.0B avg, **0.0% asymmetry**, 5.322 entropy -> `CLEAN`
- `10.10.26.66 -> 198.51.100.77`: 12 pairs, 181.0B avg req (192B max), 121.7B avg rep, **100.0% asymmetry**, 5.305 entropy -> `ALERT: ICMP_TUNNEL`

## Lab 3: Decoding Covert Payloads
- **Type 8 Exfiltration (12 chunks, 1,616 decoded bytes):** Host reconnaissance on `DEV-SRV-04` (`Ubuntu-24.04-LTS`, `svc_deploy`), `sudo` NOPASSWD, PostgreSQL `billing_prod` (`10.10.26.50:5432`), `/srv/reports/` financial files, staged 470KB archive `/tmp/.cache_sync.tar.gz`, and firewall notes confirming direct outbound ICMP Echo.
- **Type 0 C2 Tasks (12 tasks, 1,077 decoded bytes):** `TASK[01]` through `TASK[12]`, ending with `OPEN_ALT_C2_203.0.113.88:443_HTTP_AND_SSH`, linking the ICMP C2 channel directly to the HTTP-on-443 fallback channel.
