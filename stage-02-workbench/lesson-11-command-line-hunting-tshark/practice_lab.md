# Lesson 11 Practice Lab — Command-Line IOC Hunting with tshark
**Instructor:** Emmanuel Corels | Emmanuel Corels Academy

## Scenario
An enterprise workstation on subnet `10.30.12.0/24` is suspected of C2 beaconing. Using only `capinfos`, `tshark`, and standard Unix CLI utilities on `lesson11_tshark_ioc_hunt.pcap` and `ioc_watchlist.txt`, answer the six SOC triage questions below.

## Tasks
1. **Metadata Triage:** How many total packets and what capture duration are in `lesson11_tshark_ioc_hunt.pcap`?
2. **DNS Beaconing:** Which internal IP generated the most DNS queries, how many times did it query `beacon-sync.evil-telemetry.example`, and how many staged subdomains under `evil-telemetry.example` did it resolve?
3. **HTTP Forensics:** Export all HTTP requests to `http_hunt.csv`. Which non-standard port, anomalous User-Agent, and two URIs were used by the compromised host?
4. **Encrypted HTTPS Triage:** Without decrypting TLS, identify the suspicious SNI hostname, destination IP, and ClientHello count.
5. **Hidden Fallback Port:** Use a TCP SYN-only filter (`tcp.flags.syn == 1 && tcp.flags.ack == 0`) to discover which fallback C2 port the compromised host tried 6 times without receiving an application response.
6. **Automated IOC Sweep:** Run the multi-field sweep against `ioc_watchlist.txt`. How many total indicator matches are returned, and which two watchlist entries produced zero hits?

## Verified Answer Key
1. **215 packets**, **21 kB** (`22K` via `ls -lh`), **27.825006 seconds** (~27.8 s).
2. **`10.30.12.44`** — **18** queries to `beacon-sync.evil-telemetry.example` plus **2** queries each to **4** staged subdomains (`s1-a9f2`, `s2-b4e1`, `s3-c7d0`, `s4-d2a8`).
3. Port **8080** to `198.51.100.88`, User-Agent **`PowerShell-Dropper/1.4`**, URIs **`/gate/stage2.bin`** (2×) and **`/gate/checkin`** (3×) — 5 malicious requests out of 9 total HTTP requests.
4. SNI **`c2-vault.shadow-ops.example`**, destination IP **`203.0.113.66`** (port 443), **9** ClientHello beacons.
5. Port **4444** on `198.51.100.88` (**6** unanswered SYN attempts).
6. **32 total matches** (18 DNS, 9 TLS SNI, 5 HTTP), all from `10.30.12.44`. Zero hits for `198.51.100.201` and `dropper-cdn.bad-actor.example`.
