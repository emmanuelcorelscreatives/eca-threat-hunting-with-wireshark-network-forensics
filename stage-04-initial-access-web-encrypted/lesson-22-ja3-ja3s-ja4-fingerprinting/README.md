# Lesson 22: JA3, JA3S & JA4 Fingerprinting — Profiling Malware Clients & Rogue TLS Servers

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery (Stage 4 Finale)  
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy  

## Lab Files Included
- `lesson22_ja3_ja4_lab.pcapng` — Authentic 42-packet (13,128 bytes) local loopback capture containing 3 distinct TLS client/server stacks:
  - **Stream 0 (Port 9541):** Modern `curl` TLS 1.3 client (`portal.ecacademy-lab.test`, ALPN `h2,http/1.1`, 30 ciphers / 13 extensions)
  - **Stream 1 (Port 9542):** Python TLS 1.2 loader (`cdn-update-sync.test`, no ALPN, 3 ciphers / 8 extensions) talking to a rogue TLS 1.2 C2 listener
  - **Stream 2 (Port 9543):** Barebones direct-to-IP `openssl s_client` TLS 1.2 implant (NO SNI, no ALPN, 1 cipher / 5 extensions) talking to a rogue TLS 1.2 C2 listener
- `compute_tls_fingerprints.py` — Clean Python script that strips GREASE values, computes JA3, JA3S, and JA4 from scratch via `tshark`, verifies a 100% exact match against Wireshark 4.4.19 built-in dissectors, and demonstrates browser extension permutation resilience.
- `commands.sh` — All Lab 1, Lab 2, and Lab 3 commands ready to run.
- `ground_truth_outputs.txt` — Verified literal outputs captured from `lesson22_ja3_ja4_lab.pcapng`.

## Verified Fingerprints Summary
| Stream | Port | SNI | Client JA3 | Server JA3S | Client JA4 |
|---|---|---|---|---|---|
| 0 | 9541 | `portal.ecacademy-lab.test` | `32e4b8812cda0c0d50783b438492a769` | `15af977ce25de452b96affa2addb1036` | `t13d3013h2_1d37bd780c83_8537cf56674e` |
| 1 | 9542 | `cdn-update-sync.test` | `6989ca75c775bc4c86acd164e3f84fc2` | `1af33e1657631357c73119488045302c` | `t12d030800_13bac7b83268_36cef8aed422` |
| 2 | 9543 | *(NO SNI)* | `fdb88bf43e051252c39d49d30b2d003a` | `110000ad915ab9299cb0e19279cb104c` | `t12i010500_dc2b145ead28_4c236d1dfa27` |
