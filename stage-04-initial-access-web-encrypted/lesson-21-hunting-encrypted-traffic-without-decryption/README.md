# Lesson 21: Hunting Inside Encrypted Traffic Without Decryption — TLS Handshakes, SNI & Certificate Anomalies

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery — Emmanuel Corels Academy  
**Stage:** Stage 4 · Initial Access, Web Attacks & Encrypted Traffic Forensics  
**Instructor:** Emmanuel Corels

## Lab Overview
This lab demonstrates how SOC analysts detect malicious encrypted traffic **without decryption keys** using a real local 65-packet capture (`lesson21_tls_metadata_hunt.pcapng`) spanning 4 TLS streams on ports `9441`–`9444`:

| Stream | Port | TLS Version | ClientHello SNI | Server Certificate | Verdict |
|---|---|---|---|---|---|
| 0 | 9441 | TLS 1.2 (`0x0303`) | `portal.ecacademy-lab.test` | CA-signed (`ECAcademy Enterprise Root CA`), SAN matches, 365-day validity | Legitimate Enterprise |
| 1 | 9442 | TLS 1.2 (`0x0303`) | `cdn-telemetry-sync.test` | Self-signed (`Issuer == Subject`: `localhost.localdomain` / `Default Company Ltd`), no SAN, 3-day validity | Rogue C2 (SNI Mismatch + Burner Cert) |
| 2 | 9443 | TLS 1.2 (`0x0303`) | *(Missing / Blank)* | Self-signed (`Issuer == Subject`: `xj94k2-node.invalid` / `SnakeOil`), no SAN, 1-day validity | Direct-to-IP C2 Beacon |
| 3 | 9444 | TLS 1.3 (`0x0304`) | `updates.ecacademy-lab.test` | Encrypted by TLS 1.3 (`0x1302`) — SNI still visible in plaintext! | Modern TLS 1.3 Visibility Boundary |

## Files Included
- `lesson21_tls_metadata_hunt.pcapng` — Real local 4-stream TLS 1.2 + TLS 1.3 capture (no decryption keys)
- `commands.sh` — Exact `capinfos` and `tshark` commands demonstrated in Labs 1, 2, and 3
- `ground_truth_outputs.txt` — Verified stdout for every command in the lesson
- `generate_lab_tls_metadata.py` — Reproducible synthetic lab generator (OpenSSL + Python `ssl` + `tcpdump`)
