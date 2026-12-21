# Lesson 28 · Hunting Living-off-the-Land C2, Rogue SOCKS Proxies & Tor/VPN Evasion Traffic

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Instructor:** Emmanuel Corels (Emmanuel Corels Academy)  
**Stage:** Stage 5 Finale — Command & Control and Covert Channels

## Lab Overview
This practice lab captures 199 packets (61 kB, 162.56 seconds) originating from compromised internal workstation `10.10.28.40`. It contains four active evasion channels alongside one benign HTTPS baseline:

| Flow | Endpoint | Category | Key Forensic Evidence |
| :--- | :--- | :--- | :--- |
| TCP 1 | `10.10.28.40 -> 10.10.28.55:1080` | **Rogue SOCKS5 Proxy** | RFC 1928 `05 01 00` -> `CONNECT 10.10.28.90:5432` + relayed PostgreSQL `SELECT ... FROM finance.accounts` |
| TCP 3 | `10.10.28.40 -> 198.51.100.91:9001` | **Tor Relay Evasion** | Randomized self-signed X.509 CN `www.xk94m2vq.com` + 18 uniform 586-byte Tor-cell TLS records |
| UDP 0 | `10.10.28.40 -> 203.0.113.119:1194` | **Rogue OpenVPN Tunnel** | 19 OpenVPN UDP packets (`P_CONTROL_HARD_RESET_CLIENT_V2`, `SERVER_V2`, `P_ACK_V1`, 16x `P_DATA_V1`) |
| TCP 4 | `10.10.28.40 -> 203.0.113.200:443` | **LotL Cloud API C2** | SNI `api.cloudnotes-sync.example`, minimal 4-cipher TLS ClientHello, 10 rhythmic 118-byte beacons every 15.05s (sd=0.028s) |
| TCP 0 | `10.10.28.40 -> 198.51.100.10:443` | **Benign HTTPS Baseline** | SNI `docs.ecacademy.example`, 16 browser ciphers, irregular human timing (sd=9.80s) |

## Included Files
- `lesson28_lotl_socks_tor_vpn.pcapng` — Ready-to-analyze 199-packet Wireshark capture
- `generate_lesson28_pcap.py` — Reproducible Scapy + OpenSSL packet generator
- `evasion_channel_hunter.py` — Automated tshark-backed Python SOC hunter script
- `commands.sh` — Exact `capinfos`, `tshark`, and Python commands demonstrated in the lesson
- `ground_truth_outputs.txt` — Verified literal command outputs for self-checking

## Quick Start
```bash
bash commands.sh
python3 evasion_channel_hunter.py lesson28_lotl_socks_tor_vpn.pcapng
```
