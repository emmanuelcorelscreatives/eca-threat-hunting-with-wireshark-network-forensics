# Threat Hunting & Network Forensics with Wireshark — Filters, TShark Commands & Line-by-Line Analysis Guide

> **How to use this guide:** Every BPF capture filter, Wireshark display filter, `tshark` extraction pipeline, and forensics command below comes directly from the 8 stages and 44 hands-on lessons (`commands.sh`) in this repository and is **100% copy-pasteable** — never retype complex filters from video. Each stage includes a **Line-by-Line "How It Actually Works"** breakdown explaining *why* each protocol field and flag exposes attacker behavior.

**Course Repository:** https://github.com/emmanuelcorelscreatives/eca-threat-hunting-with-wireshark-network-forensics  
**Udemy Course ID:** `7389587`

---

## Stage 1 — Foundations, Safe Linux Capture, BPF vs Display Filters & TCP Anatomy (Lessons 1–6)

### Copy-Pasteable Commands & Filters
```bash
# Lesson 2: Verify least-privilege capture capabilities on Linux (never run Wireshark GUI as root!)
wireshark --version && tshark --version
which dumpcap && ls -l /usr/bin/dumpcap
getcap /usr/bin/dumpcap   # Expect: cap_net_admin,cap_net_raw=eip

# Lesson 4: BPF Capture Filter (tcpdump) vs Non-Destructive Display Filter (tshark -Y)
capinfos -c lesson04_filters_lab.pcap
tcpdump -nn -r lesson04_filters_lab.pcap 'port 8080' -c 6
tcpdump -r lesson04_filters_lab.pcap -w filtered_no_noise.pcap 'not port 22 and not arp and not icmp'
tshark -r lesson04_filters_lab.pcap -Y 'tcp.port == 8080'

# Lesson 5: TCP Anatomy — Conversations, Resets, Packet Loss & Stream Reassembly
tshark -r lesson05_tcp_anatomy_lab.pcap -q -z conv,tcp
tshark -r lesson05_tcp_anatomy_lab.pcap -Y 'tcp.flags.reset == 1'
tshark -r lesson05_tcp_anatomy_lab.pcap -Y 'tcp.analysis.retransmission || tcp.analysis.duplicate_ack'
tshark -r lesson05_tcp_anatomy_lab.pcap -q -z follow,tcp,ascii,3
```

### Line-by-Line: Why These Filter & Capture Patterns Work
| Syntax / Command | How & Why It Works |
|---|---|
| `getcap /usr/bin/dumpcap` (`cap_net_admin,cap_net_raw=eip`) | Confirms only the small `dumpcap` helper holds raw-socket POSIX capabilities, allowing your unprivileged user (in group `wireshark`) to capture packets without exposing Wireshark's huge dissector codebase as root. |
| BPF (`'not port 22 and not arp'`) vs Display (`'tcp.port == 8080'`) | BPF filters drop packets **permanently** at capture/write time using libpcap syntax; Display filters (`-Y`) hide noise **non-destructively** using Wireshark protocol fields (`proto.field == value`). |
| `-q -z follow,tcp,ascii,3` | `-q` suppresses per-packet scrolling noise while `-z follow,tcp,ascii,3` reassembles TCP Stream 3 in exact sequence-number order so you read full cleartext commands/payloads. |

---

## Stage 2 — SOC Workbench, Rapid Triage, Large PCAP Slicing & `tshark` Hunting (Lessons 7–11)

### Copy-Pasteable Commands
```bash
# Lesson 7: Install & launch the custom SOC-ThreatHunting profile
mkdir -p ~/.config/wireshark/profiles/SOC-ThreatHunting
cp SOC-ThreatHunting/* ~/.config/wireshark/profiles/SOC-ThreatHunting/
wireshark -C SOC-ThreatHunting lesson07_soc_workbench_lab.pcap &

# Lesson 9: 4-Command 3-Second Rapid Triage
tshark -r lesson09_rapid_triage_lab.pcap -q -z io,phs
tshark -r lesson09_rapid_triage_lab.pcap -q -z conv,tcp | head -n 20
tshark -r lesson09_rapid_triage_lab.pcap -q -z endpoints,ip
tshark -r lesson09_rapid_triage_lab.pcap -q -z io,stat,5

# Lesson 10: Chain-of-Custody Metadata & Time-Window Carving
capinfos -c -s -u -a -e -H sensor_east.pcap
editcap -A "2026-01-15 14:00:00" -B "2026-01-15 14:01:30" sensor_east.pcap incident_slice.pcap
mergecap -w combined.pcapng slice_a.pcap slice_b.pcap
```

### Line-by-Line: How Rapid Triage Cuts Minutes to Seconds
| Command | What It Reveals Immediately |
|---|---|
| `-z io,phs` | Protocol Hierarchy Statistics — exposes unexpected protocols (e.g., DNS taking 40% of bytes, IRC, SMB on a DMZ server) in 1 second without scrolling packets. |
| `-z conv,tcp` & `-z endpoints,ip` | Surfaces top talkers by byte count and frame count — immediately pinpointing exfiltration hosts or port scanners. |
| `-z io,stat,5` | Bins traffic into 5-second buckets so periodic C2 beacons or bursty brute-force waves jump out visually. |
| `capinfos -c -s -u -a -e -H` | Prints packet count (`-c`), size (`-s`), duration (`-u`), start/end timestamps (`-a/-e`), and cryptographic SHA-256/SHA-1 hashes (`-H`) for chain-of-custody documentation. |

---

## Stage 3 — Reconnaissance, Port Scans & Credential Brute-Force (Lessons 12–16)

### Copy-Pasteable Hunting Commands
```bash
# Lesson 13: SYN Scan Fan-Out Triage & Open Port Discovery
tshark -r lesson13_port_scans.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" \
  -T fields -e ip.src -e ip.dst | sort | uniq -c | sort -rn

# Identify ports that replied SYN-ACK (0x012) to the scanner
tshark -r lesson13_port_scans.pcap -Y "tcp.flags == 0x012 && ip.dst == 192.168.50.99" \
  -T fields -e frame.number -e ip.src -e tcp.srcport -e ip.dst

# Lesson 16: Password Spraying & Brute-Force Triage (TCP SYN stacking + FTP 530 vs 230)
tshark -r lesson16_auth_attacks.pcap -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' \
  -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn
tshark -r lesson16_auth_attacks.pcap -Y 'ftp.response.code == 530 || ftp.response.code == 230' \
  -T fields -e ip.dst -e ftp.response.code -e ftp.response.arg
```

### Line-by-Line: Why These Signatures Catch Scanners & Sprayers
| Filter Expression | Forensic Meaning |
|---|---|
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Isolates **initial connection attempts only**. Stacking `ip.src` + `ip.dst` with `sort | uniq -c | sort -rn` puts port scanners and SSH/HTTP brute-forcers at row #1. |
| `tcp.flags == 0x012` | Hex `0x012` = SYN (`0x02`) + ACK (`0x10`). Tells you *which* scanned ports actually answered open to the attacker. |
| `ftp.response.code == 530 || ftp.response.code == 230` | `530` = Login incorrect; `230` = Login successful. A storm of `530` followed by a single `230` proves a brute-force attack succeeded and gives the exact breach frame! |

---

## Stage 4 — Web Attacks, TLS Decryption & JA3/JA4 Fingerprinting (Lessons 17–22)

### Copy-Pasteable Hunting Commands
```bash
# Lesson 19: Survey HTTP Requests & Responses for SQLi, XSS, Web Shells
tshark -r lesson19_web_attacks.pcap -Y 'http.request' -T fields -E header=y -E separator='|' \
  -e frame.number -e tcp.stream -e ip.src -e http.request.method -e http.request.uri -e http.user_agent

# Lesson 20: Prove Blindness Without Keys, Then Decrypt TLS 1.3 with SSLKEYLOGFILE
tshark -r lesson20_tls_decrypt.pcapng -Y 'http' | wc -l
tshark -r lesson20_tls_decrypt.pcapng -o "tls.keylog_file:sslkeys.log" -Y 'http.request' \
  -T fields -e frame.number -e http.request.method -e http.host -e http.request.uri

# Lesson 22: Extract TLS ClientHello / ServerHello Fields for JA3/JA3S/JA4 Fingerprinting
tshark -r lesson22_ja3_ja4_lab.pcapng -Y 'tls.handshake.type == 1 || tls.handshake.type == 2' \
  -T fields -E header=y -e frame.number -e tcp.stream -e tcp.dstport \
  -e tls.handshake.type -e tls.handshake.version -e tls.handshake.extensions_server_name \
  -e tls.handshake.extensions_alpn_str
```

### Line-by-Line: How Encrypted Hunting & Legal Decryption Work
| Option / Field | Why It Works |
|---|---|
| `-o "tls.keylog_file:sslkeys.log"` | Passes per-session ephemeral TLS 1.3 secrets (`CLIENT_HANDSHAKE_TRAFFIC_SECRET`, etc.) directly to `tshark` so Perfect Forward Secrecy (ECDHE) traffic decrypts cleanly without needing server private keys. |
| `tls.handshake.type == 1` (ClientHello) | Sent **in cleartext** before encryption begins! Exposes SNI (`extensions_server_name`), ALPN (`h2` vs `http/1.1`), cipher suite order, and TLS extensions — allowing JA3/JA4 malware profiling even without decryption. |

---

## Stage 5 — C2 Beaconing & DNS/ICMP Covert Channels (Lessons 23–28)

### Copy-Pasteable Hunting Commands
```bash
# Lesson 23: Extract Outbound TCP SYN Inter-Arrival Deltas to Expose C2 Beaconing
tshark -r lesson23_c2_beaconing_hunt.pcapng -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0' \
  -T fields -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn

tshark -r lesson23_c2_beaconing_hunt.pcapng \
  -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 198.51.100.77' \
  -T fields -E header=y -e frame.number -e frame.time_relative -e frame.time_delta_displayed

# Lesson 25: DNS Tunneling Triage — Record Types & Top Queried Base Domains per Host
tshark -r lesson25_dns_tunneling_c2.pcapng -Y 'dns.flags.response == 0' \
  -T fields -e dns.qry.type | sort | uniq -c | sort -rn

tshark -r lesson25_dns_tunneling_c2.pcapng -Y 'dns.flags.response == 0' \
  -T fields -e ip.src -e dns.qry.name \
  | awk -F'\t' '{n=split($2,a,"."); print $1"\t"a[n-1]"."a[n]}' \
  | sort | uniq -c | sort -rn
```

### Line-by-Line: How Beaconing & DNS Tunneling Reveal Themselves
| Field / Pipeline | Why Attackers Can't Easily Hide It |
|---|---|
| `frame.time_delta_displayed` on filtered SYNs | Computes the exact time gap **between consecutive displayed packets** (not all packets). Human browsing has wildly random deltas; C2 implants cluster tightly around a fixed sleep interval ± jitter (e.g., 30s ± 10%). |
| `dns.flags.response == 0` + `dns.qry.type` | Counts outbound DNS queries only; a spike in `TXT` (type 16), `NULL` (type 10), or `CNAME` queries is a classic DNS C2/tunneling giveaway. |
| `awk` base-domain aggregation | Collapses hundreds of unique high-entropy hex/base32 subdomains (`a8f91c...evil.com`) down to `ip.src + evil.com`, pushing the tunneling domain straight to the top of the chart. |

---

## Stage 6 — Lateral Movement & Active Directory Abuse (Lessons 29–34)

### Copy-Pasteable Hunting Commands
```bash
# Lesson 30: SMB2 Tree Connects (Catching ADMIN$, C$, IPC$ & PsExec)
tshark -r lesson30_smb_psexec.pcapng -Y 'smb2.cmd == 3 && smb2.flags.response == 0' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e smb2.tree

# Lesson 32: Kerberos Forensics (AS-REP Roasting & Kerberoasting)
tshark -r lesson32_kerberos_forensics.pcapng -Y 'kerberos' -T fields \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst \
  -e kerberos.msg_type -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype

# Lesson 34: Domain Controller Abuse — LDAP Search Bursts (BloodHound) & DCSync
tshark -r lesson34_dc_abuse_dcsync.pcapng -Y 'ldap.protocolOp == 3' -T fields \
  -e frame.number -e ip.src -e ip.dst -e ldap.baseObject -e ldap.filter
```

### Line-by-Line: Active Directory Protocol Indicators
| Filter / Field | What Attack Technique It Exposes |
|---|---|
| `smb2.cmd == 3 && smb2.flags.response == 0` | SMB2 `TREE_CONNECT` requests. Seeing `\\host\ADMIN$`, `\\host\C$`, or `\\host\IPC$` from a workstation IP signals lateral movement (PsExec / WMI / remote service creation). |
| `kerberos.etype` (`23` = RC4-HMAC) | Kerberoasting requests TGS tickets (`msg_type == 12/13`) downgraded to weak RC4 (`etype 23`) for offline cracking; AS-REP Roasting requests `AS-REQ` (`msg_type == 10`) without pre-authentication (`padata_type 2`). |
| `ldap.protocolOp == 3` | Isolates LDAP `searchRequest` operations; rapid bulk queries across domain naming contexts with BloodHound-style object filters identify AD reconnaissance before privilege escalation. |

---

## Stage 7 & Stage 8 — Payload Carving, Python Automation & Full Breach Capstone (Lessons 35–44)

### Copy-Pasteable Commands
```bash
# Lesson 35: Carve HTTP Objects Directly From CLI & Hash for IOC Verification
tshark -r lesson35_payload_carving.pcapng --export-objects http,./carved_http
sha256sum ./carved_http/* && file ./carved_http/*

# Lesson 38: Automate Multi-PCAP IOC Sweeps with Python + TShark Streaming
python3 tshark_stream_hunter.py captures/finance_vlan_02.pcapng ioc_watchlist.json
python3 batch_ioc_scanner.py captures ioc_watchlist.json

# Lesson 41 & 44 (Capstone): Full Incident Response Triage Chain (UTC Normalized)
export TZ=UTC
sha256sum lesson44_capstone_enterprise_breach.pcapng
capinfos -c -d -u -s -y lesson44_capstone_enterprise_breach.pcapng
tshark -r lesson44_capstone_enterprise_breach.pcapng -Y '_ws.malformed' | wc -l
tshark -r lesson44_capstone_enterprise_breach.pcapng -q -z conv,ip
tshark -r lesson44_capstone_enterprise_breach.pcapng -q -z io,phs
tshark -r lesson44_capstone_enterprise_breach.pcapng -Y 'http.request' -T fields \
  -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport \
  -e http.request.method -e http.host -e http.request.uri -e http.user_agent
```

### Line-by-Line: Incident Response Discipline
| Step | Why Every Senior SOC Analyst Does This First |
|---|---|
| `export TZ=UTC` | Normalizes all `capinfos` and `tshark -t ud` timestamps to UTC so PCAP events correlate cleanly with SIEM, EDR, and firewall logs across time zones. |
| `sha256sum` + `_ws.malformed` check | Establishes forensic integrity before analysis and confirms whether capture truncation or malformed packets could distort dissector output. |
| `--export-objects http,./carved_http` + `file` | Reconstructs transferred executables, PowerShell scripts, and stolen archives directly from network streams, then checks magic bytes (`file`) so disguised payloads (e.g., an ELF/PE renamed `.jpg`) are caught immediately. |
