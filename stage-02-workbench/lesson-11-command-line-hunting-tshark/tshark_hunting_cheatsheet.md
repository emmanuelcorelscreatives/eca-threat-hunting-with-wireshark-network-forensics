# tshark Command-Line Threat Hunting Cheat Sheet
**Emmanuel Corels Academy — Lesson 11**

## Core Flags
| Flag | Purpose |
|---|---|
| `-r <file.pcap>` | Read packets directly from a capture file |
| `-Y "<display filter>"` | Apply any Wireshark display filter |
| `-T fields` | Output structured column values instead of packet summaries |
| `-e <field>` | Specify each protocol field to print as a column (repeatable) |
| `-E header=y` | Include field names as the first row |
| `-E separator=,` | Output comma-separated values (CSV) instead of tabs |
| `sort \| uniq -c \| sort -rn` | Frequency-stack identical rows, highest count first |
| `grep -F -f <watchlist>` | Match literal fixed strings from a threat-intel file |

## Verified Hunting One-Liners (Lesson 11 Lab)
1. **DNS Beacon Stacking**
   ```bash
   tshark -r lesson11_tshark_ioc_hunt.pcap -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name | sort | uniq -c | sort -rn
   ```
2. **HTTP CSV Report**
   ```bash
   tshark -r lesson11_tshark_ioc_hunt.pcap -Y "http.request" -T fields -E header=y -E separator=, -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e http.host -e http.request.uri -e http.user_agent > http_hunt.csv
   ```
3. **TLS SNI Extraction (Without Decryption)**
   ```bash
   tshark -r lesson11_tshark_ioc_hunt.pcap -Y "tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name | sort | uniq -c | sort -rn
   ```
4. **Outbound TCP SYN Stacking**
   ```bash
   tshark -r lesson11_tshark_ioc_hunt.pcap -Y "tcp.flags.syn == 1 && tcp.flags.ack == 0" -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn
   ```
5. **Automated Fast Multi-Field IOC Sweep**
   ```bash
   tshark -r lesson11_tshark_ioc_hunt.pcap -Y "dns.flags.response == 0 || http.request || tls.handshake.type == 1" -T fields -e ip.src -e ip.dst -e dns.qry.name -e http.host -e tls.handshake.extensions_server_name | grep -F -f ioc_watchlist.txt | sort | uniq -c | sort -rn
   ```
