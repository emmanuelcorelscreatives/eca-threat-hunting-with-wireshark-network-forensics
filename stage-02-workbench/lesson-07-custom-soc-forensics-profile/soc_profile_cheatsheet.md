# SOC-ThreatHunting Profile Cheat Sheet

**Emmanuel Corels Academy | Stage 2 · Lesson 7**

## 1. Profile Location on Linux
`~/.config/wireshark/profiles/SOC-ThreatHunting/`

| File | Purpose |
| --- | --- |
| `preferences` | Custom 11-column layout (`gui.column.format`), font, and UI defaults |
| `colorfilters` | Top-down first-match-wins packet highlighting rules |
| `dfilter_buttons` | One-click display filter buttons on the toolbar |

## 2. The 11 Forensics Columns
| Column | Format Directive | Why It Matters in a SOC |
| --- | --- | --- |
| No. | `%m` | Exact frame reference |
| UTC Time | `%Aut` | Direct correlation with SIEM, EDR, and firewall logs |
| Delta | `%Gt` | Spot C2 beaconing intervals and scan cadence |
| Source / Src Port | `%s` / `%uS` | Identify ephemeral vs. server ports instantly |
| Destination / Dst Port | `%d` / `%uD` | Spot non-standard ports (8080, 4444, 5555) at a glance |
| Protocol / Length | `%p` / `%L` | Detect protocol mismatches and oversized payloads |
| Host/SNI/DNS | `%Cus:http.host || tls.handshake.extensions_server_name || dns.qry.name:0:R` | Unified domain/hostname visibility across HTTP, TLS, and DNS |
| Info | `%i` | Protocol summary |

## 3. Priority Threat Coloring Rules (Top-Down)
1. **SOC: TCP RST / Reset** — `tcp.flags.reset == 1` (Dark Crimson)
2. **SOC: SYN Scan (SYN No-ACK)** — `tcp.flags.syn == 1 && tcp.flags.ack == 0` (Bright Crimson)
3. **SOC: DNS NXDOMAIN Fail** — `dns.flags.rcode == 3` (Amber)
4. **SOC: HTTP POST / Port 8080** — `http.request.method == "POST" || (http && tcp.port == 8080)` (Vivid Purple)
5. **SOC: TLS ClientHello SNI** — `tls.handshake.type == 1` (Cyan)

## 4. One-Click Toolbar Filter Buttons
| Button | Display Filter |
| --- | --- |
| `SYN-NoACK` | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| `DNS-Fail` | `dns.flags.rcode == 3` |
| `HTTP-POST` | `http.request.method == "POST"` |
| `TLS-SNI` | `tls.handshake.type == 1` |
| `Anomalies` | `tcp.flags.reset == 1 || dns.flags.rcode == 3 || http.request.method == "POST" || (tcp.flags.syn == 1 && tcp.flags.ack == 0)` |
| `No-Noise` | `!(arp || mdns || ssdp || nbns || llmnr)` |
