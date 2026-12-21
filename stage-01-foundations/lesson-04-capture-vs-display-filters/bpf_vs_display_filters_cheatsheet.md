# BPF Capture Filters vs. Wireshark Display Filters Cheat Sheet

**Instructor:** Emmanuel Corels · Emmanuel Corels Academy

## Core Mental Model
| Attribute | Capture Filter (BPF / libpcap) | Display Filter (Wireshark / `tshark -Y`) |
|---|---|---|
| Analogy | Nightclub bouncer at the front door | Spreadsheet / database filter on saved records |
| When it runs | Before packets are written to disk | After full capture & protocol dissection |
| Destructive? | **Yes** — non-matching packets are dropped permanently | **No** — all packets stay intact on disk |
| Best used for | High-speed links, ring buffers, excluding SSH capture loops | Incident response, threat hunting, protocol pivoting |
| CLI flags | `tcpdump '<bpf>'`, `tshark -f '<bpf>'` | Wireshark filter bar, `tshark -Y '<display>'` |

## Side-by-Side Syntax Reference
| Goal | BPF Capture Filter | Wireshark Display Filter |
|---|---|---|
| Match IP (src or dst) | `host 10.10.1.40` | `ip.addr == 10.10.1.40` |
| Match Source IP | `src host 10.10.1.40` | `ip.src == 10.10.1.40` |
| Match Subnet | `net 10.10.0.0/16` | `ip.addr == 10.10.0.0/16` |
| Match TCP Port | `tcp port 8080` or `port 8080` | `tcp.port == 8080` |
| Match UDP Port | `udp port 53` | `udp.port == 53` |
| Exclude SSH | `not port 22` | `!(tcp.port == 22)` or `tcp.port != 22` |
| HTTP Requests | *(not natively supported)* | `http.request` |
| DNS Domain Substring | *(not natively supported)* | `dns.qry.name contains "telemetry"` |
| Pure TCP SYN (Scan) | `tcp[13] & 0x12 == 0x02` | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |
| Exclude Background Noise | `not port 22 and not arp and not icmp` | `!(arp || icmp || tcp.port == 22)` |
| Boolean Operators | `and`, `or`, `not` | `&&`, `||`, `!` |

## #1 Beginner Trap
- Typing BPF syntax (`port 8080`) into Wireshark's Display Filter bar turns the bar **RED**.
- Typing Display Filter syntax (`tcp.port == 8080`) into `tcpdump` or `tshark -f` throws a **syntax error**.
