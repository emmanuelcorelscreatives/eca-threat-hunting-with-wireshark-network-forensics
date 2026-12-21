# TCP Flags & Analysis Filters — SOC Cheat Sheet (Lesson 5)
**Emmanuel Corels Academy** · *Threat Hunting & Network Forensics with Wireshark*

## 1. The 3-Way Handshake & Seq/Ack Math
| Step | Direction | Flags | Relative Seq / Ack / Len | Meaning |
|---|---|---|---|---|
| 1 | Client → Server | `SYN` | `Seq=0, Len=0` | Synchronize — start new connection (consumes 1 virtual Seq) |
| 2 | Server → Client | `SYN, ACK` | `Seq=0, Ack=1, Len=0` | Confirm client SYN & share server initial Seq |
| 3 | Client → Server | `ACK` | `Seq=1, Ack=1, Len=0` | Handshake complete — ready for data |
| 4 | Client → Server | `PSH, ACK` | `Seq=1, Ack=1, Len=88` | Send 88-byte HTTP GET payload |
| 5 | Server → Client | `ACK` | `Seq=1, Ack=89, Len=0` | `1 + 88 = 89` — confirms all 88 bytes received |

## 2. All 6 Classic TCP Control Flags
| Flag | Hex Bit | Normal Purpose | SOC Threat-Hunting Signal |
|---|---|---|---|
| **SYN** | `0x02` | Open new TCP session | Many `SYN` without `ACK` = Port scan / SYN flood |
| **ACK** | `0x10` | Confirm received bytes | Unsolicited `ACK` = Firewall mapping (ACK scan) |
| **PSH** | `0x08` | Flush data straight to app | `PSH+ACK` = Real commands, credentials & exfiltrated data |
| **FIN** | `0x01` | Graceful session close | Standalone `FIN` without session = Stealth FIN scan |
| **RST** | `0x04` | Immediate connection abort | Closed port, firewall reject, or IPS killing C2 flow |
| **URG** | `0x20` | Urgent pointer data (rare) | Unexpected `URG` / `FIN+PSH+URG` = Xmas scan / evasion |

## 3. Essential Wireshark & tshark Filters
- **List all TCP conversations:** `tshark -r lesson05_tcp_anatomy_lab.pcap -q -z conv,tcp`
- **Isolate a specific TCP stream:** `tcp.stream == 0` (or `tcp.stream == 3`)
- **Find resets:** `tcp.flags.reset == 1`
- **Find SYN-only probes:** `tcp.flags.syn == 1 && tcp.flags.ack == 0`
- **Find retransmissions:** `tcp.analysis.retransmission`
- **Find duplicate ACKs:** `tcp.analysis.duplicate_ack`
- **Audit all TCP anomalies:** `tcp.analysis.flags`
- **Reassemble Stream 3 in CLI:** `tshark -r lesson05_tcp_anatomy_lab.pcap -q -z follow,tcp,ascii,3`
- **Reassemble in Wireshark GUI:** Select any packet in the stream → `Ctrl+Alt+Shift+T` (`Analyze → Follow → TCP Stream`)
