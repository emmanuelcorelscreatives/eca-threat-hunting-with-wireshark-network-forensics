# OSI & TCP/IP Layer Reference for SOC Threat Hunters
*Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark (Lesson 1)*

| OSI Layer | TCP/IP Layer | Everyday Analogy | Core Protocols | Key Wireshark Fields | What SOC Analysts Hunt For |
|---|---|---|---|---|---|
| **L7 Application** | Application | The written letter inside | HTTP, HTTPS/TLS, DNS, SMB, SMTP | `http.request.uri`, `http.user_agent`, `dns.qry.name` | C2 beacons, malicious payloads, suspicious User-Agents, DNS tunneling |
| **L6 Presentation** | Application | Language / encryption cipher | TLS, Base64, MIME | `tls.handshake.extensions_server_name` | Self-signed certs, unusual SNI, encoded exfil payloads |
| **L5 Session** | Application | Ongoing phone call / token | RPC, NetBIOS, SMB sessions | `smb2.session_id` | Lateral movement sessions, hijacked tokens |
| **L4 Transport** | Transport | Suite/department + delivery receipt | TCP, UDP | `tcp.dstport`, `tcp.flags`, `tcp.stream` | Port scans, SYN floods, non-standard C2 ports (e.g., 8080/4444) |
| **L3 Network** | Internet | Street address on shipping box | IPv4, IPv6, ICMP | `ip.src`, `ip.dst`, `ip.ttl` | External C2 IPs, spoofed addresses, TTL anomalies, ICMP tunnels |
| **L2 Data Link** | Network Access | Local courier hop-by-hop label | Ethernet II, ARP, VLAN | `eth.src`, `eth.dst`, `arp.opcode` | ARP spoofing, rogue devices, MAC flooding |
| **L1 Physical** | Network Access | Highway / fiber optic cable | Electrical / Optical / RF | `frame.len`, `frame.time_relative` | Timing intervals, wire-level capture metadata |

## Where SOC Analysts Capture Packets
1. **Network TAP (Test Access Point):** Passive inline hardware mirror — zero packet loss, gold standard for perimeter and core visibility.
2. **SPAN / Port Mirroring:** Switch copies traffic from source ports/VLANs to a sensor port — quick to deploy, watch for buffer drops under heavy load.
3. **Endpoint Capture (`tcpdump` / `tshark`):** Direct capture on a compromised Linux or Windows host during incident response.
4. **Cloud VPC Traffic Mirroring:** Native AWS/Azure/GCP virtual packet mirroring for cloud workloads and containers.
