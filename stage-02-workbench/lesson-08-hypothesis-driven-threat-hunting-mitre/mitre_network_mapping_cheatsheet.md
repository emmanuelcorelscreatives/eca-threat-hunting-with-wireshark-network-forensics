# Lesson 8 MITRE ATT&CK Network Mapping Cheat Sheet

**Instructor:** Emmanuel Corels | **Emmanuel Corels Academy**

## Tactics ("WHY") vs. Techniques ("HOW")
- **Tactic:** The adversary's tactical goal at a given stage of an intrusion (e.g., *Discovery*, *Command & Control*, *Lateral Movement*, *Exfiltration*).
- **Technique:** The specific technical method used to achieve that goal, identified by a standardized MITRE ATT&CK ID (e.g., `T1046`, `T1071.004`, `T1021.002`, `T1567`).

## 4-Stage Network Hunt Matrix

| Tactic | Technique ID | Technique Name | Wireshark / tshark Display Filter | Key Packet Artifact | Operationalize Detection |
|--------|-------------|----------------|-----------------------------------|---------------------|--------------------------|
| **Discovery** | `T1046` | Network Service Discovery | `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 10.10.20.45` | Fast TCP SYN sweep (<0.5s) across ports `22, 80, 135, 445, 3389, 8080` | Alert when one workstation sends SYN probes to >5 distinct internal ports in <5s |
| **Command & Control** | `T1071.004` | Application Layer Protocol: DNS | `dns.flags.rcode == 3 || dns.qry.type == 16` or `dns.qry.name contains "c2-telemetry"` | High-entropy hex subdomains, TXT command payloads, NXDOMAIN bursts | Monitor DNS label Shannon entropy, rare TXT query domains, and NXDOMAIN spikes |
| **Lateral Movement** | `T1021.002` | Remote Services: SMB/Windows Admin Shares | `tcp.port == 445 && ip.src == 10.10.20.45` | Unusual workstation-to-server SMB2 Negotiate sessions to `10.10.20.10` & `10.10.20.11` | Baseline authorized SMB clients per server; alert on new workstation-to-server 445 spikes |
| **Exfiltration** | `T1567` | Exfiltration Over Web Service | `http.request.method == "POST"` | Outbound `POST /api/v1/upload` with base64-encoded chunks to `198.51.100.77:8080` | Alert on outbound HTTP POST uploads to unfamiliar external IPs or non-standard ports |

---
*Emmanuel Corels Academy — https://www.emmanuelcorels.com*
