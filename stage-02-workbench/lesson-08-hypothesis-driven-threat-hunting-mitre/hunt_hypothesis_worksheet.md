# SOC Threat Hunt Hypothesis Worksheet

**Instructor:** Emmanuel Corels | **Emmanuel Corels Academy**

Use this structured 4-step template for every proactive threat hunt so your findings are repeatable, falsifiable, and ready for incident response escalation.

## Reusable Hypothesis Template
1. **Hypothesis Statement (Falsifiable):**  
   *"We hypothesize that [internal asset/subnet] is exhibiting [adversary behavior] consistent with MITRE ATT&CK [Technique ID], which should leave [specific packet artifact] in network telemetry."*
2. **Telemetry & Filter Query:**  
   - Capture / Sensor: `[PCAP or live sensor]`
   - `tshark` / Wireshark Filter: `[exact display filter]`
3. **Validation & Evidence:**  
   - Observed Packet Numbers: `[e.g., #14, #17, #19...]`
   - Source / Destination / Ports: `[IPs and ports]`
   - Verdict: `[CONFIRMED | DISPROVED | INCONCLUSIVE]`
   - MITRE ATT&CK Mapping: `[Tactic -> Technique ID]`
4. **Operationalization:**  
   - Saved Wireshark Filter Button / SIEM Rule / Playbook update: `[action item]`

---

## Lesson 8 Worked Examples (`lesson08_mitre_hunt_lab.pcap`)

| # | Hypothesis | Filter | MITRE ID | Verdict |
|---|------------|--------|----------|---------|
| **H1** | Workstation `10.10.20.45` is scanning `10.10.20.10` for open services | `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 10.10.20.45 && ip.dst == 10.10.20.10` | `T1046` | **CONFIRMED** (6-port sweep in 0.30s) |
| **H2** | Workstation `10.10.20.45` is receiving covert C2 instructions over DNS | `dns.qry.name contains "c2-telemetry"` | `T1071.004` | **CONFIRMED** (2 TXT C2 commands + 2 NXDOMAIN) |
| **H3** | Workstation `10.10.20.45` is moving laterally to internal servers over SMB | `tcp.port == 445 && ip.src == 10.10.20.45` | `T1021.002` | **CONFIRMED** (SMB2 Negotiate to `.10` & `.11`) |
| **H4** | Workstation `10.10.20.45` is exfiltrating staged data over HTTP POST | `http.request.method == "POST"` | `T1567` | **CONFIRMED** (2 base64 chunks to `198.51.100.77:8080`) |

---
*Emmanuel Corels Academy — https://www.emmanuelcorels.com*
