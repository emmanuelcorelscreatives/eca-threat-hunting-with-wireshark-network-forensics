# Lesson 9 Hands-On Practice Lab: 60-Second SOC Rapid Triage

**Capture File:** `lesson09_rapid_triage_lab.pcap`  
**Profile:** `SOC-ThreatHunting` (built in Lesson 7)  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  

---

## Scenario
Your SOC escalation queue just received a 33-second packet capture from the corporate VLAN (`10.20.5.0/24`). Your mission is to triage the capture in under 60 seconds using Wireshark Statistics and `tshark -q -z` — without manually scrolling from Packet #1.

## Tasks
1. **Protocol Hierarchy Triage:** Run `tshark -r lesson09_rapid_triage_lab.pcap -q -z io,phs` (or open `Statistics -> Protocol Hierarchy` in Wireshark). Identify two unexpected protocol anomalies and one suspiciously large raw `data` bucket.
2. **Conversation Top-Talker Triage:** Run `tshark -r lesson09_rapid_triage_lab.pcap -q -z conv,tcp` (or `Statistics -> Conversations -> TCP`). Sort by **Bytes** descending. Record the #1 suspect flow, its destination port, and its outbound vs. inbound byte asymmetry.
3. **Endpoint Ratio Analysis:** Run `tshark -r lesson09_rapid_triage_lab.pcap -q -z endpoints,ip` (or `Statistics -> Endpoints -> IPv4`). Find the internal host with a **high packet count / tiny average packet size** (~54 bytes/packet).
4. **Timeline Spike Pivot:** Run `tshark -r lesson09_rapid_triage_lab.pcap -q -z io,stat,5` (or `Statistics -> I/O Graphs`). Identify the 5-second interval with the highest frame spike (scan) and the 10-second window with the highest byte spike (exfiltration).
5. **GUI Pivot & Verification:** Right-click the #1 TCP conversation in Wireshark -> **Apply as Filter -> Selected -> A <-> B**, then inspect the payload to confirm what data was staged and exfiltrated.

---

## Verification Answer Key
1. **Unexpected Protocols:** `telnet` (7 frames, 522 bytes — cleartext login & `tar -czf /tmp/finance_q4.tgz /srv/finance`), oversized `icmp` (16 frames, 13,472 bytes — ~842 bytes/packet ICMP tunnel), and bulk `tcp -> data` (65 frames, 94,315 bytes).
2. **#1 Exfiltration Flow:** `10.20.5.33:55843 <-> 203.0.113.99:8443` — 103 total frames, 96 kB total (**94 kB outbound A->B** vs. **1,890 bytes inbound B->A**).
3. **Lateral SYN Scanner:** `10.20.5.77` — 72 packets, only 3,888 bytes (~54 bytes/packet) sweeping `10.20.5.10` through `10.20.5.25` on ports `22`, `445`, and `3389`.
4. **Timeline Spikes:** `5–10s` = SYN scan frame burst (62 frames, 4,278 bytes); `15–25s` = exfiltration byte surge (103 frames, 96,367 bytes across `15–20s` and `20–25s`).
5. **Pivot Payload:** Exfiltrated blocks begin with `FINANCE_Q4_ARCHIVE_BLK_000_` following the Telnet archive command on `10.20.5.10`.

— **Emmanuel Corels** | Emmanuel Corels Academy
