# Lesson 5 Hands-On Practice Lab — SOC TCP Triage
**Instructor:** Emmanuel Corels · **Emmanuel Corels Academy**

## Scenario
Your SOC received a 50-packet capture (`lesson05_tcp_anatomy_lab.pcap`) from finance workstation `10.10.20.15`. Answer the four investigation questions using `tshark` or Wireshark.

## Tasks
1. **Conversation Mapping:** How many TCP streams exist in the capture, and which external IP/port exchanged the most frames?
2. **Handshake & Seq/Ack Math:** Filter `tcp.stream == 0`. What is the TCP payload length of Packet 4 (`GET /portal/status`), and what relative `Ack` number does the server return in Packet 5?
3. **Reset & Loss Triage:**
   - Which destination IP and port responded with `RST, ACK`?
   - Which packet numbers show `TCP Dup ACK` and `TCP Retransmission`?
4. **Stream Reassembly:** Use `Follow TCP Stream` (`Ctrl+Alt+Shift+T`) or `tshark -q -z follow,tcp,ascii,3` on Stream 3. Identify:
   - The compromised hostname and username
   - The two reconnaissance commands executed by the attacker
   - The name of the exfiltrated data chunk and record count

---
## Answer Key
1. **4 TCP streams.** External IP `198.51.100.77:9001` exchanged the most frames (**22 frames, 1,408 bytes**).
2. Packet 4 payload length = **88 bytes** (`Seq=1`); Packet 5 returns **`Ack=89`** (`1 + 88 = 89`).
3. **Reset:** `10.10.50.25:4444` (Packet 13, `RST, ACK`). **Packet loss:** Duplicate ACKs on **Packets 21 and 23**, TCP Retransmission on **Packet 24** (`Seq=32, Len=31`).
4. **Stream 3 Forensics:** Hostname `WS-FIN-04.ecacademy.local`, user `corp\finance_ops`, recon commands `whoami` and `hostname`, exfiltrated chunk `HR_Q4_SUMMARY` (**142 records**), sleep timer **300 seconds**.
