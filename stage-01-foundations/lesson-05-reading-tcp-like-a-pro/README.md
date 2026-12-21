# Lesson 5 — Reading TCP Like a Pro: Handshakes, Flags, Retransmissions, Resets & Stream Reassembly

**Course:** Threat Hunting & Network Forensics with Wireshark  
**Stage:** Stage 1 · Beginner Foundations (Course Lecture #6)  
**Instructor:** Emmanuel Corels — Emmanuel Corels Academy  

## Included Files
- `lesson05_tcp_anatomy_lab.pcap` — 50-packet synthetic enterprise capture containing 4 real-world TCP streams:
  - **Stream 0 (Port 80):** Healthy HTTP GET / 200 OK session (3-way handshake, 88-byte payload Seq/Ack math, clean FIN-ACK teardown).
  - **Stream 1 (Port 4444):** Immediate `RST, ACK` rejection from closed/blocked port `10.10.50.25:4444`.
  - **Stream 2 (Port 8080):** File sync with simulated packet loss producing two `TCP Dup ACK` frames and a `TCP Retransmission`.
  - **Stream 3 (Port 9001):** Cleartext TCP C2 & data exfiltration session with `198.51.100.77:9001` (`BEACON`, `whoami`, `hostname`, `exfil_chunk=HR_Q4_SUMMARY`).
- `generate_lab_pcap.py` — Pure-Python PCAP generator (zero external dependencies) so you can regenerate or customize the lab capture anytime.
- `tcp_flags_and_filters_cheatsheet.md` — SOC reference for all 6 classic TCP flags, Seq/Ack math, and `tcp.analysis.*` hunting filters.
- `commands.sh` — Exact `tshark` commands and Wireshark display filters demonstrated in Lesson 5.
- `practice_lab.md` — Hands-on SOC triage exercises with answer key.

## Lab Safety Note
Only capture and analyze traffic on systems and networks you own or are explicitly authorized to monitor. All IPs and payloads in this lab PCAP are 100% synthetic.
