# Lesson 8 Hands-On Practice Lab: Hunting a 4-Stage Intrusion

**Instructor:** Emmanuel Corels | **Emmanuel Corels Academy**

## Objective
Using `lesson08_mitre_hunt_lab.pcap` and your `SOC-ThreatHunting` profile from Lesson 7, independently prove all four MITRE ATT&CK stages, decode the exfiltrated payloads, and practice disproving a false hypothesis.

## Tasks

### Task 1 — Prove Discovery (`T1046`)
1. Open `lesson08_mitre_hunt_lab.pcap` in Wireshark with `-C SOC-ThreatHunting`.
2. Click the **`SYN-NoACK`** filter button.
3. **Question:** Which 3 ports on `10.10.20.10` responded with `SYN, ACK` (open), and which 3 responded with `RST, ACK` (closed)?

### Task 2 — Extract DNS C2 Commands (`T1071.004`)
1. Click **`DNS-Fail`** to spot the suspicious parent domain, then filter with `dns.qry.name contains "c2-telemetry"`.
2. Inspect packets `#32` and `#34` in the Domain Name System details pane.
3. **Question:** What exact two C2 commands did the attacker send inside the DNS TXT records?

### Task 3 — Confirm SMB Lateral Movement (`T1021.002`)
1. Filter with `tcp.port == 445 && ip.src == 10.10.20.45`.
2. **Question:** How many distinct internal servers received `SMB2 Negotiate Protocol Request` packets from `10.10.20.45`?

### Task 4 — Decode HTTP POST Exfiltration (`T1567`)
1. Click **`HTTP-POST`** and inspect packets `#64` and `#69`.
2. Copy the base64 values of the `data=` parameter and decode them in your terminal using `echo "<base64>" | base64 -d`.

### Task 5 — Practice Disproving a Hypothesis
1. Test the hypothesis: *"Workstation `10.10.20.22` is performing unauthorized HTTP POST uploads."*
2. Run `tshark -C SOC-ThreatHunting -r lesson08_mitre_hunt_lab.pcap -Y 'ip.src == 10.10.20.22 && http.request.method == "POST"'`.
3. Confirm it returns **0 packets** — proving that disproving a hypothesis cleanly is just as valuable as confirming one!

---

## Self-Check Answers
- **Task 1:** Open ports: `22, 135, 445`; Closed ports: `80, 3389, 8080`.
- **Task 2:** `cmd=enum_smb;targets=10.10.20.10,10.10.20.11` and `cmd=stage_dump;dest=198.51.100.77:8080`.
- **Task 3:** Two servers (`10.10.20.10` and `10.10.20.11`) across 3 SMB2 sessions.
- **Task 4:** `SYNTHETIC_LAB_DATA:finance_q4_summary_part1` and `SYNTHETIC_LAB_DATA:hr_backup_index_part2`.
- **Task 5:** 0 packets (Hypothesis DISPROVED; `10.10.20.22` only performed normal Ubuntu update TLS/DNS traffic).

---
*Emmanuel Corels Academy — https://www.emmanuelcorels.com*
