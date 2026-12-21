# Lesson 6 Hands-On Practice Lab: Hunting Across the 5 Core Protocols

**Lab PCAP:** `lesson06_core_protocols_lab.pcap`
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy

## Investigation Scenario
An internal workstation on subnet `10.10.1.0/24` triggered anomalous non-TCP alerts. Use `tshark` and Wireshark to answer the 5 SOC triage questions below.

### Tasks
1. **Asset Attribution (DHCP):** Which workstation hostname received IP address `10.10.1.45`, and which server IP issued the lease?
2. **LAN Spoofing Check (ARP):** What is the legitimate MAC address of gateway `10.10.1.1`, and what rogue MAC address triggered Wireshark's duplicate IP warning?
3. **DNS Exfiltration & DGA Hunt (DNS):**
   - Identify the suspicious long subdomain queried under `exfil-sync.example` and decode the hex label into ASCII.
   - How many DNS responses returned `NXDOMAIN` (`dns.flags.rcode == 3`)?
4. **Covert Tunneling (ICMP):** Locate the oversized ICMP Echo Request (`icmp.type == 8 && data.len > 64`). What cleartext command is hidden inside its payload?
5. **Connectionless C2 (UDP):** Filter on `udp.port == 5555`. What external C2 IP is the workstation beaconing to, and what is the sleep interval sent back by the C2 server?

---

## Answer Key
1. Hostname **`FIN-LAPTOP-09`** received `10.10.1.45` from DHCP server `10.10.1.1` (Frames 1-4).
2. Legitimate gateway MAC is **`00:1a:2b:3c:4d:01`** (Frame 6). Rogue attacker MAC is **`de:ad:be:ef:66:66`** (Frames 9-10, triggering `duplicate use of 10.10.1.1 detected!`).
3. Subdomain `414343545f504159524f4c4c.exfil-sync.example` — hex `414343545f504159524f4c4c` decodes to **`ACCT_PAYROLL`**. There are **3** `NXDOMAIN` responses (`c2-drop.example`).
4. Frame 27 (`10.10.1.45 -> 203.0.113.77`) carries **`EXFIL_CMD:DUMP_SAM|HOST=FIN-LAPTOP-09|USER=CORP\jdoe|STAGE=2|`**.
5. C2 server IP is **`203.0.113.77`**; responses specify **`SLEEP=60`** seconds (Frames 31-36).
