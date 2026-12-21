# Lesson 7 Hands-On Practice Lab — SOC Workbench Triage

**Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark**

## Scenario
Your SOC received a 41-packet capture (`lesson07_soc_workbench_lab.pcap`) from workstation `10.20.30.15`. Import the `SOC-ThreatHunting` profile and answer the five triage questions below in under 3 minutes using only the custom columns and 1-click filter buttons.

## Tasks
1. **Install & Verify Profile:** Copy `SOC-ThreatHunting/` into `~/.config/wireshark/profiles/SOC-ThreatHunting/` and run:
   `tshark -C SOC-ThreatHunting -r lesson07_soc_workbench_lab.pcap | head -n 20`
2. **DGA Triage (`DNS-Fail`):** Click `DNS-Fail` in Wireshark. Which three non-existent domains did `10.20.30.15` query?
3. **Encrypted C2 SNI (`TLS-SNI`):** Click `TLS-SNI`. Which destination domain in the `Host/SNI/DNS` column looks suspicious compared to `updates.ubuntu.com`?
4. **Data Staging (`HTTP-POST`):** Click `HTTP-POST`. What destination IP, non-standard port, URI path, and archive filename appear in the HTTP POST request?
5. **Internal Recon (`SYN-NoACK` & `Anomalies`):** Click `SYN-NoACK`, then `Anomalies`. Which four TCP ports on internal server `10.20.30.88` were scanned, and which three returned `RST, ACK`?

## Answer Key
- **Task 2:** `dga-x92k1.invalid`, `dga-m74p9.invalid`, `dga-q38z4.invalid` (Packets 16, 18, 20)
- **Task 3:** `cdn-sync-update.example` to `198.51.100.44:443` (Packet 26)
- **Task 4:** `203.0.113.77:8080`, `POST /api/v1/upload`, `Host: exfil-drop.example:8080`, payload contains `archive=payroll_q4.zip` (Packet 33)
- **Task 5:** Ports `22, 445, 3389, 8080` were probed; ports `22, 3389, 8080` returned `RST, ACK` (Packets 35–41)
