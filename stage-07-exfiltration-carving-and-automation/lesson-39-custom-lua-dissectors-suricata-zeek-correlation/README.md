# Lesson 39: Custom Lua Dissectors & Correlating Wireshark with Suricata/Zeek Alerts

**Course:** Wireshark Threat Hunting & Network Forensics — **Emmanuel Corels Academy**  
**Stage:** Stage 7 Finale (Exfiltration, File Carving & Automation)

## Overview
In this hands-on lab, you learn how to decode proprietary binary C2 traffic using Wireshark's embedded **Lua 5.4** dissector engine, pivot from **Suricata** `eve.json` alerts and **Zeek** `conn.log` metadata into packet-level ground truth, and fuse all three telemetry sources automatically with Python.

## Included Files
- `lesson39_custom_c2_ids.pcapng` — 26-packet synthetic capture (**0 malformed frames**) containing normal DNS/HTTPS baseline traffic, benign StatsD UDP/8125 telemetry, and 6 proprietary `ECAC2` binary C2 frames on UDP/4444.
- `ecac2_dissector.lua` — Custom Lua 5.4 dissector registering `Proto("ecac2", "ECA Custom Binary C2 Protocol")` on `udp.port 4444` with fields `ecac2.magic`, `ecac2.version`, `ecac2.opcode`, `ecac2.session_id`, `ecac2.payload_len`, and `ecac2.payload`.
- `suricata_eve.json` — Matching Suricata JSON-lines alerts (SID `9003902` false-positive UDP/8125 telemetry alert + SID `9003901` true-positive UDP/4444 `0xECA2` C2 alert).
- `zeek_conn.log` — Standard tab-separated Zeek connection log with exact matching UIDs, states (`S0` vs `SF`), durations, and byte totals.
- `correlate_ids_pcap.py` — Automated three-way SOC correlation script producing `correlated_incident_report.json`.
- `commands.sh` — Exact Lab 1–3 commands demonstrated on screen.
- `ground_truth_outputs.txt` — Verified verbatim stdout outputs from every command.

## ECAC2 Binary Header Spec (UDP/4444)
| Offset | Size | Field | Description |
|---|---|---|---|
| 0 | 2B | `ecac2.magic` | Fixed magic bytes `0xECA2` |
| 2 | 1B | `ecac2.version` | Protocol version (`1`) |
| 3 | 1B | `ecac2.opcode` | `1=HEARTBEAT`, `2=EXEC_CMD`, `3=EXFIL_CHUNK` |
| 4 | 4B | `ecac2.session_id` | Big-endian uint32 session ID (`4919` / `0x00001337`) |
| 8 | 2B | `ecac2.payload_len` | Big-endian uint16 ASCII payload length |
| 10 | NB | `ecac2.payload` | ASCII command or exfiltrated output |
