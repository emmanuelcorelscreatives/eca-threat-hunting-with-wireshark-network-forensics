#!/usr/bin/env bash
# Emmanuel Corels Academy | Lesson 39: Custom Lua Dissectors & Correlating Wireshark with Suricata/Zeek Alerts

# Lab 1: Integrity check & Raw UDP/4444 without Lua
echo "total=$(tshark -r lesson39_custom_c2_ids.pcapng | wc -l) malformed=$(tshark -r lesson39_custom_c2_ids.pcapng -Y _ws.malformed | wc -l)"
tshark -r lesson39_custom_c2_ids.pcapng -Y 'udp.port == 4444' -T fields -e frame.number -e ip.src -e ip.dst -e udp.length -e data.data

# Lab 1: Inspect & Run Custom Lua 5.4 Dissector (ecac2_dissector.lua)
sed -n '4,53p' ecac2_dissector.lua
tshark -X lua_script:ecac2_dissector.lua -r lesson39_custom_c2_ids.pcapng -Y 'ecac2' -T fields -e frame.number -e ip.src -e ip.dst -e ecac2.opcode -e ecac2.session_id -e ecac2.payload_len -e ecac2.payload
tshark -X lua_script:ecac2_dissector.lua -r lesson39_custom_c2_ids.pcapng -Y 'ecac2.opcode == 2 or ecac2.opcode == 3'

# Lab 2: Inspect Suricata eve.json & Zeek conn.log, then Pivot into TShark
jq -r '[.timestamp,.alert.signature_id,.alert.severity,.src_ip,.src_port,.dest_ip,.dest_port,.alert.signature] | @tsv' suricata_eve.json
grep -v '^#' zeek_conn.log | cut -f2-7,9-12
tshark -o data.show_as_text:TRUE -r lesson39_custom_c2_ids.pcapng -Y 'ip.addr == 10.80.10.42 and udp.port == 8125' -T fields -e frame.number -e data.text
tshark -X lua_script:ecac2_dissector.lua -r lesson39_custom_c2_ids.pcapng -Y 'ip.addr == 10.80.10.55 and udp.port == 4444 and ecac2.session_id == 4919' -T fields -e frame.number -e ecac2.opcode -e ecac2.payload

# Lab 3: Automated Three-Way Correlation Engine
python3 correlate_ids_pcap.py suricata_eve.json zeek_conn.log lesson39_custom_c2_ids.pcapng ecac2_dissector.lua
jq '{alerts_processed, incidents: [.incidents[] | {signature_id, zeek_uid, verdict, ecac2_frames: (.ecac2_decoded_frames | length)}]}' correlated_incident_report.json
