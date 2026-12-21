#!/usr/bin/env bash
# Lesson 10: Slicing & Managing Large PCAPs — Exact Commands Demonstrated
# Instructor: Emmanuel Corels | Emmanuel Corels Academy

# 0. (Optional) Regenerate synthetic enterprise lab PCAPs
python3 generate_lab_pcaps.py

# 1. Inspect full metadata & chain-of-custody hashes without opening GUI
capinfos sensor_east.pcap

# 2. Compact triage metadata (count, size, duration, earliest, latest, hashes)
capinfos -c -s -u -a -e -H sensor_east.pcap

# 3. Carve exact 90-second incident time window (-A after, -B before)
editcap -A "2026-12-20 09:06:00" -B "2026-12-20 09:07:30" sensor_east.pcap incident_window.pcap
capinfos -c -s -u -a -e incident_window.pcap

# 4. Split large PCAP into equal packet-count chunks (300 packets per file)
mkdir -p chunks
editcap -c 300 sensor_east.pcap chunks/east_chunk.pcap
ls -lh chunks/

# 5. Remove misconfigured switch SPAN-port duplicate packets (-d = 5-pkt window; -D N = custom depth)
editcap -d sensor_east.pcap east_dedup.pcap
capinfos -c -s sensor_east.pcap east_dedup.pcap

# 6. Merge multi-sensor captures into one chronological timeline (-a for non-sorted append)
mergecap -w unified_incident.pcap incident_window.pcap sensor_west.pcap
capinfos -c -s -u -a -e incident_window.pcap sensor_west.pcap unified_incident.pcap

# 7. Verify unified C2 + lateral movement TCP conversations
tshark -r unified_incident.pcap -q -z conv,tcp | head -n 18

# 8. Live 24/7 bounded ring buffer capture on loopback interface lo
mkdir -p ringbuf
(for i in $(seq 1 1200); do ping -c 1 127.0.0.1 >/dev/null 2>&1; done) &
tshark -i lo -b filesize:5 -b files:3 -a duration:6 -w ringbuf/live_ring.pcapng
ls -lh ringbuf/
capinfos -c -s ringbuf/live_ring_*.pcapng
