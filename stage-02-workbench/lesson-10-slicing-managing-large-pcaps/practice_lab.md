# Lesson 10 Practice Lab: Taming a Multi-Sensor Breach PCAP

**Instructor:** Emmanuel Corels | Emmanuel Corels Academy

## Scenario
Your SIEM alerts on suspicious C2 exfiltration from workstation `10.10.20.45` between `09:06:00` and `09:07:30` on `2026-12-20`. You have two sensor captures: `sensor_east.pcap` (perimeter tap) and `sensor_west.pcap` (internal server VLAN tap).

## Tasks
1. **Chain of Custody & Triage:** Run `capinfos -c -s -u -a -e -H sensor_east.pcap`. Record the packet count, file size, capture duration, and SHA256 hash.
2. **Time-Window Carve:** Use `editcap -A` and `-B` to extract `09:06:00` through `09:07:30` into `incident_window.pcap`. Verify the reduced packet count with `capinfos`.
3. **Chunk Splitting:** Split `sensor_east.pcap` into 300-packet chunks inside `chunks/` with `editcap -c 300`. How many files are created?
4. **SPAN Deduplication:** Run `editcap -d sensor_east.pcap east_dedup.pcap`. How many duplicate packets were skipped?
5. **Chronological Merge:** Stitch `incident_window.pcap` and `sensor_west.pcap` into `unified_incident.pcap` with `mergecap -w`. Run `tshark -r unified_incident.pcap -q -z conv,tcp | head -n 18` to identify the external C2 IP/port and internal lateral movement targets.
6. **Live Ring Buffer:** Capture loopback traffic into `ringbuf/live_ring.pcapng` using `-b filesize:5 -b files:3 -a duration:6` and verify that only 3 files remain on disk.

## Verification Answers
1. `sensor_east.pcap`: **1,400 packets**, **638 kB**, **899.15 seconds**, SHA256 `f59e847967c885f61517cf44dda10dcd6246d89dbcf19e8704436aa9a63d81f6`.
2. `incident_window.pcap`: **428 packets**, **394 kB**, **88.97 seconds**.
3. **5 files** (`east_chunk_00000` through `east_chunk_00004`).
4. **180 packets skipped** (1,400 -> **1,220** unique packets).
5. `unified_incident.pcap`: **848 packets** (428 + 420), spanning `09:06:00` to `09:08:13`. C2 exfil: `10.10.20.45:49152 -> 198.51.100.77:4444` (280 frames, 350 kB); lateral movement: `10.10.50.10:445` (SMB) and `10.10.50.12:22` (SSH).
6. `ls -lh ringbuf/` shows **3 files** retained on disk with rolling sequence numbers.
