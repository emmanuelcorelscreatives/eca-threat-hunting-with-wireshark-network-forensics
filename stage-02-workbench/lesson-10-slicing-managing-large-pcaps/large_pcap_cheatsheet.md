# Large-PCAP CLI Command Cheat Sheet (Lesson 10)

**Instructor:** Emmanuel Corels | Emmanuel Corels Academy

| Task | Command Pattern | Key Flags Explained |
| :--- | :--- | :--- |
| **Metadata & Forensic Hash** | `capinfos -c -s -u -a -e -H file.pcap` | `-c` count, `-s` size, `-u` duration, `-a` earliest, `-e` latest, `-H` SHA256/SHA1 |
| **Time-Window Slicing** | `editcap -A "YYYY-MM-DD HH:MM:SS" -B "..." in.pcap out.pcap` | `-A` after start time, `-B` before stop time |
| **Chunk Splitting (Packets)** | `editcap -c 300 in.pcap chunks/part.pcap` | `-c N` splits into files of `N` packets each |
| **Chunk Splitting (Time)** | `editcap -i 60 in.pcap chunks/part.pcap` | `-i SEC` splits into slices of `SEC` seconds each |
| **SPAN Deduplication** | `editcap -d in.pcap clean.pcap` | `-d` default 5-packet window (`-D 50` for wider jitter) |
| **Multi-Sensor Merge** | `mergecap -w unified.pcap east.pcap west.pcap` | Chronological interleave by default (`-a` to append end-to-end) |
| **24/7 Ring Buffer** | `tshark -i lo -b filesize:5 -b files:3 -w ring.pcapng` | Rotate by KB (`filesize`) or seconds (`duration`); cap total retained files (`files`) |
