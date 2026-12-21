# Lesson 1 Practice Lab — Dissecting Encapsulation & Spotting a Hidden Beacon
*Emmanuel Corels Academy*

## Objective
Inspect `lesson01_encapsulation_soc.pcap` using both Wireshark GUI and `tshark` to trace a packet from Layer 2 to Layer 7 and identify the suspicious outbound beacon.

## Tasks
1. Run `tshark -r lesson01_encapsulation_soc.pcap` and count how many total frames are in the capture.
2. Identify the workstation's internal IPv4 address and MAC address.
3. Compare **Frame 6** (legitimate `GET /dashboard`) and **Frame 16** (suspicious `POST /api/v1/checkin`):
   - Notice the destination IP, destination TCP port, and `ip.ttl` difference on the return packets (`TTL=64` internal vs `TTL=51` external).
   - Inspect the `User-Agent` header in Frame 16.
4. Decode the Base64 `data=` payload inside Frame 16 using:
   ```bash
   echo "aG9zdD1XUzA0JnVzZXI9amRvZSZwcml2PWFkbWlu" | base64 -d
   ```
5. Check Frame 17 to see what command the simulated C2 server sent back to the workstation.
