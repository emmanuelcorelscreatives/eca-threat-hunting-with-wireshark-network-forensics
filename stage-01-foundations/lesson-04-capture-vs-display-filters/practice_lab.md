# Lesson 4 Hands-On Practice Lab: Cutting Noise with BPF & Display Filters

**Instructor:** Emmanuel Corels · Emmanuel Corels Academy

## Objectives
1. Differentiate destructive BPF capture filtering from non-destructive Wireshark display filtering.
2. Spot and fix syntax-mixing errors between `tcpdump` and Wireshark.
3. Hunt suspicious DNS, HTTP C2, and TCP SYN scan activity inside `lesson04_filters_lab.pcap`.

## Exercises
1. **Verify Baseline Count:** Run `capinfos -c lesson04_filters_lab.pcap`. How many total packets are in the file?
2. **BPF Subset Creation:** Use `tcpdump` with a BPF filter to write a new file `only_wkstn40.pcap` containing only traffic involving `10.10.1.40`. Verify the packet count with `capinfos -c`.
3. **Wireshark Red vs. Green Validation:** Open `lesson04_filters_lab.pcap` in Wireshark, press `Ctrl+/`, type `host 10.10.1.40`, and observe the red bar. Fix it using valid display filter syntax so the bar turns green and apply it.
4. **C2 HTTP POST Hunt:** Apply a display filter to show only HTTP `POST` requests (`http.request.method == "POST"`). Which two URIs did `10.10.1.40` call on `198.51.100.77`?
5. **SYN Scan Pivot:** Filter for pure TCP SYN packets directed specifically at `10.10.20.50` (`ip.dst == 10.10.20.50 && tcp.flags.syn == 1 && tcp.flags.ack == 0`). List all 10 probed destination ports.

## Answer Key
1. `146` packets.
2. `tcpdump -r lesson04_filters_lab.pcap -w only_wkstn40.pcap 'host 10.10.1.40'`
3. `ip.addr == 10.10.1.40`
4. `/api/v1/checkin` and `/api/v1/result` (on TCP port `8080`).
5. Ports `21, 23, 80, 135, 139, 443, 445, 3389, 5985, 8080`.
