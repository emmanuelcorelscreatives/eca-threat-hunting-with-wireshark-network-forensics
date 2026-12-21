# Practice Lab · Lesson 2: Safe Wireshark Setup on Linux

Instructor: Emmanuel Corels · Emmanuel Corels Academy

Work as a normal (non-root) user unless a step says `sudo`.

## Task 1 · Verify versions
Run `wireshark --version` and `tshark --version`.
- Which version is installed?
- Do both tools report the same version? Why does that matter for dissectors?

## Task 2 · Inspect dumpcap
Run `which dumpcap`, `ls -l /usr/bin/dumpcap`, `getcap /usr/bin/dumpcap` and `id`.
- Who owns dumpcap and which group can execute it?
- Which capabilities does dumpcap carry, and what do the `eip` flags mean?
- Is your user a member of the `wireshark` group?

## Task 3 · Explain the risk
In two or three sentences, explain why running the Wireshark GUI with `sudo` is dangerous, using the principle of least privilege.

## Task 4 · List interfaces
Run `tshark -D` and `ip -br link`.
- Which interface is the main network card? What is it called on older systems?
- What does `any` capture?
- When would you choose `lo`?

## Task 5 · Capture as a non-root user
1. Start: `tshark -q -i lo -f icmp -c 8 -w my_loopback.pcapng`
2. In another terminal: `ping -c 4 127.0.0.1`
3. Inspect: `tshark -r my_loopback.pcapng` and `capinfos my_loopback.pcapng`
- How many packets were captured? (Expected: 8 — four echo requests and four echo replies.)
- Which file type and interface does `capinfos` report? (Expected: pcapng, lo.)
Compare with the supplied `lesson02_loopback_capture.pcapng`.

## Task 6 · Open in Wireshark and harden
Open your capture with `wireshark my_loopback.pcapng &` (no sudo). Then open Edit → Preferences → Name Resolution and confirm *Resolve network IP addresses* is unchecked.
- Why could enabling it be dangerous when analysing a malware PCAP?

## Expected answers (short)
- Task 2: dumpcap is owned by root, group `wireshark`; capabilities `cap_net_admin,cap_net_raw=eip` (effective, inheritable, permitted).
- Task 3: a dissector bug triggered by attacker-crafted packets would run with root privileges, giving full control of the analysis machine.
- Task 5: 8 packets, pcapng, interface lo.
- Task 6: network name resolution sends DNS lookups for IPs in the capture, which can leak indicators of compromise to an attacker-controlled DNS server and alert the attacker.
