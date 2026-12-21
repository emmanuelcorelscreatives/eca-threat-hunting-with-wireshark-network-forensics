# Lab Walkthrough — Stage 5 · Lesson 27
**Emmanuel Corels Academy · Threat Hunting & Network Forensics with Wireshark Mastery**

## Lab 1: Capture Triage & TCP SYN Direction Sweep
1. Run `capinfos -c -s -u -a -e lesson27_shells_interactive.pcapng` to confirm **148 packets**, **33 kB**, and **152.4 seconds** capture span.
2. Run `tshark -r lesson27_shells_interactive.pcapng -q -z conv,tcp` to spot the short 0.99s baseline HTTPS download (`10.10.27.18 <-> 93.184.216.34:443`) versus three long-lived sessions involving `10.10.27.50` (64.8s, 23.5s, and 51.4s).
3. Run the pure SYN sweep (`tcp.flags.syn==1 && tcp.flags.ack==0`) to prove connection direction:
   - **Stream 1 (Frame 41):** `10.10.27.50 -> 198.51.100.44:4444` — Outbound Reverse Shell.
   - **Stream 2 (Frame 79):** `10.10.27.50 -> 10.10.27.90:5555` — Internal Inbound Bind Shell.
   - **Stream 3 (Frame 101):** `10.10.27.50 -> 203.0.113.66:443` — Outbound TLS Reverse Shell on port 443.

## Lab 2: Reconstructing Cleartext Attacker Transcripts
1. Run `tshark -r lesson27_shells_interactive.pcapng -q -z follow,tcp,ascii,1`. Notice that **Node 1** (indented, `198.51.100.44:4444`) sends the short commands (`whoami`, `id`, `hostname`, `uname -a`, `cat /etc/os-release`, `ls -la /var/www/html`, `ip a`, `exit`) while **Node 0** (left-aligned, `10.10.27.50`) sends the bash prompt and stdout.
2. Run `tshark -r lesson27_shells_interactive.pcapng -q -z follow,tcp,ascii,2`. Notice the **visual flip**: **Node 0** (left-aligned, `10.10.27.50`) sends the commands (`whoami`, `ps aux | head -n 5`, `ss -tulpn`, `exit`) while **Node 1** (indented, `10.10.27.90:5555`) replies with `svc_backup` and exposes PID `2914` running `nc -lvnp 5555 -e /bin/sh`.

## Lab 3: Hunting the Encrypted TLS Reverse Shell Without Decryption
1. Audit ClientHello SNI (`tls.handshake.type == 1`): Stream 0 carries `cdn.example.com`, whereas Stream 3 to `203.0.113.66:443` has a **blank SNI** (typical of `ncat --ssl` / `socat OPENSSL`).
2. Inspect TLS Application Data cadence (`tcp.stream == 3 && tls.record.content_type == 23`): observe 4.5s–8.1s human think-time pauses followed by tiny 38–58 byte attacker commands and <140 ms replies of 200–865 bytes from the victim.
3. Run `python3 shell_session_hunter.py lesson27_shells_interactive.pcapng` to automatically classify all 4 streams (3 malicious shells flagged, 1 baseline HTTPS stream `CLEAN`).
