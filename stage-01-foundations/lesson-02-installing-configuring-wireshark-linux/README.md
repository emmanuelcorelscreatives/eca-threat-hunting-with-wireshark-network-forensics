# Lesson 2 · Installing & Configuring Wireshark + tshark Safely on Linux (Interfaces & Capture Permissions)

**Course:** Threat Hunting & Network Forensics with Wireshark
**Stage:** Stage 1 · Beginner Foundations (Lesson 2 of 44)
**Instructor:** Emmanuel Corels · Emmanuel Corels Academy

## What this lesson teaches
- Why SOC analysts **never run the Wireshark GUI as root**: dissectors parse untrusted, possibly attacker-crafted packets, so a dissector bug running as root means full compromise of the analysis machine (principle of least privilege).
- How Linux lets a normal user capture packets safely: the small helper **dumpcap** carries the narrow capabilities `cap_net_raw,cap_net_admin`, while Wireshark and tshark stay unprivileged (the "armored mailroom clerk behind a glovebox window").
- Verifying the install: versions, `dumpcap` location, ownership, permissions, capabilities, and group membership.
- Safe setup on Debian/Ubuntu: `apt install wireshark tshark`, `dpkg-reconfigure wireshark-common` (answer **Yes**), `usermod -aG wireshark $USER`, then log out and back in.
- Listing capture interfaces with `tshark -D` and `ip -br link`, and why interface choice matters (`enp0s3`/`eth0`, `any`, `lo`).
- Running a real non-root capture on loopback with `tshark -i lo -c 8 -w ...pcapng`, inspecting it with `tshark -r` and `capinfos`, and opening it in the Wireshark GUI as a normal user.
- The Wireshark start screen and Capture Options (Ctrl+K) interface list.
- Operational security: Preferences → Name Resolution → keep **Resolve network IP addresses** unchecked when analysing hostile PCAPs, so Wireshark never sends DNS lookups for indicators of compromise to an attacker's DNS server.

## Files in this folder
| File | Purpose |
|---|---|
| `commands.sh` | Every command demonstrated in the lesson, in order, with comments |
| `setup_wireshark_nonroot.sh` | One-shot Debian/Ubuntu setup for safe non-root capture (run with sudo) |
| `lesson02_loopback_capture.pcapng` | The 8-packet loopback ICMP capture recorded in the lesson as the unprivileged user `corels` |
| `safe_capture_checklist.md` | The five-point safe capture checklist from the lesson |
| `practice_lab.md` | Hands-on practice lab with tasks and expected results |

## Lab safety
Capture only on systems and networks you own or are explicitly authorized to monitor. Never launch the Wireshark GUI with `sudo`.
