#!/usr/bin/env bash
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark
# Lesson 2: Installing & Configuring Wireshark + tshark Safely on Linux
# Commands demonstrated in the lesson, in order. Run them one at a time; do not execute this file blindly.

# ---- 1. Verify the tools (as your normal, unprivileged analyst user) ----
wireshark --version          # Wireshark 4.4.19, compiled with POSIX capabilities for Linux
tshark --version             # same release; tshark and Wireshark share the same dissectors

# ---- 2. Find and inspect the capture helper dumpcap ----
which dumpcap                # /usr/bin/dumpcap
ls -l /usr/bin/dumpcap       # owned by root, group wireshark, executable only by root and the wireshark group
getcap /usr/bin/dumpcap      # /usr/bin/dumpcap cap_net_admin,cap_net_raw=eip
id                           # confirm your user is in the "wireshark" group

# ---- 3. Safe setup on a fresh Debian/Ubuntu system (needs sudo) ----
sudo apt install wireshark tshark
sudo dpkg-reconfigure wireshark-common     # "Should non-superusers be able to capture packets?" -> Yes
sudo usermod -aG wireshark $USER           # then log out and log back in
# Or run the bundled script:  sudo bash setup_wireshark_nonroot.sh

# ---- 4. List capture interfaces ----
tshark -D                    # interfaces dumpcap can open for you: enp0s3, any, lo, ...
ip -br link                  # kernel interfaces in brief: lo, enp0s3, docker0

# ---- 5. Real non-root capture on loopback ----
# Terminal 1:
tshark -q -i lo -f icmp -c 8 -w lesson02_loopback_capture.pcapng
# Terminal 2 (generate clean local test traffic):
ping -c 4 127.0.0.1

# ---- 6. Inspect the capture ----
ls -l
tshark -r lesson02_loopback_capture.pcapng
capinfos lesson02_loopback_capture.pcapng   # pcapng, interface lo, 8 packets

# ---- 7. Open it in the Wireshark GUI (never with sudo) ----
wireshark lesson02_loopback_capture.pcapng &

# ---- 8. GUI safety hardening ----
# Capture > Options (Ctrl+K): review interfaces, link-layer header, promiscuous mode, capture filter
# Edit > Preferences > Name Resolution: keep "Resolve network IP addresses" UNCHECKED for hostile PCAPs
