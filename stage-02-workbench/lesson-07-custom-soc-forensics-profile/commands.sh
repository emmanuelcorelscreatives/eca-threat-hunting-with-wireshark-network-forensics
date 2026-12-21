#!/usr/bin/env bash
# Lesson 7 — Building a Custom SOC Forensics Profile
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark

# 1. Inspect the custom SOC-ThreatHunting profile directory on Linux
ls -la ~/.config/wireshark/profiles/SOC-ThreatHunting/

# 2. View the 6 one-click display filter toolbar buttons
cat ~/.config/wireshark/profiles/SOC-ThreatHunting/dfilter_buttons

# 3. View the top-priority threat coloring rules (first-match-wins)
head -n 8 ~/.config/wireshark/profiles/SOC-ThreatHunting/colorfilters

# 4. Compare tshark output with stock Default profile vs. SOC-ThreatHunting profile
tshark -r lesson07_soc_workbench_lab.pcap | head -n 10
tshark -C SOC-ThreatHunting -r lesson07_soc_workbench_lab.pcap | head -n 20

# 5. Launch Wireshark GUI in Default vs. SOC-ThreatHunting profile
wireshark -C Default lesson07_soc_workbench_lab.pcap &
wireshark -C SOC-ThreatHunting lesson07_soc_workbench_lab.pcap &

# 6. Package the profile as a team-shareable ZIP archive
python3 -c 'import shutil; shutil.make_archive("SOC-ThreatHunting-profile", "zip", "~/.config/wireshark/profiles", "SOC-ThreatHunting")'
