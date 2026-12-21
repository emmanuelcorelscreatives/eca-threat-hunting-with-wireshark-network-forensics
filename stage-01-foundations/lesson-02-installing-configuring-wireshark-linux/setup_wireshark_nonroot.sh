#!/usr/bin/env bash
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark
# Lesson 2: Install & configure Wireshark + tshark for safe NON-ROOT capture on Debian/Ubuntu.
# Run with: sudo bash setup_wireshark_nonroot.sh
set -euo pipefail

TARGET_USER="${SUDO_USER:-$USER}"

echo "[1/4] Installing Wireshark and tshark..."
apt-get update
# Pre-answer the wireshark-common question: allow non-superusers to capture packets = yes
echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
DEBIAN_FRONTEND=noninteractive apt-get install -y wireshark tshark

echo "[2/4] Ensuring dumpcap has capture capabilities (re-run the question interactively if needed):"
echo "      sudo dpkg-reconfigure wireshark-common   -> answer YES"
setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap
chgrp wireshark /usr/bin/dumpcap
chmod 750 /usr/bin/dumpcap

echo "[3/4] Adding ${TARGET_USER} to the wireshark group..."
usermod -aG wireshark "${TARGET_USER}"

echo "[4/4] Verifying..."
ls -l /usr/bin/dumpcap
getcap /usr/bin/dumpcap
id "${TARGET_USER}"

echo "Done. Log out and log back in (or reboot) so the wireshark group membership takes effect."
echo "Never run the Wireshark GUI with sudo."
