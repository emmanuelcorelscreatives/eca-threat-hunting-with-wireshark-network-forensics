#!/usr/bin/env bash
# Lesson 8 — Hypothesis-Driven Threat Hunting & MITRE ATT&CK Commands
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark Mastery

PCAP="${1:-lesson08_mitre_hunt_lab.pcap}"

echo "=== 0. Preview Enterprise Baseline & Mixed Traffic ==="
tshark -C SOC-ThreatHunting -r "$PCAP" | head -n 12

echo "=== 1. Hypothesis 1 — Discovery / Network Service Discovery (T1046) ==="
tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 10.10.20.45 && ip.dst == 10.10.20.10'

echo "=== 2. Hypothesis 2 — Command & Control / Application Layer Protocol: DNS (T1071.004) ==="
tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'dns.qry.name contains "c2-telemetry"'

echo "=== 3. Hypothesis 3 — Lateral Movement / Remote Services: SMB (T1021.002) ==="
tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'tcp.port == 445 && ip.src == 10.10.20.45'

echo "=== 4. Hypothesis 4 — Exfiltration / Exfiltration Over Web Service (T1567) ==="
tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'http.request.method == "POST"'

echo "=== 5. Generate Formatted MITRE ATT&CK Evidence Table ==="
./mitre_evidence_table.sh "$PCAP"
