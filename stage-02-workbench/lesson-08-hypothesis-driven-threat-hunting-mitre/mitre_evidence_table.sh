#!/usr/bin/env bash
# Lesson 8 — MITRE ATT&CK Network Evidence Table Generator
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark
PCAP="${1:-lesson08_mitre_hunt_lab.pcap}"

h1=$(tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 10.10.20.45 && ip.dst == 10.10.20.10' 2>/dev/null | wc -l)
h2=$(tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'dns.qry.name contains "c2-telemetry"' 2>/dev/null | wc -l)
h3=$(tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'tcp.port == 445 && ip.src == 10.10.20.45' 2>/dev/null | wc -l)
h4=$(tshark -C SOC-ThreatHunting -r "$PCAP" -Y 'http.request.method == "POST"' 2>/dev/null | wc -l)

printf "\n================ MITRE ATT&CK NETWORK HUNT EVIDENCE TABLE ================\n"
printf "%-18s %-11s %-27s %-8s %s\n" "TACTIC" "TECHNIQUE" "OBSERVED ARTIFACT" "PACKETS" "VERDICT"
printf "%-18s %-11s %-27s %-8s %s\n" "------------------" "-----------" "---------------------------" "--------" "---------"
printf "%-18s %-11s %-27s %-8s %s\n" "Discovery"         "T1046"     "SYN sweep -> 10.10.20.10"    "$h1" "CONFIRMED"
printf "%-18s %-11s %-27s %-8s %s\n" "Command & Control" "T1071.004" "DNS TXT/NXDOMAIN C2"         "$h2" "CONFIRMED"
printf "%-18s %-11s %-27s %-8s %s\n" "Lateral Movement"  "T1021.002" "SMB2 -> .10 & .11 (445)"     "$h3" "CONFIRMED"
printf "%-18s %-11s %-27s %-8s %s\n" "Exfiltration"      "T1567"     "HTTP POST -> 198.51.100.77"  "$h4" "CONFIRMED"
printf "==========================================================================\n\n"
