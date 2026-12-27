# Threat Hunting & Network Forensics with Wireshark Mastery

> **Copy-Pasteable Filters, TShark Commands & Line-by-Line Analysis Guide:** Read [COMMANDS_AND_CODE_GUIDE.md](./COMMANDS_AND_CODE_GUIDE.md) for every exact BPF filter, Wireshark display filter, `tshark` command, and protocol explanation across all 8 stages (44 lessons) so you never have to retype filters from video.


**Instructor:** Emmanuel Corels · **Emmanuel Corels Academy** · [www.emmanuelcorels.com](https://www.emmanuelcorels.com)

*Beginner-to-Advanced Packet Analysis, Attack Pattern Recognition, C2 Detection, Lateral Movement & Real-World SOC Incident Response*

## Course Overview

This repository holds the official, lesson-by-lesson downloadable resources for **Threat Hunting & Network Forensics with Wireshark Mastery** by **Emmanuel Corels**. It takes you from beginner packet analysis to advanced SOC threat hunting and incident response across **8 stages and 44 hands-on lessons**.

Each lesson folder contains the exact resources demonstrated in that lesson, which may include:

- `README.md`: lesson summary, objectives, and file guide
- `commands.sh`: the exact Wireshark, TShark, and shell commands demonstrated in the lesson
- Lab capture files (`.pcap` / `.pcapng`): synthetic lab traffic to investigate
- Python hunter and generator scripts, Lua dissectors, cheat sheets, filter lists, practice labs, and, for case studies, ground-truth outputs and IR reports

## Repository Layout

```text
.
├── README.md
├── LICENSE
├── .gitignore
├── stage-01-foundations/    (Lessons 01–06)
│   ├── lesson-01-how-packet-analysis-works/
│   ├── lesson-02-installing-configuring-wireshark-linux/
│   ├── lesson-03-mastering-wireshark-workspace/
│   ├── lesson-04-capture-vs-display-filters/
│   ├── lesson-05-reading-tcp-like-a-pro/
│   └── lesson-06-core-protocols-arp-icmp-dhcp-dns-udp/
├── stage-02-workbench/    (Lessons 07–11)
│   ├── lesson-07-custom-soc-forensics-profile/
│   ├── lesson-08-hypothesis-driven-threat-hunting-mitre/
│   ├── lesson-09-rapid-triage-wireshark-statistics/
│   ├── lesson-10-slicing-managing-large-pcaps/
│   └── lesson-11-command-line-hunting-tshark/
├── stage-03-reconnaissance-scanning-enumeration/    (Lessons 12–16)
│   ├── lesson-12-spotting-network-discovery/
│   ├── lesson-13-detecting-port-scans/
│   ├── lesson-14-service-fingerprinting-vuln-scanners/
│   ├── lesson-15-web-reconnaissance-directory-bruteforce/
│   └── lesson-16-password-spraying-bruteforce-ssh-ftp-http/
├── stage-04-initial-access-web-encrypted/    (Lessons 17–22)
│   ├── lesson-17-malicious-email-phishing-redirect-chains/
│   ├── lesson-18-drive-by-downloads-staged-payloads/
│   ├── lesson-19-web-application-attacks-sqli-xss-webshells/
│   ├── lesson-20-decrypting-https-tls-sslkeylogfile/
│   ├── lesson-21-hunting-encrypted-traffic-without-decryption/
│   └── lesson-22-ja3-ja3s-ja4-fingerprinting/
├── stage-05-c2-and-covert-channels/    (Lessons 23–28)
│   ├── lesson-23-identifying-beaconing-behavior/
│   ├── lesson-24-hunting-http-https-c2-frameworks/
│   ├── lesson-25-detecting-dns-tunneling-c2/
│   ├── lesson-26-uncovering-icmp-tunneling-non-standard-protocols/
│   ├── lesson-27-reverse-shells-bind-shells-interactive-sessions/
│   └── lesson-28-lotl-c2-socks-proxies-tor-vpn-evasion/
├── stage-06-lateral-movement-and-ad/    (Lessons 29–34)
│   ├── lesson-29-internal-mitm-arp-llmnr-nbtns-dhcp/
│   ├── lesson-30-smb-enumeration-admin-shares-psexec/
│   ├── lesson-31-ntlm-relay-pass-the-hash-credential-theft/
│   ├── lesson-32-kerberos-forensics-kerberoasting-asrep/
│   ├── lesson-33-rdp-winrm-wmi-ssh-pivoting/
│   └── lesson-34-domain-controller-abuse-ldap-bloodhound-dcsync/
├── stage-07-exfiltration-carving-and-automation/    (Lessons 35–39)
│   ├── lesson-35-carving-malware-scripts-documents/
│   ├── lesson-36-high-volume-low-and-slow-exfiltration/
│   ├── lesson-37-exfiltration-dns-icmp-cloud-apis/
│   ├── lesson-38-automating-threat-hunts-python-tshark-pyshark/
│   └── lesson-39-custom-lua-dissectors-suricata-zeek-correlation/
└── stage-08-incident-response-and-case-studies/    (Lessons 40–44)
    ├── lesson-40-end-to-end-soc-ir-workflow/
    ├── lesson-41-case-study-1-phishing-dropper-http-c2/
    ├── lesson-42-case-study-2-web-shell-pivot-credential-harvesting/
    ├── lesson-43-case-study-3-ransomware-precursor-hunt/
    └── lesson-44-capstone-multi-stage-enterprise-breach/
```

## Quickstart: Lab Setup

**Requirements**

- **Wireshark 4.x** (GUI) and **TShark** (command line)
- **tcpdump**, **capinfos**, **editcap**, and **mergecap** (included with the Wireshark/tcpdump packages)
- **Python 3** with **Scapy** (`pip install scapy`) for the generator and hunter scripts; a few lessons also use `pyshark`
- Ubuntu/Debian Linux is used throughout the course (Windows and macOS work for analysis too)

**1. Install the tools (Ubuntu/Debian)**

```bash
sudo apt update
sudo apt install -y wireshark tshark tcpdump python3 python3-pip
python3 -m pip install scapy        # add --break-system-packages on Ubuntu 24.04 if needed, or use a venv
wireshark --version && tshark --version
```

**2. Clone this repository**

```bash
git clone https://github.com/emmanuelcorelscreatives/eca-threat-hunting-with-wireshark-network-forensics.git
cd eca-threat-hunting-with-wireshark-network-forensics
```

**3. Open a lesson and follow along**

```bash
cd stage-01-foundations/lesson-01-how-packet-analysis-works
cat README.md
wireshark lesson01_encapsulation_soc.pcap &
bash commands.sh        # or copy commands one at a time while you watch the lesson
```

Most generator scripts write their capture next to the script itself, so you can regenerate a lab with `python3 generate_lab_pcap.py` (see each lesson README for the exact script name).

## Syllabus: 8 Stages, 44 Lessons

| Stage | Lesson | Title | Resources |
|---|---|---|---|
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 01 | How Packet Analysis Works: OSI & TCP/IP Layers, Encapsulation & SOC Visibility | [lesson-01-how-packet-analysis-works](stage-01-foundations/lesson-01-how-packet-analysis-works/) |
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 02 | Installing & Configuring Wireshark + tshark Safely on Linux (Interfaces & Capture Permissions) | [lesson-02-installing-configuring-wireshark-linux](stage-01-foundations/lesson-02-installing-configuring-wireshark-linux/) |
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 03 | Mastering the Wireshark Workspace: Packet List, Details, Bytes & Time Display Modes | [lesson-03-mastering-wireshark-workspace](stage-01-foundations/lesson-03-mastering-wireshark-workspace/) |
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 04 | Capture Filters (BPF) vs. Display Filters: Cutting Noise Before and After Capture | [lesson-04-capture-vs-display-filters](stage-01-foundations/lesson-04-capture-vs-display-filters/) |
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 05 | Reading TCP Like a Pro: Handshakes, Flags, Retransmissions, Resets & Stream Reassembly | [lesson-05-reading-tcp-like-a-pro](stage-01-foundations/lesson-05-reading-tcp-like-a-pro/) |
| Stage 1 — Beginner Foundations: Wireshark, Packet Capture & Networking Essentials | 06 | Core Protocols Every Analyst Must Know Cold: ARP, ICMP, DHCP, DNS & UDP | [lesson-06-core-protocols-arp-icmp-dhcp-dns-udp](stage-01-foundations/lesson-06-core-protocols-arp-icmp-dhcp-dns-udp/) |
| Stage 2 — Building a Professional Threat Hunting Workbench | 07 | Building a Custom SOC Forensics Profile: Columns, Coloring Rules & Filter Buttons | [lesson-07-custom-soc-forensics-profile](stage-02-workbench/lesson-07-custom-soc-forensics-profile/) |
| Stage 2 — Building a Professional Threat Hunting Workbench | 08 | Hypothesis-Driven Threat Hunting Methodologies & Mapping Network Traffic to MITRE ATT&CK | [lesson-08-hypothesis-driven-threat-hunting-mitre](stage-02-workbench/lesson-08-hypothesis-driven-threat-hunting-mitre/) |
| Stage 2 — Building a Professional Threat Hunting Workbench | 09 | Rapid Triage with Wireshark Statistics: Protocol Hierarchy, Conversations & Endpoints | [lesson-09-rapid-triage-wireshark-statistics](stage-02-workbench/lesson-09-rapid-triage-wireshark-statistics/) |
| Stage 2 — Building a Professional Threat Hunting Workbench | 10 | Slicing & Managing Large PCAPs with capinfos, editcap, mergecap & Ring Buffers | [lesson-10-slicing-managing-large-pcaps](stage-02-workbench/lesson-10-slicing-managing-large-pcaps/) |
| Stage 2 — Building a Professional Threat Hunting Workbench | 11 | Command-Line Threat Hunting with tshark: Field Extraction, Aggregations & Fast IOC Sweeps | [lesson-11-command-line-hunting-tshark](stage-02-workbench/lesson-11-command-line-hunting-tshark/) |
| Stage 3 — Reconnaissance, Scanning & Enumeration Detection | 12 | Spotting Network Discovery: ARP Sweeps, ICMP Ping Sweeps & Local Subnet Mapping | [lesson-12-spotting-network-discovery](stage-03-reconnaissance-scanning-enumeration/lesson-12-spotting-network-discovery/) |
| Stage 3 — Reconnaissance, Scanning & Enumeration Detection | 13 | Detecting Port Scans: TCP SYN, Connect, FIN/Xmas, NULL & UDP Scan Signatures | [lesson-13-detecting-port-scans](stage-03-reconnaissance-scanning-enumeration/lesson-13-detecting-port-scans/) |
| Stage 3 — Reconnaissance, Scanning & Enumeration Detection | 14 | Service Fingerprinting, Banner Grabbing & Automated Vulnerability Scanner Noise | [lesson-14-service-fingerprinting-vuln-scanners](stage-03-reconnaissance-scanning-enumeration/lesson-14-service-fingerprinting-vuln-scanners/) |
| Stage 3 — Reconnaissance, Scanning & Enumeration Detection | 15 | Web Reconnaissance & Directory Brute-Forcing (HTTP Status Patterns, User-Agents & Timing) | [lesson-15-web-reconnaissance-directory-bruteforce](stage-03-reconnaissance-scanning-enumeration/lesson-15-web-reconnaissance-directory-bruteforce/) |
| Stage 3 — Reconnaissance, Scanning & Enumeration Detection | 16 | Detecting Password Spraying & Brute-Force Attacks Over SSH, FTP & HTTP Auth | [lesson-16-password-spraying-bruteforce-ssh-ftp-http](stage-03-reconnaissance-scanning-enumeration/lesson-16-password-spraying-bruteforce-ssh-ftp-http/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 17 | Investigating Malicious Email Delivery & Phishing Redirect Chains in PCAPs | [lesson-17-malicious-email-phishing-redirect-chains](stage-04-initial-access-web-encrypted/lesson-17-malicious-email-phishing-redirect-chains/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 18 | Analyzing Drive-By Downloads, Staged Payloads & Suspicious HTTP Objects | [lesson-18-drive-by-downloads-staged-payloads](stage-04-initial-access-web-encrypted/lesson-18-drive-by-downloads-staged-payloads/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 19 | Hunting Web Application Attacks: SQL Injection, XSS, Command Injection & Web Shells | [lesson-19-web-application-attacks-sqli-xss-webshells](stage-04-initial-access-web-encrypted/lesson-19-web-application-attacks-sqli-xss-webshells/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 20 | Decrypting HTTPS/TLS Traffic Legally with SSLKEYLOGFILE & Server Keys | [lesson-20-decrypting-https-tls-sslkeylogfile](stage-04-initial-access-web-encrypted/lesson-20-decrypting-https-tls-sslkeylogfile/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 21 | Hunting Inside Encrypted Traffic Without Decryption: TLS Handshakes, SNI & Certificate Anomalies | [lesson-21-hunting-encrypted-traffic-without-decryption](stage-04-initial-access-web-encrypted/lesson-21-hunting-encrypted-traffic-without-decryption/) |
| Stage 4 — Initial Access, Web Attacks & Encrypted Traffic Forensics | 22 | JA3, JA3S & JA4 Fingerprinting: Profiling Malware Clients & Rogue TLS Servers | [lesson-22-ja3-ja3s-ja4-fingerprinting](stage-04-initial-access-web-encrypted/lesson-22-ja3-ja3s-ja4-fingerprinting/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 23 | Identifying Beaconing Behavior: Interval Analysis, Jitter, Payload Sizes & I/O Graphs | [lesson-23-identifying-beaconing-behavior](stage-05-c2-and-covert-channels/lesson-23-identifying-beaconing-behavior/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 24 | Hunting HTTP/HTTPS C2 Frameworks: Malleable Profiles, Cookie Abuse & Anomalous Headers | [lesson-24-hunting-http-https-c2-frameworks](stage-05-c2-and-covert-channels/lesson-24-hunting-http-https-c2-frameworks/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 25 | Detecting DNS Tunneling & DNS C2: High-Entropy Subdomains, TXT Records & Query Spikes | [lesson-25-detecting-dns-tunneling-c2](stage-05-c2-and-covert-channels/lesson-25-detecting-dns-tunneling-c2/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 26 | Uncovering ICMP Tunneling, Ping-Data Payloads & Non-Standard Protocol Abuse | [lesson-26-uncovering-icmp-tunneling-non-standard-protocols](stage-05-c2-and-covert-channels/lesson-26-uncovering-icmp-tunneling-non-standard-protocols/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 27 | Reverse Shells, Bind Shells & Interactive Attacker Sessions Over Cleartext & TLS | [lesson-27-reverse-shells-bind-shells-interactive-sessions](stage-05-c2-and-covert-channels/lesson-27-reverse-shells-bind-shells-interactive-sessions/) |
| Stage 5 — Command-and-Control (C2) & Covert Channel Detection | 28 | Hunting Living-off-the-Land C2, Rogue SOCKS Proxies & Tor/VPN Evasion Traffic | [lesson-28-lotl-c2-socks-proxies-tor-vpn-evasion](stage-05-c2-and-covert-channels/lesson-28-lotl-c2-socks-proxies-tor-vpn-evasion/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 29 | Detecting Internal MitM: ARP Spoofing, LLMNR/NBT-NS Poisoning & Rogue DHCP | [lesson-29-internal-mitm-arp-llmnr-nbtns-dhcp](stage-06-lateral-movement-and-ad/lesson-29-internal-mitm-arp-llmnr-nbtns-dhcp/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 30 | Hunting SMB Enumeration, Admin Shares (ADMIN$, C$, IPC$) & PsExec Execution | [lesson-30-smb-enumeration-admin-shares-psexec](stage-06-lateral-movement-and-ad/lesson-30-smb-enumeration-admin-shares-psexec/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 31 | Spotting NTLM Relay, Pass-the-Hash & Credential Theft Artifacts on the Wire | [lesson-31-ntlm-relay-pass-the-hash-credential-theft](stage-06-lateral-movement-and-ad/lesson-31-ntlm-relay-pass-the-hash-credential-theft/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 32 | Kerberos Forensics: Detecting Kerberoasting, AS-REP Roasting & Ticket Anomalies | [lesson-32-kerberos-forensics-kerberoasting-asrep](stage-06-lateral-movement-and-ad/lesson-32-kerberos-forensics-kerberoasting-asrep/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 33 | Investigating RDP, WinRM, WMI & SSH Pivoting Across Internal Segments | [lesson-33-rdp-winrm-wmi-ssh-pivoting](stage-06-lateral-movement-and-ad/lesson-33-rdp-winrm-wmi-ssh-pivoting/) |
| Stage 6 — Lateral Movement, Active Directory & Internal Network Attacks | 34 | Hunting Domain Controller Abuse: LDAP Enumeration, BloodHound Noise & DCSync Traffic | [lesson-34-domain-controller-abuse-ldap-bloodhound-dcsync](stage-06-lateral-movement-and-ad/lesson-34-domain-controller-abuse-ldap-bloodhound-dcsync/) |
| Stage 7 — Data Exfiltration Analysis, Payload Carving & Automation | 35 | Carving Malware, Scripts & Stolen Documents from HTTP, SMB, FTP & SMTP Streams | [lesson-35-carving-malware-scripts-documents](stage-07-exfiltration-carving-and-automation/lesson-35-carving-malware-scripts-documents/) |
| Stage 7 — Data Exfiltration Analysis, Payload Carving & Automation | 36 | Detecting High-Volume & Low-and-Slow Data Exfiltration (Asymmetric Flows & Bytes-Out Ratios) | [lesson-36-high-volume-low-and-slow-exfiltration](stage-07-exfiltration-carving-and-automation/lesson-36-high-volume-low-and-slow-exfiltration/) |
| Stage 7 — Data Exfiltration Analysis, Payload Carving & Automation | 37 | Exfiltration Over DNS, ICMP & Cloud Storage APIs: Spotting Disguised Uploads | [lesson-37-exfiltration-dns-icmp-cloud-apis](stage-07-exfiltration-carving-and-automation/lesson-37-exfiltration-dns-icmp-cloud-apis/) |
| Stage 7 — Data Exfiltration Analysis, Payload Carving & Automation | 38 | Automating Threat Hunts with Python (tshark/pyshark) & Custom IOC Scanners | [lesson-38-automating-threat-hunts-python-tshark-pyshark](stage-07-exfiltration-carving-and-automation/lesson-38-automating-threat-hunts-python-tshark-pyshark/) |
| Stage 7 — Data Exfiltration Analysis, Payload Carving & Automation | 39 | Writing Custom Lua Dissectors & Correlating Wireshark Findings with Suricata/Zeek Alerts | [lesson-39-custom-lua-dissectors-suricata-zeek-correlation](stage-07-exfiltration-carving-and-automation/lesson-39-custom-lua-dissectors-suricata-zeek-correlation/) |
| Stage 8 — Incident Response Workflows & Real-World SOC Case Studies | 40 | End-to-End SOC Incident Response Workflow: Triage, Timeline Reconstruction & Reporting | [lesson-40-end-to-end-soc-ir-workflow](stage-08-incident-response-and-case-studies/lesson-40-end-to-end-soc-ir-workflow/) |
| Stage 8 — Incident Response Workflows & Real-World SOC Case Studies | 41 | Case Study 1: Phishing Link to Malware Dropper & HTTP C2 Takeover (Full PCAP Walkthrough) | [lesson-41-case-study-1-phishing-dropper-http-c2](stage-08-incident-response-and-case-studies/lesson-41-case-study-1-phishing-dropper-http-c2/) |
| Stage 8 — Incident Response Workflows & Real-World SOC Case Studies | 42 | Case Study 2: Exposed Web Server to Web Shell, Internal Pivot & Credential Harvesting | [lesson-42-case-study-2-web-shell-pivot-credential-harvesting](stage-08-incident-response-and-case-studies/lesson-42-case-study-2-web-shell-pivot-credential-harvesting/) |
| Stage 8 — Incident Response Workflows & Real-World SOC Case Studies | 43 | Case Study 3: Ransomware Precursor Hunt — Recon, SMB Lateral Movement & Staged Exfiltration | [lesson-43-case-study-3-ransomware-precursor-hunt](stage-08-incident-response-and-case-studies/lesson-43-case-study-3-ransomware-precursor-hunt/) |
| Stage 8 — Incident Response Workflows & Real-World SOC Case Studies | 44 | Capstone Threat Hunt: Multi-Stage Enterprise Breach Investigation from Raw PCAP to IR Report | [lesson-44-capstone-multi-stage-enterprise-breach](stage-08-incident-response-and-case-studies/lesson-44-capstone-multi-stage-enterprise-breach/) |

## Defensive Ethics & Synthetic Lab Notice

- All captures in this repository are **synthetic lab captures** created for defensive training by Emmanuel Corels Academy. Internal hosts use private **RFC 1918** addresses (for example `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and simulated external or attacker hosts use the **RFC 5737** documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Where well-known public resolver or CDN addresses appear, they represent ordinary benign background traffic.
- Any credentials, keys, tokens, or domains shown inside captures or outputs are **fictitious lab artifacts** planted as indicators of compromise for students to find. None of them are real.
- Use these materials **only for defensive security, education, and authorized investigations**. Only capture or analyze traffic on networks you own or are explicitly authorized to monitor, and follow all applicable laws and organizational policies.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Emmanuel Corels Academy.

---

© 2026 **Emmanuel Corels Academy** · Instructor: **Emmanuel Corels** · [www.emmanuelcorels.com](https://www.emmanuelcorels.com)
