# Lesson 14: Service Fingerprinting, Banner Grabbing & Automated Vulnerability Scanner Noise

**Course:** Threat Hunting & Network Forensics with Wireshark Mastery  
**Stage:** Stage 3 · Reconnaissance, Scanning & Enumeration Detection  
**Instructor:** Emmanuel Corels | Emmanuel Corels Academy  

## Overview
In this hands-on lab, Emmanuel Corels demonstrates how to detect and dissect service version fingerprinting, multi-protocol banner grabbing (SSH, FTP, SMTP, HTTP), abrupt `0x0014` RST-ACK scanner teardowns, and automated vulnerability scanner bursts (Nikto, Nuclei, Nessus) — including how to isolate a critical buried `HTTP 200 OK` (`/server-status`) inside a wave of `404` and `403` responses.

## Synthetic Lab Dataset (`lesson14_service_fingerprinting.pcap`)
- **Packets:** 204 packets | **Duration:** 10.961 seconds | **Data byte rate:** 1468 bytes/s
- **Target Server:** `192.168.50.10` (SSH :22, FTP :21, SMTP :25, HTTP :80)
- **Baseline Workstation:** `192.168.50.15` (Firefox/128.0 HTTP 200 OK + normal encrypted OpenSSH session)
- **Banner Grabber / Version Fingerprinter:** `192.168.50.99` (`SSH-2.0-Nmap`, FTP `SYST`/`HELP`, SMTP `EHLO nmap.probe`, 3x abrupt `0x0014` RST-ACK teardowns, `Nmap Scripting Engine` HTTP/1.0 GET & OPTIONS)
- **Automated Vulnerability Scanner:** `192.168.50.105` (12 rapid probes at 85ms spacing across `Nikto/2.5.0`, `Nuclei - Open-source project`, and `Nessus SOAP` -> 7x `404 Not Found`, 4x `403 Forbidden`, and **1x buried `200 OK`** on `/server-status` in TCP Stream 11)

## Included Files
- `lesson14_service_fingerprinting.pcap` — 100% synthetic RFC 1918 lab capture
- `generate_lab_pcap.py` — Deterministic Scapy generator script
- `commands.sh` — Exact `capinfos` and `tshark` commands demonstrated in Lesson 14
- `wireshark_display_filters.txt` — Copy-paste Wireshark GUI display filters
- `ground_truth_outputs.txt` — Verified stdout for every lab command

## Lab Safety Note
All traffic in this lab uses 100% synthetic RFC 1918 private addresses (`192.168.50.0/24`) generated locally for educational threat hunting and network forensics practice.
