#!/usr/bin/env bash
# Stage 4 · Lesson 18 — Analyzing Drive-By Downloads, Staged Payloads & Suspicious HTTP Objects
# Emmanuel Corels Academy — Threat Hunting & Network Forensics with Wireshark Mastery
set +H
PCAP="lesson18_driveby_payloads.pcap"

# Lab 1: Scope PCAP, Map DNS, Trace Referer Chains & User-Agent Pivot
capinfos -c -s -u -a -e "$PCAP"
tshark -r "$PCAP" -Y 'dns.flags.response == 1' -T fields -E header=y -E separator='|' -e frame.number -e ip.dst -e dns.qry.name -e dns.a
tshark -r "$PCAP" -Y 'http.request' -T fields -E header=y -E separator='|' -e frame.number -e ip.src -e ip.dst -e http.host -e http.request.uri -e http.referer -e http.user_agent
tshark -r "$PCAP" -Y 'ip.src == 192.168.80.104 && http.request' -T fields -E header=y -E separator='|' -e frame.number -e frame.time_relative -e http.host -e http.request.uri -e http.referer -e http.user_agent
tshark -r "$PCAP" -Y 'http.response' -T fields -E header=y -E separator='|' -e frame.number -e ip.src -e ip.dst -e http.response.code -e http.content_type -e http.content_length

# Lab 2: Safe HTTP Object Carving & Stager Inspection
rm -rf carved
tshark -r "$PCAP" -q --export-objects 'http,carved' && ls -la carved
cat carved/cloud-trends.html
cat carved/loader.js
cat carved/stage2_dropper.ps1

# Lab 3: MIME-Type Spoofing Detection (Magic Bytes) & SHA-256 Hashing
file carved/*
od -Ax -tx1z -N 48 carved/site_icon.png
od -Ax -tx1z -N 160 carved/banner_logo.png
sha256sum carved/*
