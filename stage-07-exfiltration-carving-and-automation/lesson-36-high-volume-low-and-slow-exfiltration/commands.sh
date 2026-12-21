#!/usr/bin/env bash
# Stage 7 · Lesson 36: Detecting High-Volume & Low-and-Slow Data Exfiltration (Asymmetric Flows)
# Emmanuel Corels Academy | Threat Hunting & Network Forensics with Wireshark Mastery
set +H

# Lab 1: TCP Conversations, Exact IP Endpoints, and 10-Second IO Statistics
ls -lh lesson36_exfiltration_flows.pcapng
tshark -r lesson36_exfiltration_flows.pcapng -q -z conv,tcp
tshark -r lesson36_exfiltration_flows.pcapng -q -z endpoints,ip
tshark -r lesson36_exfiltration_flows.pcapng -q -z 'io,stat,10,BYTES()ip.src==10.50.20.15,BYTES()ip.src==10.50.20.40,BYTES()ip.src==10.50.20.77'

# Lab 2: Exposing the Stealthy 15-Second Low-and-Slow Drip (10.50.20.77 -> 198.51.100.88:8443)
tshark -r lesson36_exfiltration_flows.pcapng -Y 'ip.src == 10.50.20.77 and tcp.len > 0' -T fields -E header=y -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e tcp.len | head -n 22

tshark -r lesson36_exfiltration_flows.pcapng -Y 'ip.src == 10.50.20.77 and tcp.len > 0' -T fields -e frame.time_relative -e tcp.len | awk 'BEGIN{prev=-1; cid=0; print "CHUNK\tSTART_SEC\tDELTA_SEC\tCHUNK_BYTES"} {t=$1+0; b=$2+0; if(prev<0 || (t-prev)>=1.0){ if(cid>0) printf "%d\t%.2f\t\t%s\t\t%d\n", cid, cstart, (cid==1?"-":sprintf("%.2f",cstart-pstart)), cbytes; pstart=cstart; cid++; cstart=t; cbytes=b } else { cbytes+=b } prev=t} END{if(cid>0) printf "%d\t%.2f\t\t%.2f\t\t%d\n", cid, cstart, cstart-pstart, cbytes}'

# Lab 3: Automated Asymmetric Flow & Low-and-Slow Exfiltration Hunter
python3 exfil_ratio_hunter.py lesson36_exfiltration_flows.pcapng
