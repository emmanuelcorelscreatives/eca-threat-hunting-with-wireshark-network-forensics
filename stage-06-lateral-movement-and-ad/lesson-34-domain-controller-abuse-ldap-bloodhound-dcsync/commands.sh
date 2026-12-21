#!/usr/bin/env bash
# Lesson 34: Hunting Domain Controller Abuse: LDAP Enumeration, BloodHound Noise & DCSync
# Emmanuel Corels Academy - Threat Hunting & Network Forensics with Wireshark Mastery
set -euo pipefail
PCAP="${1:-lesson34_dc_abuse_dcsync.pcapng}"

echo "=== Capture Integrity & Malformed Frame Check ==="
capinfos -c -s -u "$PCAP" 2>/dev/null || true
echo -n "Malformed frames: "
tshark -r "$PCAP" -Y '_ws.malformed' 2>/dev/null | wc -l

echo ""
echo "=== Lab 1.1: LDAP Search Requests (Baseline vs Attacker Recon Burst) ==="
tshark -r "$PCAP" -Y 'ldap.protocolOp == 3' -T fields \
  -e frame.number -e ip.src -e ip.dst -e ldap.baseObject \
  -e ldap.attributeDesc -e ldap.assertionValue -e ldap.present -e ldap.type -e ldap.matchValue 2>/dev/null

echo ""
echo "=== Lab 1.2: Requested LDAP Attributes (nTSecurityDescriptor ACL Hunting) ==="
tshark -r "$PCAP" -Y 'ldap.protocolOp == 3' -T fields \
  -e frame.number -e ip.src -e ldap.AttributeDescription 2>/dev/null

echo ""
echo "=== Lab 1.3: Bulk LDAP Search Result Entries per Client ==="
tshark -r "$PCAP" -Y 'ldap.protocolOp == 4' -T fields -e ip.dst 2>/dev/null | sort | uniq -c | sort -nr

echo ""
echo "=== Lab 2.1: BloodHound / SharpHound Multi-Host RPC Fan-Out (SAMR / LSARPC / SRVSVC) ==="
tshark -r "$PCAP" -Y 'dcerpc.cn_bind_to_uuid == 12345778-1234-abcd-ef00-0123456789ac || dcerpc.cn_bind_to_uuid == 12345778-1234-abcd-ef00-0123456789ab || dcerpc.cn_bind_to_uuid == 4b324fc8-1670-01d3-1278-5a47bf6ee188' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e dcerpc.cn_bind_to_uuid 2>/dev/null

echo ""
echo "=== Lab 2.2: DRSUAPI Replication Binds (Authorized DC02 vs Non-DC Workstation) ==="
tshark -r "$PCAP" -Y 'dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2' \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.dstport -e tcp.stream 2>/dev/null

echo ""
echo "=== Lab 2.3: DRSUAPI Operations (DsBind=0, DsCrackNames=12, DsGetNCChanges=3) ==="
tshark -r "$PCAP" -Y 'drsuapi && dcerpc.pkt_type == 0' \
  -T fields -e frame.number -e ip.src -e ip.dst -e tcp.dstport -e dcerpc.opnum -e _ws.col.info 2>/dev/null

echo ""
echo "=== Lab 2.4: Target Accounts Resolved via DsCrackNames (opnum 12) ==="
tshark -r "$PCAP" -Y 'drsuapi && dcerpc.opnum == 12 && dcerpc.pkt_type == 0' \
  -T fields -e frame.number -e ip.src -e ip.dst -e drsuapi.drsuapi_DsNameString.str 2>/dev/null
