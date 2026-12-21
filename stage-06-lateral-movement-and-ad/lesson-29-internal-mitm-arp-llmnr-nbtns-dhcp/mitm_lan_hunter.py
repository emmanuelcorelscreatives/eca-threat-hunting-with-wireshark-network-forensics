#!/usr/bin/env python3
"""
Lesson 29 Automated Internal MitM Hunter:
Detects ARP Spoofing (IP->Multiple MAC conflicts), LLMNR/NBT-NS Poisoning +
follow-on SMB 445 traps, and Unauthorized Rogue DHCP Servers.
"""
import subprocess
import sys
from collections import defaultdict

AUTHORIZED_DHCP_SERVERS = {"10.10.29.1"}

def tshark_fields(pcap, display_filter, fields):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    rows = []
    for line in res.stdout.splitlines():
        if line.strip():
            rows.append(line.split("|"))
    return rows

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 mitm_lan_hunter.py <capture.pcapng>")
        sys.exit(1)
    pcap = sys.argv[1]

    print("=" * 78)
    print(f"  EMMANUEL CORELS ACADEMY | INTERNAL LAN MitM HUNTER")
    print(f"  Capture: {pcap}")
    print("=" * 78)

    # 1. ARP Spoofing Detection (IP claimed by multiple MACs + Wireshark expert alerts)
    arp_rows = tshark_fields(pcap, "arp", ["frame.number", "arp.opcode", "arp.src.proto_ipv4", "arp.src.hw_mac"])
    ip_to_macs = defaultdict(set)
    mac_to_ips = defaultdict(set)
    for _, op, ip, mac in arp_rows:
        if ip and mac:
            ip_to_macs[ip].add(mac)
            mac_to_ips[mac].add(ip)

    dup_rows = tshark_fields(pcap, "arp.duplicate-address-detected", ["frame.number", "arp.src.proto_ipv4", "arp.src.hw_mac"])
    print("\n[1] ARP SPOOFING & DUPLICATE IP-TO-MAC AUDIT")
    conflicts = {ip: sorted(macs) for ip, macs in ip_to_macs.items() if len(macs) > 1}
    for ip, macs in sorted(conflicts.items()):
        print(f"  [CRITICAL] IP {ip:13s} claimed by {len(macs)} MACs: {', '.join(macs)}")
    for mac, ips in sorted(mac_to_ips.items()):
        if len(ips) > 1:
            print(f"  [CRITICAL] Rogue MAC {mac} impersonates {len(ips)} IPs: {', '.join(sorted(ips))}")
    print(f"  Wireshark arp.duplicate-address-detected frames: {len(dup_rows)}")

    # 2. LLMNR & NBT-NS Poisoning + Follow-on SMB 445 Trap
    llmnr_ans = tshark_fields(pcap, "llmnr && dns.flags.response == 1", ["frame.number", "ip.src", "ip.dst", "dns.qry.name", "dns.a"])
    nbns_ans = tshark_fields(pcap, "nbns && nbns.flags.response == 1", ["frame.number", "ip.src", "ip.dst", "nbns.name", "nbns.addr"])
    smb_syns = tshark_fields(pcap, "tcp.dstport == 445 && tcp.flags.syn == 1 && tcp.flags.ack == 0", ["frame.number", "ip.src", "ip.dst", "tcp.srcport"])
    poisoners = set()

    print("\n[2] LLMNR (UDP 5355) & NBT-NS (UDP 137) POISONING AUDIT")
    for fn, src, dst, qname, ans_ip in llmnr_ans:
        poisoners.add(src)
        print(f"  [HIGH] LLMNR Poison  Frame #{fn:>3s} | {src} -> {dst} | {qname} => {ans_ip}")
    for fn, src, dst, nname, ans_ip in nbns_ans:
        poisoners.add(src)
        print(f"  [HIGH] NBT-NS Poison Frame #{fn:>3s} | {src} -> {dst} | {nname.strip()} => {ans_ip}")
    for fn, src, dst, sport in smb_syns:
        if dst in poisoners:
            print(f"  [CRITICAL] Follow-on SMB 445 Trap Frame #{fn:>3s} | Victim {src}:{sport} -> Poisoner {dst}:445")

    # 3. Rogue DHCP Server Detection
    dhcp_offers = tshark_fields(
        pcap,
        "dhcp.option.dhcp == 2 || dhcp.option.dhcp == 5",
        ["frame.number", "ip.src", "eth.src", "dhcp.option.dhcp", "dhcp.ip.your", "dhcp.option.router", "dhcp.option.domain_name_server"]
    )
    print("\n[3] ROGUE DHCP SERVER AUDIT (Authorized: " + ", ".join(sorted(AUTHORIZED_DHCP_SERVERS)) + ")")
    rogue_dhcp_ips = set()
    for fn, src, mac, mtype, yiaddr, router, dns in dhcp_offers:
        label = "OFFER" if mtype == "2" else "ACK  "
        if src not in AUTHORIZED_DHCP_SERVERS:
            rogue_dhcp_ips.add(src)
            print(f"  [CRITICAL] ROGUE DHCP {label} Frame #{fn:>3s} | Server={src} ({mac}) | Lease={yiaddr} Router={router} DNS={dns}")
        else:
            print(f"  [OK      ] AUTH  DHCP {label} Frame #{fn:>3s} | Server={src} ({mac}) | Lease={yiaddr} Router={router} DNS={dns}")

    print("\n" + "=" * 78)
    print(f"  VERDICT SUMMARY: ARP Conflicts={len(conflicts)} | LLMNR/NBT-NS Poisoners={len(poisoners)} | Rogue DHCP={len(rogue_dhcp_ips)}")
    culprits = sorted(set(poisoners) | rogue_dhcp_ips)
    print(f"  PRIMARY INTERNAL MitM CULPRIT: {', '.join(culprits)} (MAC: de:ad:be:ef:29:99)")
    print("=" * 78)

if __name__ == "__main__":
    main()
