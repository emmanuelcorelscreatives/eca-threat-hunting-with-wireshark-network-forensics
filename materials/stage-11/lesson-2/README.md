# Analyze Failed and Partial Connections — complete supplemental lab

Open `failed_partial_synthetic.pcap` in Wireshark on Ubuntu. For cases A–F, compare opening attempts, visible returns, and quoted ICMP packet details before explaining the pattern. The 14 authored practice frames do not establish authorization or intent.

Start with [setup.md](setup.md), complete [worksheet.md](worksheet.md), then compare [answer-guide.md](answer-guide.md). [DATA_DICTIONARY.md](DATA_DICTIONARY.md) describes the CSV plan and synthetic identities. `failed_partial_synthetic.pcap` is the complete 14-frame Ethernet/IPv4/TCP/ICMP practice. The original historical TCP-only subset is not included and must not be confused with this file.

The generator and independent raw-byte verifier use Python's standard library and perform no network operations. The kit includes actual command outputs, execution receipts and four actual Linux Wireshark 4.4 filter screenshots. Screenshots establish only visible filter views, not expanded ICMP quotations, a Windows run. Verbose TShark output and the independent reader establish the quoted bytes. Versions and stderr are retained, including harmless root-user warnings. The Windows installation workflow has not been executed here.

It omits its own hash to avoid recursion. All files are flat in this directory; commands below run from this directory. No older planned `practice/...` directory layout or alias is required.
