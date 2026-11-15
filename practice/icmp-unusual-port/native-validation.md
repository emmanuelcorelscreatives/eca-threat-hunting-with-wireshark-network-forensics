# Native GUI evidence

Actual isolated Ubuntu24.04 Linux Wireshark4.4.0 runs opened this same synthetic34-frame capture without live capture. Exact source PCAP SHA256 and per-PNG hashes are in native-execution.json.

The images show IPv4 request filtering; IPv6 pair; Follow TCP Stream0 both directions; combined TCP/UDP8443 list; whole-file TCP Conversations at left and horizontally scrolled time columns; expanded frame1 identifier/sequence/data; and expanded frame34 ICMP error/inner IPv4/UDP quote. Follow Stream view includes90 application bytes. Broad Conversations is explicitly not limited to the display filter, two TCP rows9 packets each, stream0 576bytes/start2/duration.16 and stream1 572bytes/start2.8/duration.16. Partial left/right screenshots are complementary; do not infer hidden values from one shot alone.

Frame1 GUI displays big-endian ID6699, sequence1, and also distinct little-endian interpretations; teaching answers use big-endian fields. Frame34 outer ICMP checksum is good; nested quoted UDP checksum is unverified because original UDP data are omitted. CLI/raw verification supports full checksums and exact28-byte quote equality separately; these are not claims that the GUI executed an independent verifier. Decode As was not performed because the visible HTTP exchange is coherent. This recorded author walkthrough does not satisfy a learner-own-capture assignment.
