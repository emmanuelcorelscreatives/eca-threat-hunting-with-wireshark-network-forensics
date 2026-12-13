# Follow Streams Without Losing Context

Start with `tcp.pcap` in Wireshark on Ubuntu, then use the separate `udp.pcap` for the UDP comparison. Keep the worksheet open while you inspect combined content, each direction, and Hex. Test Close and Back, check the filter bar, then return to packet timing and surrounding context. Each practice file has its own stream index; no network traffic is sent.

Download and extract the whole ZIP. Keep every file in one directory. Requirements: Python 3.11+, Wireshark desktop with matching TShark and capinfos 4.4 or later. Actual included execution evidence uses Ubuntu native Wireshark/TShark 4.4.0. Other platforms may place controls differently; verify visible states.

Start with setup.md, fill worksheet.md, then compare with answer-guide.md. tcp.pcap and udp.pcap are ready to open. offline-builder.py and the two JSON specifications reproduce them with the Python standard library. CLI logs, execution receipts and actual native screenshots are included. This package makes no claim about a real person, process, application response or incident.
