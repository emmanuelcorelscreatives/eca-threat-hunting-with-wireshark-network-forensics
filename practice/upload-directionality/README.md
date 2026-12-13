# Analyze Upload Patterns and Directionality

On Ubuntu, open `practice.pcap` in Wireshark and compare outbound HTTP request bodies with FTP commands and their separate data flow. Then open `encrypted-session.pcap` separately and use the TLS Decode As step in setup. The HTTP/FTP fixture contains authored packets; the TLS 1.2 file was collected on an owned loopback connection. The two files do not describe one transfer or show sensitive data loss.

Start with [setup.md](setup.md), complete [worksheet.md](worksheet.md), then compare [answer-guide.md](answer-guide.md). [DATA_DICTIONARY.md](DATA_DICTIONARY.md) defines the evidence and limitations. Legacy plan path `materials/stage-19/lesson-02/` maps to this directory. `solution.md` points to the answer guide; `fixture-schema.yaml` documents the builder. No network or private keys are needed to use the downloaded kit.
