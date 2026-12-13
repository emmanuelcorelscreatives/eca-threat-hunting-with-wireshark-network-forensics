# Test against benign and suspicious cases

On Ubuntu, open the five case working copies separately in Wireshark. Use `proposal.json` unchanged, compare expected results with the supplied proxy records, and record packet citations separately. The cases and authorization labels are authored exercise inputs, not packet-derived authorization or measurements of the previous lesson’s proposed rule.

Start with [setup.md](setup.md), complete [worksheet.md](worksheet.md), then compare with [answer-guide.md](answer-guide.md). Inputs include five separate case originals in PCAPNG format, the combined `practice.pcap`, four synthetic proxy records, a manifest with actual hashes and case-scoped filters, a blank matrix, and the unchanged proposal. `captures-and-logs.zip` packages the inputs; the complete lesson kit additionally contains the deterministic builder/specification, verified outputs and answer key. No network traffic is sent.

The learner workflow uses Ubuntu. `execution-proof.json` records the supplied Ubuntu 24.04 TShark and Capinfos 4.4.0 executions; it does not establish new learner observations.