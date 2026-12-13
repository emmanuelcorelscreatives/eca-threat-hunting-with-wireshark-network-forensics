# Establish Normal Windows Network Relationships — supplemental lab

On Ubuntu, open `synthetic-smb-relationships.pcapng` in Wireshark and compare visible Tree Connect requests and responses with the supplied Windows asset roles. The authored packets contain TCP openings and Tree Connect exchanges, but no negotiation, authentication, file content, session teardown, process, or identity evidence. A decoded success describes this practice exchange, not real access authorization.

Keep every kit file together. Start with setup.md, complete worksheet.md, then compare answer-guide.md. The canonical planned Academy location is `practice/windows-normal-relationships/`; use its README and complete ZIP as supplied by the course.

The hypothetical WS-ALPHA, FS-TEAM, MGMT-OPS and WS-BRAVO mapping is defined in asset-inventory.csv. Those roles are scenario context, not OS fingerprints from the packets. scenario-plan.csv retains the original design; measured results are in execution.json and command outputs. approved-activity.csv contains exercise-only approval records.

The native screenshots were actually obtained using Linux Wireshark 4.4.0 and an isolated desktop. PowerShell Import-Csv was actually executed with PowerShell on Linux. Neither is evidence of a Windows-host test. Windows learners use the same cross-platform file, filters and PowerShell cmdlet; record their own versions and any platform differences. No production connection, credentials or packet capture privileges are needed.

Capture SHA-256: `de7c2dc03a792faaa9e0075844d9c26209275d12fa977e0723fd93b6864b8e8f`.
