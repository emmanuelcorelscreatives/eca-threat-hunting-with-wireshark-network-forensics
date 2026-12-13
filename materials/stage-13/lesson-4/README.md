# Compare Direction, Size and Session Reuse

On Ubuntu, compare direction, size, and session reuse in `supplemental-session-patterns.pcap`, then repeat the relevant checks in the separate `supplemental-visibility-limits.pcap`. Keep their frame references and counts separate. The practice files model a client-facing vantage point; they do not establish real sensor coverage, process ownership, or authorization. Nothing is sent over the network.

Download and extract this entire kit. Keep the original files together. Open supplemental-session-patterns.pcap first and supplemental-visibility-limits.pcap separately afterward. Their frame numbers and totals differ. setup.md gives prerequisites and safe commands; worksheet.md contains tasks and a blank evidence table; answer-guide.md cites executed results. The two fixture specifications and offline-builder.py are included. execution.json and the baseline/limited command outputs are actual author execution records, not instructions to open the historical absolute paths.

The earlier proposed build_fixture.py/verify_fixture.py names were draft proposals. This released package supplies offline-builder.py, two explicit specifications and check_capture.py as their implemented equivalents. No shared DNS fixture is needed. Native Linux evidence is labelled as Linux; Windows menu behavior has not been verified.
