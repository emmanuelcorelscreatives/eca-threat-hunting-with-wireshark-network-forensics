# Summarize Endpoints and Conversations in Batches

On Ubuntu, follow setup to identify the three supplied offline captures and make working copies. Use the same profile and options for each TShark run, keep IPv4 Endpoints and TCP/UDP Conversations outputs separate by source, then inspect representative frames in Wireshark. The supplied capture points and coverage describe a practice scenario, not a measured historical case.

Start with [setup.md](setup.md), complete [worksheet.md](worksheet.md), and compare with [answer-guide.md](answer-guide.md). The specs and offline builder send no packets. Three verified PCAPNG originals and byte-identical working copies are supplied; no external capture is needed for the worked practice. An authorized-file extension is included in the worksheet.

`execution-receipt.json` and `*.stdout.txt`/`*.stderr.txt` are actual read-only Linux command records. Any omitted local path is historical execution context, not a directory students must have. Commands in setup use local relative paths. `native-*.png` and `native-evidence.json` record the same working-copy bytes in native Linux Wireshark. Empty stderr files are retained. Preserve the historical blank intake template `case-manifest.csv`; measured intake is in `verified-intake.csv`.

All timestamps, addresses, capture points and traffic are synthetic. Collection points/windows are authored scenario metadata, not measured link coverage. Frame bytes count captured frames, not unique application payload. Repeated rows cannot establish users, processes, malicious intent, independent network events or network-wide absence.
