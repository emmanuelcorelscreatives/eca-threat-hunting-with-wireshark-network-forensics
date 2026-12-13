# Translate a GUI filter into TShark

Open the included `practice.pcap` in Wireshark on Ubuntu. Use [setup](setup.md) to apply `tcp` in Wireshark and TShark, then record each selected frame in the [worksheet](worksheet.md) and compare both selections with the [answer guide](answer-guide.md). Download the entire directory so you have the capture. This offline practice fixture does not contain incident traffic.

`DATA_DICTIONARY.md` describes the labelled synthetic events. `fixture-plan.json` and `offline-builder.py` reproduce the bytes without sending packets; use only a fresh output path. `verify-kit.py` checks hash, exact frame selections and deterministic rebuild using a temporary directory. Three PNGs show actual native Wireshark 4.4.0 file opening and unfiltered/filtered packet lists. The JSON execution proofs and command logs record Linux validation; they make no Windows execution claim. All addresses are documentation ranges, with no personal data, credentials or live traffic.
