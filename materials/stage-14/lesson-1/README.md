# Read the Visible TLS Handshake — complete supplemental lab

On Ubuntu, open `fixtures/tls13-visible-handshake-supplemental.pcapng` and inspect the ClientHello offers, ServerHello selections, and opaque records in the same TCP stream. The supplied TLS 1.3 traffic was actually collected on an isolated owned loopback host with OpenSSL. Both endpoints are local; it is not an Internet incident. No session secrets or private keys are included, and the downloaded kit can be inspected offline.

Start with `setup.md`, complete `worksheet.md`, then compare `answer-guide.md`. `answer-key.md` gives exact verified frames. `DATA_DICTIONARY.md` explains the outputs. Hypothetical `example-cards.csv` remains distinct from actual capture evidence. `verify-fixture.sh` checks immutable capture identity and independently re-decodes hello/opaque records. Native screenshots are supplementary views; all detailed decoded fields are in `decoded-packets.txt`.
