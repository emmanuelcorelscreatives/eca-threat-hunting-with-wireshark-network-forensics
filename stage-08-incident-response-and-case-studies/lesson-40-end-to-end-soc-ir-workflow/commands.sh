#!/usr/bin/env bash
# Lesson 40: SOC Incident Response Workflow: Triage, Timeline Reconstruction & Reporting
# Emmanuel Corels — Emmanuel Corels Academy
set +H

# === Lab 1: Phase 1 Rapid Triage, Chain of Custody & Scoping ===
sha256sum lesson40_soc_ir_incident.pcapng
TZ=UTC capinfos -c -s -u -a -e lesson40_soc_ir_incident.pcapng
tshark -r lesson40_soc_ir_incident.pcapng -q -z io,phs
tshark -r lesson40_soc_ir_incident.pcapng -q -z conv,ip

# === Lab 2: Phase 2 Chronological UTC Timeline, Evidence Slicing & Carving ===
tshark -r lesson40_soc_ir_incident.pcapng -t ud -Y 'ip.addr == 10.80.10.42 and (dns or http)' -T fields -e frame.number -e _ws.col.Time -e ip.src -e ip.dst -e dns.qry.name -e http.request.method -e http.request.uri
tshark -r lesson40_soc_ir_incident.pcapng -Y 'ip.addr == 10.80.10.42' -w ir_evidence_10_80_10_42.pcapng
sha256sum lesson40_soc_ir_incident.pcapng ir_evidence_10_80_10_42.pcapng
capinfos -c -s ir_evidence_10_80_10_42.pcapng
tshark -r ir_evidence_10_80_10_42.pcapng -q --export-objects http,carved_artifacts/
ls -la carved_artifacts/
sha256sum carved_artifacts/*

# === Lab 3: Phase 3 Automated SOC IR Timeline & Executive/Technical Report ===
python3 soc_ir_report_builder.py
cat soc_ir_executive_report.md
python3 -c 'import json; print(json.dumps(json.load(open("soc_ir_report.json"))["iocs"], indent=2))'
