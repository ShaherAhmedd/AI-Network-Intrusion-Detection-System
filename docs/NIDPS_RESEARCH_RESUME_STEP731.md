# NIDPS research checkpoint — 2026-12-26

Paused after Step730. Next: Step731 IoT-23 acquisition (not yet performed).

## Frozen research candidates
- Step668: broad intrusion detection; historical comparison original FP 2519/FN 10763 vs Step668 FP 773/FN 13679. Broad FN target unresolved.
- Step705: IPv4 TCP/UDP benign/PortScan specialist. Historical CIC flow-consensus recall 420/424; external scenario evidence is not verified recall. IPv6 coverage unvalidated.
- Step726: 25-feature three-domain PyTorch DNS response autoencoder. Historical benign proxy gates passed; unseen Friday within CICIDS2017: 5/17531 flags vs Step722 1557/17531. POPS simulated scenario: 6653/6653 flags, not verified recall. WPA3 exact correspondence: 0/1369 eligible responses robustly linked. Verified DNS spoofing recall unresolved.

## Resume
Download only the PCAP and matching conn.log.labeled files individually from the official IoT-23 dataset, keeping each pair separate:
- CTU-IoT-Malware-Capture-3-1: 2018-05-21_capture.pcap; development.
- CTU-IoT-Malware-Capture-1-1: 2018-05-09-192.168.100.103.pcap; frozen evaluation.
- CTU-Honeypot-Capture-5-1: 2018-09-21-capture.pcap; separate benign evaluation.
Publisher: https://www.stratosphereips.org/datasets-iot23

Next action: offline packet/flow label provenance, clock alignment and conservative window consensus audit. Preserve capture-level separation. Do not download or execute malware binaries or replay traffic. Deep learning only.

Local evidence: results/local_generalization/step730_dns_research_evidence_checkpoint/20261226T033356833312Z/report.json
Local model artifacts, raw captures, generated datasets, and full diagnostic reports are not part of this source-only git snapshot. Some research scripts reference local artifacts by path and require them to reproduce results.

Research only; no deployment approval. Original production model and prevention configuration remain unchanged by these research steps. DRY_RUN only.
