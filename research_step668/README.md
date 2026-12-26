# NIDPS Step668 — verified research sidecar

Research-only, deployment_approved=False. Parent is frozen Step659 plus a learned log-timing neural residual adapter. Original live engine and dashboard remain unchanged. No prevention or real firewall action is connected to this sidecar.

## Run from the original NIDPS root (PowerShell, .venv activated)

```powershell
$b = Join-Path (Get-Location) 'research_step668'
python "$b\nidps_step676_live_benign_sidecar_gate.py" --parent "$b\checkpoints\nidps_step659_manifest_fpr_candidate_research_only.pt" --checkpoint "$b\checkpoints\mlp_log_timing_residual_candidate_research_only.pt"
```

For the authorized isolated mixed lab gate, substitute `nidps_step677_live_mixed_sidecar_gate.py` for the benign-gate script. The two gate scripts are independent, bounded demonstrations; stop existing dashboard monitoring first.

## Recorded evidence

- Fresh offline benign gate: 0/16 flagged; fresh offline PortScan: 13/13 detected.
- Historical manifest test (286,921 rows): 94.963% accuracy, 99.565% precision, 92.827% recall, 96.078% F1; benign FPR 0.803%.
- Live shadow: 8 windows, zero errors (unlabeled, TCP 8765 only).
- Inference parity: 37/37, standalone CPU median 1.197 ms/window and p95 1.522 ms/window.
- Isolated protocol router: 29/29 replay windows, including ICMP.
- Live benign sidecar: 14/14 benign, zero drops/errors.
- Live mixed sidecar: 6/6 TCP PortScan windows flagged; 0/3 benign UDP and 0/3 benign ICMP windows flagged, zero drops/errors.

## Limitations

This bundle depends on the original project source feature extractor, original scaler, Python environment, Npcap, existing lab script and host-only VM setup. Evidence JSONs refer to existing PCAPs that remain in the original project. It is not a portable standalone application. The same host-only sessions contain correlated windows, and the historical manifest split is not external validation. Live evidence is limited to selected lab channels. Recon and DNS-Spoofing historical recall remain limited (42.876% and 71.773%). No broad flood, DNS, or real prevention claims are justified by these lab gates. Multi-flow windows are not reliable attacker attribution.
