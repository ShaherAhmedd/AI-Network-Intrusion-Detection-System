# Test Log: AI-NIDS (salma-dev)

Tester: Salma
Environment: macOS 12.7.6 (Intel), Python 3.12.10, project `.venv`
Dependencies: as pinned in `requirements.txt`

## Scope and limitations

These tests check that the pipeline runs correctly on a local machine.
They do **not** measure intrusion detection performance. Dataset results
(held-out CIC-IDS2017 evaluation) are separate from live monitoring and
virtual lab testing, and none of the tests below are verified intrusion detection.

## Test results

| ID | Test | Expected | Actual | Status |
|----|------|----------|--------|--------|
| T01 | Load model and schema, predict on 63 zero-valued features | BENIGN, no errors, 63 features used | BENIGN (benign probability about 99.99%), 63 features used | Pass |
| T02 | Feature extraction on 3 synthetic TCP packets (`BinaryFlagCompatibilityTracker`) | 63 features; values match hand calculation | 63 features; all checked values matched except see O01 | Pass |

## Observations needing verification

| ID | Observation | Details | Status |
|----|-------------|---------|--------|
| O01 | `Avg Packet Size` | 3 packets totalling 300 bytes gave 75.0. A simple mean would give 100.0. The code divides by (packet count + 1). | Needs verification. Not recorded as a failure. The expected behavior (CICFlowMeter / dataset definition) has not been confirmed yet. |

## Checked values for T02

- Total Fwd Packets: 2, Total Backward Packets: 1
- Fwd Packets Length Total: 100, Bwd Packets Length Total: 200
- Flow Duration: 1,000,000 microseconds, Flow IAT Mean: 500,000 microseconds
- Flow Packets/s: 3.0, Flow Bytes/s: 300.0
- Fwd Act Data Packets: 1.0
- Init Fwd Win Bytes: 1000, Init Bwd Win Bytes: 2000
- ACK Flag Count: 1.0

## Open items (coordinate with Shaher)

1. Confirm the expected definition of `Avg Packet Size`.
2. Remote SSH/tcpdump capture, hybrid detection and the port scan experiment
   are not in the cloned repository. Request that they be pushed to `shaher-dev`.
3. No code (feature calculation or ML-related) has been modified in this branch.
