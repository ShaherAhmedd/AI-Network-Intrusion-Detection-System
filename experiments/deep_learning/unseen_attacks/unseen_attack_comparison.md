# AI Network Intrusion Detection
## Unseen Attack Generalization Evaluation

### Experimental methodology

Two independent held-out-capture experiments were performed using CIC-IDS2017.

- Experiment A: Botnet-Friday capture excluded from training and validation.
- Experiment B: Portscan-Friday capture excluded from training and validation.
- Binary classification: benign versus attack.
- Training and validation used the remaining seven capture files.
- Imputation and scaling were fitted on training data only.
- Classification thresholds were selected using validation F1.
- Held-out capture labels were used for final evaluation.

### Results

| Attack | Model | Accuracy | Precision | Recall | F1 | FPR | TP | FP | FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Bot | HGB | 0.9914 | 0.0000 | 0.0000 | 0.0000 | 0.0005 | 0 | 83 | 1437 |
| Bot | MLP | 0.9909 | 0.0000 | 0.0000 | 0.0000 | 0.0010 | 0 | 172 | 1437 |
| Bot | CNN1D | 0.9877 | 0.0000 | 0.0000 | 0.0000 | 0.0042 | 0 | 727 | 1437 |
| PortScan | HGB | 0.9804 | 0.3032 | 0.1508 | 0.2014 | 0.0058 | 295 | 678 | 1661 |
| PortScan | MLP | 0.9836 | 0.4965 | 0.0721 | 0.1259 | 0.0012 | 141 | 143 | 1815 |
| PortScan | CNN1D | 0.9834 | 0.4814 | 0.1989 | 0.2815 | 0.0036 | 389 | 419 | 1567 |

### Interpretation

**Unseen Bot:** All three models achieved zero recall at their validation-selected thresholds. All 1,437 Bot attacks were missed.

**Unseen PortScan:** CNN achieved the highest recall and F1, while MLP achieved the lowest false-positive rate.

### Important limitations

- The original random-split results and held-out-capture results are not directly controlled comparisons.
- Each experiment holds out one capture, so attack novelty and capture-specific distribution shift cannot be separated.
- The remaining training and validation records are randomly partitioned, rather than separated by capture.
- Validation-selected thresholds optimize performance on known attack categories.
- Held-out test thresholds must not be retuned using test labels.
- These results do not establish real-world deployment performance.

### Conclusion

High random-split classification performance does not guarantee reliable detection of previously unseen attack categories.

In these experiments, all three models failed to detect unseen Bot traffic at their validation-selected thresholds. CNN detected the greatest proportion of unseen PortScan attacks, but recall remained below 20%.

Further evaluation should investigate capture-separated validation, feature distribution shifts, and anomaly detection.
