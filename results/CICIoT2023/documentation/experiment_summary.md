# CICIoT2023 — Deep Learning Intrusion Detection

## Dataset

- Total samples: 1,979,166
- Features: 39
- Source files: 8
- Task: Binary Classification (Benign vs Attack)

## Dataset Splitting

- Training: 1,384,303 samples
- Validation: 298,164 samples
- Testing: 296,699 samples
- Strategy: Feature-hash group-aware split

## Data Quality

- Missing cells: 112
- Infinite cells: 67
- Duplicate hash rows: 420,450 (21.24%)
- Binary-conflicting hash groups: 358
- Rows involved in binary conflicts: 3,066

## Deep Learning Models

### MLP

- Architecture: 39 → 128 → 64 → 1
- Parameters: 13,825
- Best epoch: 14

### 1D-CNN

- Parameters: 8,641
- Best epoch: 12

## Final Test Performance

| Model   |   Threshold |   Accuracy |   Precision |   Recall |       F1 |   Average_Precision |   ROC_AUC |     TP |    TN |   FP |    FN |
|:--------|------------:|-----------:|------------:|---------:|---------:|--------------------:|----------:|-------:|------:|-----:|------:|
| MLP     |    0.454996 |   0.952605 |    0.986396 | 0.941966 | 0.963669 |            0.994352 |  0.986847 | 186496 | 96141 | 2572 | 11490 |
| 1D-CNN  |    0.500167 |   0.928837 |    0.9709   | 0.920959 | 0.94527  |            0.990241 |  0.977488 | 182337 | 93248 | 5465 | 15649 |

## Attack-Specific Performance

| Class        |   Samples |   MLP_Rate_% |   CNN_Rate_% |   MLP_Errors |   CNN_Errors |
|:-------------|----------:|-------------:|-------------:|-------------:|-------------:|
| Benign       |     98713 |      2.60553 |      5.53625 |         2572 |         5465 |
| DDoS         |     79826 |    100       |    100       |            0 |            0 |
| DoS          |     78675 |    100       |    100       |            0 |            0 |
| PortScan     |     12371 |     48.8239  |     52.2512  |         6331 |         5907 |
| DNS_Spoofing |     27114 |     80.9729  |     64.0702  |         5159 |         9742 |

## Selected Model

MLP was selected based on validation performance and
confirmed as the stronger overall model on the held-out test set.

## Experimental Limitations

- The experiment uses a subset of CICIoT2023.
- The split prevents matching feature hashes across partitions
  but does not establish independent-capture generalization.
- Conflicting feature hashes remain in the dataset.
- PortScan and DNS Spoofing each have only one source file.
- The 1D-CNN processes tabular features, not time sequences.
- No external dataset evaluation was performed.

## Conclusion

The MLP achieved higher overall performance than the 1D-CNN.

However, strong aggregate performance concealed substantial
weaknesses in PortScan detection.

This demonstrates the importance of attack-specific evaluation
when assessing deep learning intrusion detection systems.
