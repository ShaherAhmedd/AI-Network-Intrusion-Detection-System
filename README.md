# NIDPS — Current lab release

CSE-315 | Seminar and PBL. Educational IPv4 network intrusion detection and prevention prototype; **isolated lab only**. The integrated AI observer is research-only and no production deployment is approved.

## Architecture
One live capture feeds the existing behavioral engine and a read-only AI observer. The existing engine and its original model remain intact. The observer uses disjoint 10-eligible-packet protocol windows: TCP uses the frozen 39-feature PyTorch MLP research adapter; ICMP/UDP use separate frozen current-window + causal GRU networks with up to three past/current windows (five statistics and a mask). Thresholds: TCP 0.4549960792064667; GRU 0.5. Context is reset per capture. AI predictions are not attack-type confirmation or attacker attribution. Prevention stays DRY_RUN; no automatic firewall enforcement.

## Start
On the configured Windows lab machine, use the existing **NIDPS Security Dashboard** desktop shortcut or run:
```powershell
cd "D:\AI INTRUSION SYSTEM"
.\.venv\Scripts\Activate.ps1
python -m streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
```
Use only the existing isolated host-only Ethernet 2 lab and DRY_RUN. Stop monitoring before closing the dashboard. The shortcut uses current project source and may reuse an existing Streamlit process; close obsolete instances before restarting.

The repository alone is not a fully portable installer: the original trusted scaler at DATA/CICIoT2023/processed/standard_scaler_train_only.joblib, original MLP at results/CICIoT2023/MLP/best_mlp.pt and validation_threshold.json must be available locally with the original contracts. Dataset arrays and original training reference X_train.npy remain local (the latter is required for optional exact-match verification). Frozen research bundles are separate; preserve all manifest hashes. Do not commit raw PCAPs, full datasets, runtime logs, backups or private local paths.

## Evidence
- Frozen continuous gate: ICMP normal 0/6 flags and burst 3/3; UDP normal 0/5 and burst 4/4. Same lab family, scenario proxies. No production approval.
- Integrated live session shown in exported evidence: 641 captured packets; 352 eligible; 34 scored windows (27 TCP, 4 UDP, 3 ICMP); 19 flags, 15 benign predictions, 34 unique model inputs, 0 queue drops, 0 actual blocks. TCP 12 flags, UDP 4, ICMP 3. These are unlabeled prediction counts; TCP window 27 label not independently established.
- Exact input check: 0/27 MLP matches against 1,384,303 original training-reference rows. GRU tensors are not comparable; this is not a proof of no memorization or independent test data.
- Historical broad comparison: original FP 2,519 / FN 10,763; older research MLP FP 773 / FN 13,679. No broad-test improvement in FN; not metrics for the integrated composite observer.
- DNS spoofing, IPv6, unseen network generalization and production prevention remain unvalidated. A cause/sensitivity display is diagnostic, not causal proof.

## Dashboard
Overview, Monitoring, Threats, Prevention, Attack lab, Event logs, Model evaluation. Behavioral alerts, AI flags, and simulated responses are distinct evidence types. The model evaluation page separates the specialist gate from legacy model metrics.

## Release checks
Keep DRY_RUN. Check all seven pages, fresh monitoring start/stop, protocol totals, queue drops, actual blocks, model input evidence and original reference scope. No new fitting or changes to the existing detection engine, thresholds, or firewall.

---

<details>
<summary>Historical project overview (earlier development stages; not current release)</summary>

# 🛡️ AI Network Intrusion Detection and Prevention System

### CSE-315 | Seminar and Problem-Based Learning (PBL)

An AI-powered Network Intrusion Detection and Prevention System (NIDPS) designed to analyze network traffic, identify potentially malicious activities using machine learning, and provide an interactive monitoring dashboard.

> **Project Status:** Working Live Detection Prototype (Dashboard and Prevention Not Yet Verified)
> **Team Size:** 2 Members
> **Project Type:** University Research & Implementation Project

---

## 📌 1. Project Overview

Traditional network security systems often rely on predefined rules and known attack signatures. This project explores the use of machine learning to identify suspicious network behavior based on traffic characteristics.

The system aims to integrate:

* Network traffic collection and flow-based feature extraction.
* Machine learning-based intrusion detection.
* Classification of network activity as benign or malicious.
* Interactive monitoring and visualization.
* Security alerts and event logging.
* Controlled prevention simulations.

**Important:** The project is an educational prototype. It is not intended to replace production-grade network security systems.

---

## 🎯 2. Project Objectives

1. Explore and preprocess a network intrusion detection dataset.
2. Train and evaluate machine learning classification models.
3. Identify important traffic features associated with malicious activity.
4. Develop a pipeline for processing captured network traffic.
5. Integrate the detection engine with a user-friendly dashboard.
6. Generate alerts and maintain detection logs.
7. Demonstrate simulated prevention responses to detected threats.
8. Evaluate detection accuracy, limitations, and real-world generalization.

---

## 🧠 3. Machine Learning Approach

### Dataset

The project uses a Parquet-based version of the **CIC-IDS2017** dataset.

The dataset contains network traffic records representing benign activity and multiple attack categories.

Examples include:

* Distributed Denial of Service (DDoS)
* Denial of Service (DoS)
* Brute-force attacks
* Botnet activity
* Port scanning
* Web attacks
* Infiltration

### Data Preparation

The experimental pipeline includes:

* Dataset exploration and validation.
* Data cleaning.
* Handling missing and infinite values.
* Binary target encoding.
* Feature selection.
* Training and validation splits.
* Model evaluation and comparison.

The current experiments use **63 traffic features** for binary intrusion classification.

### Machine Learning Models

The following models have been explored:

| Model                | Purpose                           |
| -------------------- | --------------------------------- |
| Decision Tree        | Interpretable baseline classifier |
| Random Forest        | Ensemble-based classification     |
| HistGradientBoosting | Gradient-boosted classification   |

### Classification Output

The current binary classification task uses:

| Label | Meaning |
| ----- | ------- |
| `0`   | BENIGN  |
| `1`   | ATTACK  |

### Evaluation Metrics

Model evaluation considers:

* Accuracy
* Precision
* Recall
* F1-score
* Confusion matrix
* Performance across different attack categories

**Research consideration:** Strong validation results do not automatically guarantee reliable performance on previously unseen traffic. Generalization across attack types and compatibility between training and live-capture features remain important areas of investigation.

---

## 🌐 4. Network Traffic Analysis

The project includes experimental work on processing network packets and extracting flow-based features.

Technologies explored include:

* Python
* Scapy
* Npcap
* Network flow feature extraction

The experimental workflow is:

```text
Network Packets
      |
      v
Packet Capture
      |
      v
Flow Tracking
      |
      v
Feature Extraction
      |
      v
Machine Learning Model
      |
      v
BENIGN / ATTACK Prediction
```

**Current limitation:** Initial packet-capture experiments have been performed, but a fully validated, continuously running live-detection pipeline has not yet been completed.

---

## 🏗️ 5. System Architecture (Implemented Detection and Planned Extensions)

```text
                NETWORK TRAFFIC
                       |
                       v
             Packet Capture Layer
                       |
                       v
              Flow Feature Engine
                       |
                       v
              AI Detection Engine
                       |
                       v
               Detection Result
                       |
            +----------+----------+
            |          |          |
            v          v          v
         Dashboard   Alerts    Event Logs
            |
            v
      Prevention Simulation
```

The architecture separates the machine learning detection engine from the monitoring interface to support modular development.

---

## 💻 6. Technology Stack

| Component              | Technology    |
| ---------------------- | ------------- |
| Programming Language   | Python        |
| Data Processing        | Pandas, NumPy |
| Machine Learning       | Scikit-learn  |
| Notebook Environment   | Jupyter       |
| Packet Analysis        | Scapy         |
| Packet Capture Support | Npcap         |
| Dashboard (Planned)    | Streamlit     |
| Version Control        | Git           |
| Collaboration          | GitHub        |

---

## 📁 7. Repository Structure

Current repository structure:

```text
AI-Network-Intrusion-Detection-System/
│
├── .gitignore
│
└── notebooks/
    ├── .gitignore
    └── 01_dataset_exploration_clean.ipynb
```

The repository currently contains the cleaned development notebook.

Additional application modules, documentation, and dashboard components will be added as development progresses.

### Excluded Files

The following are intentionally excluded from version control:

* Local Python virtual environments.
* CIC-IDS2017 dataset files.
* Captured network traffic files.
* Generated model artifacts.
* Temporary files.
* Local environment variables and secrets.
* Original experimental notebooks and local backups.

These exclusions help keep the repository manageable and avoid unintentionally sharing local or sensitive files.

---

## ⚙️ 8. Getting Started

### Prerequisites

* Python
* Git
* Visual Studio Code or another Python-compatible IDE
* Jupyter Notebook support

### Clone the Repository

```bash
git clone https://github.com/ShaherAhmedd/AI-Network-Intrusion-Detection-System.git
```

Access to this private repository is required.

### Create a Virtual Environment

From the project directory:

```powershell
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Install Dependencies

The project uses Python packages including:

```powershell
python -m pip install numpy pandas pyarrow scikit-learn matplotlib ipykernel jupyter scapy
```

A dedicated `requirements.txt` will be added as the application structure becomes more stable.

### Dataset Setup

The dataset is not included in this repository.

Place the required CIC-IDS2017 Parquet files inside a local folder named:

```text
DATA/
```

The notebook is configured to locate this folder relative to the project directory.

### Open the Notebook

```text
notebooks/01_dataset_exploration_clean.ipynb
```

Select the project's Python environment as the Jupyter kernel before running cells.

**Note:** Some experimental cells may require additional configuration, Windows packet-capture dependencies, trained models, or local data. The notebook should not yet be treated as a fully reproducible, end-to-end application.

---

## 👥 9. Team Responsibilities

The project is divided into two primary workstreams.

### AI Detection and Network Analysis

**Responsible: Shaher**

* Dataset exploration and preprocessing.
* Machine learning experimentation.
* Model training and evaluation.
* Network traffic analysis.
* Flow-based feature extraction.
* Detection engine development.
* Model integration and testing.

### Dashboard and Security Monitoring

**Responsible: Salma**

* Streamlit dashboard development.
* Detection result visualization.
* Security alert presentation.
* Event logging and monitoring.
* Prevention simulation interface.
* Dashboard integration with the AI detection engine.

### Shared Responsibilities

Both team members collaborate on:

* System integration.
* Testing and debugging.
* Research documentation.
* Presentation preparation.
* Final project evaluation.

---

## 🔗 10. Integration Strategy

The detection engine and dashboard will communicate through a consistent, structured detection-result format.

A proposed example:

```json
{
  "timestamp": "2026-10-28T12:00:00Z",
  "flow_id": "flow_001",
  "source_ip": "198.51.100.10",
  "destination_ip": "198.51.100.20",
  "protocol": "TCP",
  "prediction": "ATTACK",
  "attack_probability": 0.97,
  "model_name": "HistGradientBoosting"
}
```

This is an **illustrative integration contract**, not an implemented or finalized API.

Both components should agree on the final data schema before integration.

---

## 11. Current Development Progress

| Component | Status |
|---|---|
| CIC-IDS2017 ML experiments | Completed |
| CICIoT2023 MLP and CNN experiments | Completed |
| Live packet capture using Scapy/Npcap | Verified |
| Live flow processing and HGB inference | Verified |
| Normal HTTP traffic test | Verified |
| Behavioral PortScan detection | Verified |
| JSON event logging | Verified |
| Live PortScan evidence preservation | Completed |
| CICIoT2023 standalone inference | Verified |
| CICIoT2023 live packet integration | Not implemented |
| Dashboard integration | Not verified |
| Automatic prevention/blocking | Not verified |
| Broader live attack evaluation | Pending |

### Verified Live Detection Test

On December 12, 2026, the system was tested using
a controlled VirtualBox Host-Only network.

The live PortScan test produced:

- 354 captured packets.
- 65 ML-analyzed flows.
- 65 HGB predictions classified as BENIGN.
- 1 behavioral PORT_SCAN alert.
- 50 unique destination ports within a 5-second window.
- Successfully saved JSON detection evidence.

Evidence: `results/live_portscan_validation.json`

The behavioral alert demonstrates detection of the
controlled scanning pattern. It does not establish
general real-world attack detection accuracy.

---

## 12. Known Limitations

1. **Generalization:** Offline evaluation results do not
   guarantee performance on previously unseen networks.

2. **Live feature compatibility:** Live-extracted features
   require continued validation against training features.

3. **Model integration:** The live pipeline currently uses
   the original HGB model, while CICIoT2023 MLP and CNN
   experiments remain separate.

4. **PortScan detection:** Behavioral detection was verified
   in a controlled laboratory scenario, not across a
   comprehensive range of scanning techniques.

5. **Attack coverage:** Additional attack categories have
   not been comprehensively validated using live traffic.

6. **Dashboard:** End-to-end dashboard integration has not
   been verified.

7. **Prevention:** Automatic blocking and prevention
   responses have not been verified.

8. **Reproducibility:** The setup depends on local datasets,
   trained artifacts, and the configured VirtualBox network.

---

## 📚 13. Research Reference

The project is informed by research on real-time network intrusion detection using deep learning.

**Reference:**

Callegari, C., Giordano, S., and Pagano, M. (2024). *A Real-Time Deep Learning-Based Approach for Detecting Network Attacks.* Big Data Research, 36, 100446.

The implementation explores machine learning-based detection and does not claim to reproduce the paper's complete methodology or results.

---

## 🔐 14. Security and Ethical Considerations

This project is developed for educational and authorized network-security research.

* Packet capture should only be performed on networks where permission has been granted.
* Sensitive traffic and credentials must not be committed to the repository.
* Prevention functionality should initially operate in simulation mode.
* Model predictions should not be treated as definitive evidence of malicious behavior.
* The system should be evaluated carefully before any operational deployment.

---

## 📌 15. Future Development

Planned improvements include:

* Modular Python detection engine.
* Reusable model inference interface.
* Continuous packet and flow processing.
* Interactive Streamlit dashboard.
* Alert generation and event history.
* Prevention simulation.
* Improved evaluation on unseen traffic.
* Documentation and reproducible setup instructions.

---

## 🎓 Academic Context

**Course:** CSE-315 — Seminar and Problem-Based Learning
**Project:** AI Network Intrusion Detection and Prevention System
**Team:** Shaher & Salma
**Purpose:** Academic research, machine learning experimentation, and practical cybersecurity system development.

---

**Developed as a university research and implementation project.**

---

## CICIoT2023 Deep Learning Extension

### Overview

This extension evaluates Deep Learning models using
a selected subset of CICIoT2023 network traffic.

It remains separate from the original CIC-IDS2017
live detection pipeline because their feature
schemas and preprocessing requirements differ.

### Dataset

- Total samples: 1,979,166
- Features: 39
- Source files: 8
- Task: Binary classification (Benign vs Attack)

### Dataset Splitting

| Split | Samples |
|---|---:|
| Training | 1,384,303 |
| Validation | 298,164 |
| Testing | 296,699 |

Feature-hash group-aware splitting was used to
prevent matching feature hashes across partitions.

The feature scaler was fitted using training data only.

### Deep Learning Architectures

| Model | Parameters | Best Epoch |
|---|---:|---:|
| MLP | 13,825 | 14 |
| 1D-CNN | 8,641 | 12 |

### Final Test Results

| Metric | MLP | 1D-CNN |
|---|---:|---:|
| Accuracy | 95.26% | 92.88% |
| Precision | 98.64% | 97.09% |
| Recall | 94.20% | 92.10% |
| F1-score | 96.37% | 94.53% |
| Average Precision | 99.44% | 99.02% |
| ROC-AUC | 98.68% | 97.75% |

### Attack-Specific Detection

| Attack Type | MLP | 1D-CNN |
|---|---:|---:|
| DDoS | 100.00% | 100.00% |
| DoS | 100.00% | 100.00% |
| PortScan | 48.82% | 52.25% |
| DNS Spoofing | 80.97% | 64.07% |

### Standalone Inference

Module: `src/ciciot2023_inference.py`

The standalone module loads the trained MLP,
training-only StandardScaler, and selected threshold.

It requires the exact 39 CICIoT2023 features.
It does not currently extract features from
live network packets.

### Experimental Limitations

- This experiment uses only a subset of CICIoT2023.
- Feature-hash splitting is not capture-independent.
- Some feature vectors have conflicting labels.
- PortScan and DNS Spoofing each use one source file.
- The CNN operates on tabular features, not sequences.
- External generalization has not been established.
- Results are not directly comparable with CIC-IDS2017.

### Conclusion

The MLP achieved stronger overall performance than
the evaluated 1D-CNN architecture.

However, its PortScan detection rate was only 48.82%,
demonstrating that strong aggregate metrics can
conceal weaknesses in specific attack categories.

### Experiment Artifacts

- Notebook: `notebooks/CICIoT2023_DeepLearning.ipynb`
- MLP checkpoint: `results/CICIoT2023/MLP/best_mlp.pt`
- CNN checkpoint: `results/CICIoT2023/CNN/best_cnn.pt`
- Test results: `results/CICIoT2023/final_test_comparison.csv`
- Detailed documentation: `results/CICIoT2023/documentation/`

## Documentation

- [Operations Guide](docs/OPERATIONS_GUIDE.md)
- [Final Demo Runbook](docs/DEMO_RUNBOOK.md)
- [Validation Evidence](docs/TEST_EVIDENCE.md)

</details>
