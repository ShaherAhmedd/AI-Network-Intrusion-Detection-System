# 🛡️ AI Network Intrusion Detection and Prevention System

### CSE-315 | Seminar and Problem-Based Learning (PBL)

An AI-powered Network Intrusion Detection and Prevention System (NIDPS) designed to analyze network traffic, identify potentially malicious activities using machine learning, and provide an interactive monitoring dashboard.

> **Project Status:** Active Development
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

## 🏗️ 5. Planned System Architecture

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

## 📊 11. Current Development Progress

| Component                           | Status       |
| ----------------------------------- | ------------ |
| Dataset acquisition and exploration | Completed    |
| Initial preprocessing and cleaning  | Completed    |
| Binary classification experiments   | Completed    |
| Model comparison                    | Completed    |
| Initial flow feature extraction     | Experimental |
| Initial packet capture              | Experimental |
| Continuous real-time detection      | Pending      |
| Streamlit dashboard                 | Pending      |
| Alert and event logging             | Pending      |
| Prevention simulation               | Pending      |
| Full system integration             | Pending      |
| End-to-end evaluation               | Pending      |

---

## 🚧 12. Known Limitations

The project currently has several important limitations:

1. **Dataset generalization:** Performance can vary across different attack categories and previously unseen traffic.
2. **Feature compatibility:** Features extracted from live packets must be validated against the dataset's original feature-generation methodology.
3. **Live monitoring:** A continuously operating detection service has not yet been completed.
4. **Attack classification:** The current primary classification objective is binary detection rather than complete multiclass attack identification.
5. **Prevention:** Automated network blocking is not implemented; prevention is planned as a controlled educational simulation.
6. **Reproducibility:** The current repository does not yet include the dataset, trained model artifacts, or a complete application dependency specification.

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
