import sys
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st
import torch

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from ciciot2023_inference import CICIoT2023Inference


st.set_page_config(
    page_title="Deep Learning Evaluation | NIDPS",
    page_icon="🧠",
    layout="wide",
)

st.title("🧠 Deep Learning Evaluation")
st.caption(
    "CICIoT2023 | PyTorch MLP | "
    "39 Features | Independent Offline Evaluation"
)

st.info(
    "This page evaluates the saved CICIoT2023 test split. "
    "It does not generate live network traffic or execute "
    "firewall prevention."
)


@st.cache_resource
def load_model():
    return CICIoT2023Inference(project_dir=ROOT)


def run_evaluation():
    model = load_model()
    data_dir = ROOT / "DATA" / "CICIoT2023" / "processed"

    X = np.load(data_dir / "X_test.npy", mmap_mode="r")
    y = np.load(data_dir / "y_test.npy", mmap_mode="r")

    if X.ndim != 2 or X.shape[1] != 39:
        raise ValueError("Unexpected test feature dimensions.")

    if len(X) != len(y):
        raise ValueError("Test features and labels do not match.")

    if not np.isfinite(X).all():
        raise ValueError("Test features contain non-finite values.")

    probabilities = []

    model.model.eval()

    with torch.inference_mode():
        for start in range(0, len(X), 8192):
            batch = np.array(
                X[start:start + 8192],
                dtype=np.float32,
                copy=True,
            )

            tensor = torch.from_numpy(batch).to(model.device)
            logits = model.model(tensor)

            probabilities.append(
                torch.sigmoid(logits).cpu().numpy()
            )

    probabilities = np.concatenate(probabilities)

    predictions = (
        probabilities >= model.threshold
    ).astype(np.uint8)

    tn, fp, fn, tp = confusion_matrix(
        y, predictions, labels=[0, 1]
    ).ravel()

    return {
        "samples": len(y),
        "threshold": model.threshold,
        "accuracy": accuracy_score(y, predictions),
        "precision": precision_score(
            y, predictions, zero_division=0
        ),
        "recall": recall_score(
            y, predictions, zero_division=0
        ),
        "f1": f1_score(
            y, predictions, zero_division=0
        ),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "predicted_benign": int((predictions == 0).sum()),
        "predicted_attack": int((predictions == 1).sum()),
    }


col1, col2, col3 = st.columns(3)

col1.metric("Model", "MLP")
col2.metric("Input Features", "39")
col3.metric("Saved Test Samples", "296,699")

st.divider()

if st.button(
    "▶ Run Deep Learning Evaluation",
    type="primary",
    use_container_width=True,
):
    try:
        with st.spinner("Evaluating CICIoT2023 MLP..."):
            st.session_state["ciciot2023_evaluation"] = (
                run_evaluation()
            )
    except Exception as exc:
        st.error(f"Evaluation failed: {exc}")

result = st.session_state.get("ciciot2023_evaluation")

if result is not None:

    st.subheader("Model Performance")

    a, b, c, d = st.columns(4)

    a.metric("Accuracy", f"{result['accuracy']:.2%}")
    b.metric("Precision", f"{result['precision']:.2%}")
    c.metric("Recall", f"{result['recall']:.2%}")
    d.metric("F1-score", f"{result['f1']:.2%}")

    st.caption(
        f"Test samples: {result['samples']:,} | "
        f"Threshold: {result['threshold']:.6f}"
    )

    left, right = st.columns(2)

    with left:
        st.subheader("Confusion Matrix")

        matrix = pd.DataFrame(
            [
                [result["tn"], result["fp"]],
                [result["fn"], result["tp"]],
            ],
            index=["Actual BENIGN", "Actual ATTACK"],
            columns=[
                "Predicted BENIGN",
                "Predicted ATTACK",
            ],
        )

        st.dataframe(matrix, use_container_width=True)

    with right:
        st.subheader("Prediction Distribution")

        distribution = pd.DataFrame(
            {
                "Classification": ["BENIGN", "ATTACK"],
                "Count": [
                    result["predicted_benign"],
                    result["predicted_attack"],
                ],
            }
        ).set_index("Classification")

        st.bar_chart(distribution)

    st.divider()

    st.subheader("Saved Experiment Verification")

    expected = {
        "tn": 96141,
        "fp": 2572,
        "fn": 11490,
        "tp": 186496,
    }

    matches = all(
        result[key] == expected[key]
        for key in expected
    )

    if matches:
        st.success(
            "PASS — Predictions match the saved "
            "CICIoT2023 final test experiment."
        )
    else:
        st.warning(
            "Results differ from the saved experiment. "
            "Review checkpoint, test arrays and threshold."
        )

    st.caption(
        "This verifies the saved test experiment, not "
        "generalization to independent network captures "
        "or compatibility with live packet features."
    )

else:
    st.write(
        "Run the evaluation to calculate actual predictions "
        "from the trained PyTorch model."
    )
