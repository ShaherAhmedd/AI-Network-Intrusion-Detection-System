from pathlib import Path
import json
import time
import statistics
import gc

import joblib
import numpy as np
import torch
from torch import nn

ROOT = Path("experiments/deep_learning")
FOLDER = ROOT / "unseen_attacks" / "unseen_portscan"

torch.set_num_threads(8)

class MLP(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Linear(63, 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


class CNN1D(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Conv1d(1, 32, 3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(512, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


# Use the exact CNN architecture from training.
class CNN1D(nn.Module):
    def __init__(self):
        super().__init__()
        self.network = nn.Sequential(
            nn.Conv1d(1, 32, 3, padding=1),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.AdaptiveAvgPool1d(8),
            nn.Flatten(),
            nn.Linear(512, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1)
        )

    def forward(self, x):
        return self.network(x).squeeze(1)


print("=" * 72)
print("STEP 63 - REAL-TIME INFERENCE BENCHMARK")
print("=" * 72)

X = np.load(
    FOLDER / "X_test.npy",
    mmap_mode="r"
)

N = min(20000, len(X))

X_scaled = np.nan_to_num(
    np.array(X[:N], dtype=np.float32),
    nan=0.0,
    posinf=0.0,
    neginf=0.0
)

scaler = joblib.load(FOLDER / "scaler.joblib")

X_raw = scaler.inverse_transform(
    X_scaled
)

models = {}

print("\nLoading models...", flush=True)

start = time.perf_counter()
models["HGB"] = joblib.load(
    FOLDER / "hgb_model.joblib"
)
hgb_load = time.perf_counter() - start

start = time.perf_counter()
mlp = MLP()
mlp.load_state_dict(
    torch.load(
        FOLDER / "mlp_best.pt",
        map_location="cpu",
        weights_only=True
    )
)
mlp.eval()
models["MLP"] = mlp
mlp_load = time.perf_counter() - start

start = time.perf_counter()
cnn = CNN1D()
cnn.load_state_dict(
    torch.load(
        FOLDER / "cnn1d_best.pt",
        map_location="cpu",
        weights_only=True
    )
)
cnn.eval()
models["CNN"] = cnn
cnn_load = time.perf_counter() - start

start = time.perf_counter()
models["IsolationForest"] = joblib.load(
    FOLDER / "isolation_forest.joblib"
)
iso_load = time.perf_counter() - start

load_times = {
    "HGB": hgb_load,
    "MLP": mlp_load,
    "CNN": cnn_load,
    "IsolationForest": iso_load
}


def predict(model_name, start_idx, end_idx):
    if model_name == "HGB":
        return models["HGB"].predict_proba(
            X_raw[start_idx:end_idx]
        )[:, 1]

    if model_name == "IsolationForest":
        return -models["IsolationForest"].score_samples(
            X_scaled[start_idx:end_idx]
        )

    batch = torch.from_numpy(
        X_scaled[start_idx:end_idx]
    )

    if model_name == "CNN":
        batch = batch.unsqueeze(1)

    with torch.inference_mode():
        return torch.sigmoid(
            models[model_name](batch)
        ).numpy()


results = []

BATCH_SIZES = [1, 32, 256, 1024]
REPEATS = 3

for name in models:
    print("\n" + "-" * 72)
    print("MODEL:", name)
    print(
        f"Cold model loading: {load_times[name]:.4f}s"
    )
    print("-" * 72)

    for batch_size in BATCH_SIZES:

        # Use a fixed number of records for each
        # benchmark configuration.
        sample_count = min(N, 4096)

        # Warm-up before measurement.
        for _ in range(3):
            predict(
                name,
                0,
                min(batch_size, sample_count)
            )

        run_times = []
        batch_latencies = []

        for repeat in range(REPEATS):
            start_total = time.perf_counter()

            for i in range(
                0, sample_count, batch_size
            ):
                end = min(
                    i + batch_size,
                    sample_count
                )

                start_batch = time.perf_counter()

                predict(name, i, end)

                elapsed_batch = (
                    time.perf_counter()
                    - start_batch
                )

                batch_latencies.append(
                    elapsed_batch * 1000
                )

            run_times.append(
                time.perf_counter()
                - start_total
            )

        median_runtime = statistics.median(
            run_times
        )

        throughput = (
            sample_count / median_runtime
        )

        median_batch_ms = statistics.median(
            batch_latencies
        )

        p95_batch_ms = float(
            np.percentile(
                batch_latencies, 95
            )
        )

        result = {
            "model": name,
            "batch_size": batch_size,
            "records": sample_count,
            "repeats": REPEATS,
            "median_total_seconds": median_runtime,
            "throughput_flows_per_second": throughput,
            "median_batch_latency_ms": median_batch_ms,
            "p95_batch_latency_ms": p95_batch_ms,
            "model_load_seconds": load_times[name],
            "device": "CPU"
        }

        results.append(result)

        print(
            f"Batch={batch_size:4d} | "
            f"Throughput={throughput:10.1f} flows/s | "
            f"Median batch={median_batch_ms:9.3f} ms | "
            f"P95 batch={p95_batch_ms:9.3f} ms",
            flush=True
        )

    gc.collect()

output = (
    ROOT
    / "unseen_attacks"
    / "realtime_inference_benchmark.json"
)

output.write_text(
    json.dumps(results, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 63 COMPLETE")
print("=" * 72)
print("Results saved:", output)
print("Models and datasets unchanged.")
print(
    "NOTE: Model inference only; excludes capture, "
    "flow extraction and alert delivery."
)
