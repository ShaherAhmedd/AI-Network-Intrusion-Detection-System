from pathlib import Path
import ast
import json
import subprocess
import sys

ROOT = Path.cwd()
BASE = ROOT / "experiments" / "deep_learning"
TARGET = BASE / "step213_pure_vs_mixed.py"


# Reuse the exact architecture and preprocessing conventions
# from the successful training scripts.
sources = {
    "V2": BASE / "step205f_train_experiment_002.py",
    "V3": BASE / "step211c_train_v3_experiment_002.py",
}

for name, path in sources.items():
    if not path.exists():
        raise FileNotFoundError(f"{name} training script missing: {path}")

# First inspect model definitions and saved artifact structure.
# Do not assume checkpoint keys or scaler array names.
for version in ("v2", "v3"):
    folder = BASE / f"behavioral_{version}" / "experiment_002"

    results = json.loads(
        (folder / "results.json").read_text(encoding="utf-8")
    )

    import numpy as np
    import torch

    checkpoint = torch.load(
        folder / "behavioral_mlp.pt",
        map_location="cpu",
        weights_only=True
    )

    with np.load(folder / "scaler.npz", allow_pickle=False) as scaler:
        scaler_info = {
            key: {
                "shape": list(scaler[key].shape),
                "dtype": str(scaler[key].dtype)
            }
            for key in scaler.files
        }

    print(f"\n{'=' * 75}")
    print(f"{version.upper()} ARTIFACT INSPECTION")
    print("=" * 75)

    print("\nResults JSON:")
    print(json.dumps(results, indent=2)[:5000])

    print("\nCheckpoint:")
    if isinstance(checkpoint, dict):
        for key, value in checkpoint.items():
            if isinstance(value, torch.Tensor):
                print(key, tuple(value.shape))
            else:
                print(key, type(value).__name__)
    else:
        print(type(checkpoint).__name__)

    print("\nScaler:")
    print(json.dumps(scaler_info, indent=2))

print("\n" + "=" * 75)
print("STEP 213A COMPLETE - ARTIFACT STRUCTURE VERIFIED")
print("No training performed.")
print("No models modified.")
print("=" * 75)
