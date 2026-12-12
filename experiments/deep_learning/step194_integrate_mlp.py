from pathlib import Path
from datetime import datetime
import shutil
import py_compile

ROOT = Path.cwd()
SRC = ROOT / "src"
DL = ROOT / "experiments" / "deep_learning"

live = SRC / "live_detection.py"
source_adapter = DL / "mlp_inference_adapter.py"
target_adapter = SRC / "mlp_inference.py"

backup_dir = DL / "backups" / (
    "step194_" + datetime.now().strftime("%Y%m%d_%H%M%S")
)

if not live.exists() or not source_adapter.exists():
    raise FileNotFoundError("Required production or adapter file missing")

original = live.read_text(encoding="utf-8-sig")
adapter_source = source_adapter.read_text(encoding="utf-8-sig")

if "def _detect_network_flow_hgb(features):" in original:
    raise RuntimeError("Integration already detected. No changes made.")

if target_adapter.exists():
    raise RuntimeError(
        "src/mlp_inference.py already exists. "
        "Stopping to prevent overwrite."
    )

if original.count("def detect_network_flow(features):") != 1:
    raise RuntimeError("Unexpected detection function structure")

if original.count("def analyze_packet_flow(packets):") != 1:
    raise RuntimeError("Unexpected analysis function structure")

old_root = "ROOT = Path(__file__).resolve().parents[2]"
new_root = "ROOT = Path(__file__).resolve().parents[1]"

if adapter_source.count(old_root) != 1:
    raise RuntimeError("Unexpected adapter root configuration")

backup_dir.mkdir(parents=True, exist_ok=False)
shutil.copy2(live, backup_dir / "live_detection.py")

print("Backup:", backup_dir)

try:
    # Copy the validated experiment adapter into src.
    adapter_source = adapter_source.replace(
        old_root, new_root, 1
    )
    target_adapter.write_text(
        adapter_source, encoding="utf-8"
    )

    # Preserve the original HGB function.
    modified = original.replace(
        "def detect_network_flow(features):",
        "def _detect_network_flow_hgb(features):",
        1
    )

    if "import os\n" not in modified:
        modified = modified.replace(
            "import json\n",
            "import json\nimport os\n",
            1
        )

    integration = '''
# STEP 194: Opt-in Deep Learning inference.
# HGB remains the default production model.
_mlp_detection_model = None
_mlp_model_lock = threading.Lock()


def detect_network_flow(features):
    global _mlp_detection_model

    selected = os.environ.get(
        "NIDS_MODEL", "HGB"
    ).strip().upper()

    if selected == "HGB":
        return _detect_network_flow_hgb(features)

    if selected != "MLP":
        raise ValueError(
            f"Unsupported NIDS_MODEL: {selected}"
        )

    if _mlp_detection_model is None:
        with _mlp_model_lock:
            if _mlp_detection_model is None:
                from mlp_inference import MLPInferenceAdapter
                _mlp_detection_model = MLPInferenceAdapter(
                    threshold=0.5
                )

    result = _mlp_detection_model.predict_raw(features)[0]

    # Match the existing detection result contract.
    return {
        "prediction": int(result["prediction"]),
        "classification": result["label"],
        "attack_probability": float(
            result["attack_probability"]
        ),
        "model": "MLP",
    }


'''

    modified = modified.replace(
        "def analyze_packet_flow(packets):",
        integration + "def analyze_packet_flow(packets):",
        1
    )

    live.write_text(modified, encoding="utf-8")

    py_compile.compile(
        str(live), doraise=True
    )
    py_compile.compile(
        str(target_adapter), doraise=True
    )

    print("\nSTEP 194 INTEGRATION: PASS")
    print("Default model: HGB")
    print("Optional model: MLP")
    print("Behavioral detection: unchanged")
    print("MLP threshold: 0.5")
    print("Backup saved:", backup_dir)

except Exception:
    shutil.copy2(
        backup_dir / "live_detection.py", live
    )

    if target_adapter.exists():
        target_adapter.unlink()

    print("Integration failed. Original files restored.")
    raise
