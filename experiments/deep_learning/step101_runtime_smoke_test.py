from pathlib import Path
import ast
import importlib.util
import json
import sys
import tempfile
from unittest.mock import patch

ROOT = Path.cwd()
SRC = ROOT / "src"
OUT = ROOT / "experiments/deep_learning"
OUT.mkdir(parents=True, exist_ok=True)

sys.path.insert(0, str(SRC))

from controlled_live_capture import patch_engine

RESULTS = []

print("=" * 72)
print("STEP 101 - SAFE LIVE-CAPTURE RUNTIME SMOKE TEST")
print("=" * 72)

for capture_source in ("local", "remote"):
    original = SRC / (
        "run_detection.py"
        if capture_source == "local"
        else "remote_live_capture.py"
    )

    source_text = original.read_text(
        encoding="utf-8-sig"
    )

    for mode in ("baseline", "optimized"):
        log_path = (
            ROOT / "outputs"
            / f"controlled_{capture_source}_{mode}.jsonl"
        )

        patched_source = patch_engine(
            source_text,
            mode,
            log_path
        )

        tree = ast.parse(patched_source)

        engine_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "LoggedDetectionEngine"
        ]

        if len(engine_calls) != 1:
            raise AssertionError(
                "Expected exactly one engine constructor."
            )

        keywords = {
            keyword.arg: keyword.value
            for keyword in engine_calls[0].keywords
        }

        actual_termination = ast.literal_eval(
            keywords["termination_aware"]
        )

        actual_grace = ast.literal_eval(
            keywords["fin_grace"]
        )

        actual_log = ast.literal_eval(
            keywords["log_path"]
        )

        expected_termination = (
            mode == "optimized"
        )

        assert actual_termination == expected_termination
        assert actual_grace == 0.1
        assert actual_log == str(log_path)

        # Place the temporary module inside src, exactly
        # as the controlled launcher now does.
        with tempfile.TemporaryDirectory(
            prefix="ids_step101_",
            dir=str(SRC)
        ) as temp_dir:
            temp_path = (
                Path(temp_dir) / original.name
            )

            temp_path.write_text(
                patched_source,
                encoding="utf-8"
            )

            spec = importlib.util.spec_from_file_location(
                f"step101_{capture_source}_{mode}",
                temp_path
            )

            module = importlib.util.module_from_spec(
                spec
            )

            # Importing the module must not initiate
            # packet capture or SSH connections.
            with patch(
                "scapy.all.sniff",
                side_effect=RuntimeError(
                    "Unexpected packet capture"
                )
            ), patch(
                "subprocess.Popen",
                side_effect=RuntimeError(
                    "Unexpected SSH process"
                )
            ):
                spec.loader.exec_module(module)

            # Verify the imported module's actual file
            # location rather than assuming a ROOT variable.
            module_file = Path(module.__file__).resolve()

            assert module_file == temp_path.resolve()
            assert module_file.parent.parent.resolve() == SRC.resolve()
            assert module_file.parent.parent.parent.resolve() == ROOT.resolve()

        result = {
            "source": capture_source,
            "mode": mode,
            "passed": True,
            "termination_aware": actual_termination,
            "fin_grace": actual_grace,
            "log_path": actual_log,
            "imports_successful": True,
            "project_root_correct": True,
            "network_capture_started": False
        }

        RESULTS.append(result)

        print(
            f"PASS | {capture_source} / {mode}"
        )
        print(
            "  Termination-aware:",
            actual_termination
        )
        print(
            "  JSONL:",
            log_path.name
        )
        print(
            "  Project root:",
            ROOT
        )

report = {
    "step": 101,
    "passed": len(RESULTS),
    "total": 4,
    "tests": RESULTS,
    "production_modified": False,
    "network_capture_started": False
}

report_path = (
    OUT / "step101_runtime_smoke_test.json"
)

report_path.write_text(
    json.dumps(report, indent=2),
    encoding="utf-8"
)

print("\n" + "=" * 72)
print("STEP 101 SUMMARY")
print("=" * 72)

print(
    f"Passed: {len(RESULTS)}/4"
)
print("Production files modified: NO")
print("Network capture started: NO")
print("Report:", report_path)
print("\nSTEP 101 COMPLETE")
