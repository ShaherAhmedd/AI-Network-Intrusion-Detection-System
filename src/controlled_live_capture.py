import argparse
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
OUTPUTS = ROOT / "outputs"

def patch_engine(source, mode, log_path):
    tree = ast.parse(source)

    engine_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "LoggedDetectionEngine"
    ]

    if len(engine_calls) != 1:
        raise RuntimeError(
            "Expected exactly one LoggedDetectionEngine "
            "constructor in capture script."
        )

    call = engine_calls[0]

    if any(
        keyword.arg in {
            "termination_aware",
            "fin_grace"
        }
        for keyword in call.keywords
    ):
        raise RuntimeError(
            "Capture script already configures "
            "termination-aware mode."
        )

    call.keywords.extend([
        ast.keyword(
            arg="termination_aware",
            value=ast.Constant(
                value=(mode == "optimized")
            )
        ),
        ast.keyword(
            arg="fin_grace",
            value=ast.Constant(value=0.1)
        )
    ])

    # Replace the log_path argument in the constructor,
    # leaving the original capture and transport code intact.
    found_log_path = False

    for keyword in call.keywords:
        if keyword.arg == "log_path":
            keyword.value = ast.Constant(
                value=str(log_path)
            )
            found_log_path = True

    if not found_log_path:
        raise RuntimeError(
            "LoggedDetectionEngine log_path missing."
        )

    ast.fix_missing_locations(tree)

    return ast.unparse(tree)

def main():
    parser = argparse.ArgumentParser(
        description=(
            "Controlled IDS live-capture launcher. "
            "Existing capture scripts remain unchanged."
        )
    )

    parser.add_argument(
        "--source",
        choices=["local", "remote"],
        required=True
    )

    parser.add_argument(
        "--mode",
        choices=["baseline", "optimized"],
        default="baseline"
    )

    parser.add_argument(
        "--interface",
        help="Local Npcap interface name"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration without capturing"
    )

    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    if args.source == "local":
        original = SRC / "run_detection.py"
    else:
        original = SRC / "remote_live_capture.py"

    if not original.exists():
        raise FileNotFoundError(original)

    OUTPUTS.mkdir(exist_ok=True)

    log_path = (
        OUTPUTS /
        f"controlled_{args.source}_{args.mode}.jsonl"
    )

    source = original.read_text(
        encoding="utf-8-sig"
    )

    patched = patch_engine(
        source,
        args.mode,
        log_path
    )

    compile(
        patched,
        str(original),
        "exec"
    )

    print("=" * 72)
    print("CONTROLLED IDS LIVE CAPTURE")
    print("=" * 72)
    print("Source:", args.source)
    print("Mode:", args.mode)
    print("Original script:", original)
    print("Event log:", log_path)
    print("Termination-aware:", args.mode == "optimized")
    print("FIN grace:", "100 ms")
    print("Production scripts modified:", False)

    if args.dry_run:
        print("\nDRY RUN PASSED")
        print("No packets captured.")
        return

    if args.source == "local" and not args.interface:
        parser.error(
            "--interface is required for local capture"
        )

    with tempfile.TemporaryDirectory(
        prefix="ids_controlled_",
        dir=str(SRC)
    ) as temp_dir:
        temp_script = (
            Path(temp_dir) /
            original.name
        )

        temp_script.write_text(
            patched,
            encoding="utf-8"
        )

        environment = os.environ.copy()

        environment["PYTHONPATH"] = (
            str(SRC)
            + os.pathsep
            + environment.get("PYTHONPATH", "")
        )

        command = [
            sys.executable,
            str(temp_script)
        ]

        if args.source == "local":
            command.extend([
                "--interface",
                args.interface,
                "--timeout",
                str(args.timeout)
            ])

        print("\nStarting capture...")
        print("Press Ctrl+C to stop.")
        print()

        subprocess.run(
            command,
            cwd=str(ROOT),
            env=environment,
            check=True
        )

if __name__ == "__main__":
    main()
