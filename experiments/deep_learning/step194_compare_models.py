import os
import sys
import io
from pathlib import Path
from contextlib import redirect_stdout

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "src"))

from pcap_detection import analyze_pcap

captures = [
    ROOT / "captures" / "ids_lab_capture.pcap",
    ROOT / "captures" / "portscan_attack.pcap",
]

original_setting = os.environ.get("NIDS_MODEL")

try:
    for model in ("HGB", "MLP"):
        os.environ["NIDS_MODEL"] = model

        for capture in captures:
            print("\n" + "=" * 65)
            print("MODEL:", model)
            print("PCAP:", capture.name)
            print("=" * 65)

            if not capture.exists():
                print("PCAP NOT FOUND")
                continue

            output = io.StringIO()

            with redirect_stdout(output):
                analyze_pcap(str(capture))

            lines = output.getvalue().splitlines()

            for line in lines:
                if any(keyword in line for keyword in (
                    "Total analyzed flows:",
                    "ML BENIGN predictions:",
                    "ML ATTACK predictions:",
                    "Behavioral alerts:",
                    "Average ML attack probability:",
                    "FINAL SYSTEM DECISION:"
                )):
                    print(line)

finally:
    if original_setting is None:
        os.environ.pop("NIDS_MODEL", None)
    else:
        os.environ["NIDS_MODEL"] = original_setting

print("\nSTEP 194B COMPLETE")
