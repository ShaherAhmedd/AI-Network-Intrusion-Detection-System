from pathlib import Path
import ast
import shutil
import sys

ROOT = Path.cwd()
SCRIPT = ROOT / "experiments/deep_learning/step114_pcap_feature_comparison.py"
SOURCE = ROOT / "src/feature_extraction.py"

sys.path.insert(0, str(ROOT / "src"))

from feature_extraction import TCPFlagStats

print("=" * 72)
print("STEP 114A - EXTRACTION ERROR DIAGNOSTIC AND PATCH")
print("=" * 72)

supported = set(TCPFlagStats.FLAG_FEATURE_MAP)

print("\nSupported production TCP flags:")
print(sorted(supported))

if not SCRIPT.exists():
    raise FileNotFoundError(SCRIPT)

original = SCRIPT.read_text(encoding="utf-8-sig")

tree = ast.parse(original)

target = next(
    (
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "tcp_flag_map"
    ),
    None
)

if target is None:
    raise RuntimeError("tcp_flag_map function not found.")

lines = original.splitlines(keepends=True)

replacement = '''
def tcp_flag_map(flag_string):
    flag_letters = {
        "FIN": "F",
        "SYN": "S",
        "RST": "R",
        "PSH": "P",
        "ACK": "A",
        "URG": "U",
        "ECE": "E",
        "CWR": "C",
    }

    return {
        flag: letter in flag_string
        for flag, letter in flag_letters.items()
        if flag in TCPFlagStats.FLAG_FEATURE_MAP
    }

'''

# Add the production flag-class import to the existing import.
import_line = (
    "from feature_extraction import (\n"
    "    BinaryFlagCompatibilityTracker,\n"
    "    packet_to_tracker_input_v2\n"
    ")"
)

updated_import = (
    "from feature_extraction import (\n"
    "    BinaryFlagCompatibilityTracker,\n"
    "    TCPFlagStats,\n"
    "    packet_to_tracker_input_v2\n"
    ")"
)

if import_line not in original:
    raise RuntimeError(
        "Expected feature_extraction import not found. "
        "No changes made."
    )

backup = SCRIPT.with_name(
    "step114_pcap_feature_comparison_before_fix.py"
)

if backup.exists():
    raise RuntimeError(
        f"Backup already exists: {backup}. No changes made."
    )

shutil.copy2(SCRIPT, backup)

patched = (
    "".join(lines[:target.lineno - 1])
    + replacement
    + "".join(lines[target.end_lineno:])
)

patched = patched.replace(
    import_line,
    updated_import,
    1
)

ast.parse(patched)

SCRIPT.write_text(
    patched,
    encoding="utf-8"
)

print("\nPatch applied to STEP 114 test script.")
print("Backup:", backup)
print("Production extractor modified: NO")
print("Model modified: NO")
print("\nRerunning STEP 114...")
