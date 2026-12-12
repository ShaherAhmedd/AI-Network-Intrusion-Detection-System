from pathlib import Path
from datetime import datetime
import shutil
import ast

ROOT = Path.cwd()
target = ROOT / "src" / "pcap_detection.py"
backup_dir = (
    ROOT / "experiments" / "deep_learning" / "backups"
    / ("step198_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
)

original = target.read_text(encoding="utf-8-sig")

if "detection_sources" in original:
    raise RuntimeError("Attribution appears to exist already. Stopping.")

decision_anchor = """    final_attack_detected = (
        ml_attack_detected or behavioral_attack_detected
    )
"""

return_anchor = """        "behavioral_alerts": behavioral_alerts,
        "final_decision": ("""

if original.count(decision_anchor) != 1:
    raise RuntimeError("Unexpected decision block. No changes made.")

if original.count(return_anchor) != 1:
    raise RuntimeError("Unexpected return block. No changes made.")

addition = """    detection_sources = []

    if ml_attack_detected:
        detection_sources.append("AI_MODEL")

    if behavioral_attack_detected:
        detection_sources.append("BEHAVIORAL")

    detection_source = (
        " + ".join(detection_sources)
        if detection_sources else "NONE"
    )

"""

modified = original.replace(
    decision_anchor,
    addition + decision_anchor,
    1
)

modified = modified.replace(
    '    print("\\nAnalysis completed successfully.")',
    '''    print("Detection source:", detection_source)

    model_names = sorted({
        str(result["model"]) for result in results
    })
    print("AI model(s):", ", ".join(model_names) if model_names else "NONE")

    print("\\nAnalysis completed successfully.")''',
    1
)

modified = modified.replace(
    return_anchor,
    '''        "behavioral_alerts": behavioral_alerts,
        "detection_source": detection_source,
        "detection_sources": detection_sources,
        "ai_attack_count": counts.get("ATTACK", 0),
        "behavioral_alert_count": len(behavioral_alerts),
        "ai_models": sorted({
            str(result["model"]) for result in results
        }),
        "final_decision": (''',
    1
)

ast.parse(modified)

backup_dir.mkdir(parents=True, exist_ok=False)
backup = backup_dir / "pcap_detection.py"
shutil.copy2(target, backup)

try:
    target.write_text(modified, encoding="utf-8")
    ast.parse(target.read_text(encoding="utf-8-sig"))
except Exception:
    shutil.copy2(backup, target)
    raise

print("=" * 65)
print("STEP 198 - HYBRID ATTRIBUTION INTEGRATION")
print("=" * 65)
print("Integration: PASS")
print("Backup:", backup)
print("Decision logic: unchanged")
print("MLP/HGB models: unchanged")
print("Behavioral detection: unchanged")
