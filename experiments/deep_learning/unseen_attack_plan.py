from pathlib import Path
import pandas as pd

root = Path("DATA")
files = sorted(root.glob("*.parquet"))

targets = {
    "Bot": "Botnet-Friday",
    "PortScan": "Portscan-Friday"
}

print("=" * 75)
print("STEP 54 - UNSEEN ATTACK EXPERIMENT PLAN")
print("=" * 75)

for target, filename_prefix in targets.items():

    matching = [
        file for file in files
        if file.name.startswith(filename_prefix)
    ]

    assert len(matching) == 1, (
        f"Expected one file for {target}, found {len(matching)}"
    )

    file = matching[0]

    labels = pd.read_parquet(
        file,
        columns=["Label"]
    )["Label"]

    attack_mask = labels.eq(target)

    target_count = int(attack_mask.sum())
    benign_count = int(labels.eq("Benign").sum())

    print(f"\nEXPERIMENT: UNSEEN {target.upper()}")
    print("-" * 60)
    print("Held-out capture:", file.name)
    print("Target attacks:", f"{target_count:,}")
    print("Benign records:", f"{benign_count:,}")
    print("Total capture records:", f"{len(labels):,}")

    assert target_count > 0
    assert benign_count > 0
    assert set(labels.unique()) == {"Benign", target}

    print("\nProposed protocol:")
    print("1. Exclude the complete target capture from training.")
    print("2. Train using other captures and attack categories.")
    print("3. Select thresholds using non-target validation data.")
    print("4. Evaluate on the held-out capture.")
    print("5. Report target recall, FPR, precision and F1.")

print("\n" + "=" * 75)
print("EXPERIMENT PLAN VERIFIED")
print("No existing datasets or models modified.")
print("=" * 75)
