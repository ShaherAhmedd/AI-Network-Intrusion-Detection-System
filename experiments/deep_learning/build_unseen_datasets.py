from pathlib import Path
import json
import gc

import joblib
import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

ROOT = Path.cwd()
DATA = ROOT / "DATA"
OUT = ROOT / "experiments" / "deep_learning" / "unseen_attacks"
OUT.mkdir(parents=True, exist_ok=True)

schema = json.loads(
    (ROOT / "models" / "feature_schema.json").read_text(
        encoding="utf-8-sig"
    )
)
features = schema["feature_names"]

assert len(features) == 63

experiments = {
    "unseen_bot": {
        "target": "Bot",
        "capture": "Botnet-Friday-no-metadata.parquet"
    },
    "unseen_portscan": {
        "target": "PortScan",
        "capture": "Portscan-Friday-no-metadata.parquet"
    }
}

tcp_windows = {
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes"
}

def load_capture(path):
    df = pd.read_parquet(
        path,
        columns=features + ["Label"]
    )

    df["Binary_Label"] = (
        df["Label"] != "Benign"
    ).astype("int8")

    return df

def clean_training(df):
    before = len(df)

    df = df.drop_duplicates(
        keep="first"
    ).reset_index(drop=True)

    print("Training exact duplicates removed:",
          f"{before - len(df):,}")

    hashes = pd.util.hash_pandas_object(
        df[features],
        index=False
    )

    hash_label_counts = (
        pd.DataFrame({
            "hash": hashes.to_numpy(),
            "label": df["Binary_Label"].to_numpy()
        })
        .groupby("hash")["label"]
        .nunique()
    )

    suspect_hashes = hash_label_counts.index[
        hash_label_counts > 1
    ]

    candidates = df.loc[
        hashes.isin(suspect_hashes),
        features + ["Binary_Label"]
    ]

    if len(candidates):
        counts = candidates.groupby(
            features,
            dropna=False,
            sort=False
        )["Binary_Label"].transform("nunique")

        conflicting_indexes = candidates.index[
            counts > 1
        ]
    else:
        conflicting_indexes = candidates.index

    print("Conflicting training rows removed:",
          f"{len(conflicting_indexes):,}")

    df = df.drop(
        index=conflicting_indexes
    ).reset_index(drop=True)

    return df

for name, config in experiments.items():
    print("\n" + "=" * 72)
    print("BUILDING:", name.upper())
    print("=" * 72)

    output = OUT / name
    output.mkdir(parents=True, exist_ok=True)

    heldout = DATA / config["capture"]

    training_files = [
        p for p in sorted(DATA.glob("*.parquet"))
        if p.name != config["capture"]
    ]

    assert len(training_files) == 7
    assert heldout.exists()

    training_parts = []

    for path in training_files:
        part = load_capture(path)
        training_parts.append(part)

    train_pool = pd.concat(
        training_parts,
        ignore_index=True
    )

    del training_parts
    gc.collect()

    test_df = load_capture(heldout)

    # Convert invalid negative measurements to NaN.
    # Preserve TCP window -1 sentinel values.
    negative_cols = [
        col for col in features
        if col not in tcp_windows
        and (
            (train_pool[col] < 0).any()
            or (test_df[col] < 0).any()
        )
    ]

    for col in negative_cols:
        train_pool[col] = train_pool[col].mask(
            train_pool[col] < 0
        )

        test_df[col] = test_df[col].mask(
            test_df[col] < 0
        )

    # Training cleanup never uses held-out rows.
    train_pool = clean_training(train_pool)

    # Verify target category absent from training.
    assert not train_pool["Label"].eq(
        config["target"]
    ).any()

    # Stratify on multiclass labels when possible.
    train_df, val_df = train_test_split(
        train_pool,
        test_size=0.15,
        random_state=42,
        stratify=train_pool["Label"]
    )

    del train_pool
    gc.collect()

    imputer = SimpleImputer(
        strategy="median",
        keep_empty_features=True
    )

    scaler = StandardScaler()

    print("\nFitting training-only preprocessing...")

    X_train = imputer.fit_transform(
        train_df[features]
    )

    X_train = scaler.fit_transform(
        X_train
    ).astype(np.float32)

    joblib.dump(
        imputer,
        output / "imputer.joblib"
    )

    joblib.dump(
        scaler,
        output / "scaler.joblib"
    )

    np.save(output / "X_train.npy", X_train)
    np.save(
        output / "y_train.npy",
        train_df["Binary_Label"].to_numpy()
    )

    del X_train
    gc.collect()

    for split, frame in [
        ("val", val_df),
        ("test", test_df)
    ]:
        X = imputer.transform(frame[features])
        X = scaler.transform(X).astype(np.float32)

        np.save(output / f"X_{split}.npy", X)
        np.save(
            output / f"y_{split}.npy",
            frame["Binary_Label"].to_numpy()
        )

        del X
        gc.collect()

    counts = {}

    for split, frame in [
        ("train", train_df),
        ("val", val_df),
        ("test", test_df)
    ]:
        counts[split] = {
            "total": int(len(frame)),
            "benign": int(
                (frame["Binary_Label"] == 0).sum()
            ),
            "attacks": int(
                (frame["Binary_Label"] == 1).sum()
            )
        }

    metadata = {
        "experiment": name,
        "excluded_category": config["target"],
        "heldout_capture": config["capture"],
        "features": len(features),
        "splits": counts,
        "test_attack_labels": test_df.loc[
            test_df["Binary_Label"] == 1,
            "Label"
        ].value_counts().to_dict()
    }

    (output / "metadata.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8"
    )

    print("\nDATASET SUMMARY")

    for split, info in counts.items():
        print(
            f"{split.upper():5s}: "
            f"{info['total']:,} records | "
            f"{info['benign']:,} benign | "
            f"{info['attacks']:,} attacks"
        )

    print("Saved to:", output)

    del train_df, val_df, test_df
    gc.collect()

print("\n" + "=" * 72)
print("STEP 55 COMPLETE")
print("Both unseen-attack datasets created.")
print("Existing models and datasets unchanged.")
print("=" * 72)
