from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = PROJECT_ROOT / "DATA"

files = sorted(DATA_PATH.glob("*.parquet"))
assert len(files) == 8, f"Expected 8 files, found {len(files)}"

print("Loading CIC-IDS2017 dataset...", flush=True)

dataframes = []

for file in files:
    df_part = pd.read_parquet(file)
    dataframes.append(df_part)
    print(f"Loaded {file.name}: {len(df_part):,} rows", flush=True)

df_all = pd.concat(dataframes, ignore_index=True)
del dataframes

print("\nOriginal dataset shape:", df_all.shape)
assert len(df_all) == 2_313_810, "Unexpected dataset size!"

print("Dataset loading completed successfully!")

# STEP 2: Remove exact duplicate records
print("\nRemoving exact duplicate records...", flush=True)

rows_before = len(df_all)

df_clean = df_all.drop_duplicates(keep="first").copy()
df_clean.reset_index(drop=True, inplace=True)

rows_after = len(df_clean)

print(f"Original records: {rows_before:,}")
print(f"Records removed: {rows_before - rows_after:,}")
print(f"Remaining records: {rows_after:,}")
print(f"Remaining exact duplicates: {df_clean.duplicated().sum():,}")

del df_all

print("Exact duplicate removal completed successfully!")

# STEP 3: Standardize attack labels
print("\nStandardizing attack labels...", flush=True)

label_mapping = {
    "Web Attack \ufffd Brute Force": "Web Attack - Brute Force",
    "Web Attack \ufffd XSS": "Web Attack - XSS",
    "Web Attack \ufffd Sql Injection": "Web Attack - SQL Injection"
}

df_clean["Label"] = df_clean["Label"].replace(label_mapping)

# STEP 4: Create binary classification target
# 0 = Benign, 1 = Attack
df_clean["Binary_Label"] = (
    df_clean["Label"] != "Benign"
).astype("int8")

print("Unique attack categories:", df_clean["Label"].nunique())
print("Missing labels:", df_clean["Label"].isna().sum())

print("\nBinary class distribution:")
print(
    df_clean["Binary_Label"]
    .value_counts()
    .sort_index()
    .rename(index={0: "BENIGN", 1: "ATTACK"})
    .to_string()
)

print("\nDataset shape:", df_clean.shape)
print("Label preparation completed successfully!")

# STEP 5: Select the original 63 model features
import json

SCHEMA_PATH = PROJECT_ROOT / "models" / "feature_schema.json"

with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
    schema = json.load(f)

feature_columns = schema["feature_names"]

assert len(feature_columns) == 63, "Expected exactly 63 features!"
assert len(set(feature_columns)) == 63, "Duplicate feature names!"

missing_features = [
    col for col in feature_columns
    if col not in df_clean.columns
]

assert not missing_features, f"Missing features: {missing_features}"

# Keep only model features and target labels
df_clean = df_clean[
    feature_columns + ["Label", "Binary_Label"]
].copy()

print("\nFEATURE SELECTION")
print("=" * 50)
print("Selected features:", len(feature_columns))
print("Dataset shape:", df_clean.shape)
print("Feature order matches saved HGB schema: True")
print("Feature selection completed successfully!")

# STEP 6: Handle invalid negative measurements
print("\nHANDLING INVALID NEGATIVE VALUES", flush=True)

tcp_window_columns = [
    "Init Fwd Win Bytes",
    "Init Bwd Win Bytes"
]

other_negative_columns = [
    col for col in feature_columns
    if col not in tcp_window_columns
    and (df_clean[col] < 0).any()
]

print("Features with invalid negative values:", other_negative_columns)

invalid_count = int(
    (df_clean[other_negative_columns] < 0).sum().sum()
)

df_clean[other_negative_columns] = (
    df_clean[other_negative_columns]
    .mask(df_clean[other_negative_columns] < 0)
)

print(f"Invalid measurements converted to NaN: {invalid_count:,}")
print(f"Dataset shape: {df_clean.shape}")
print("Invalid-value handling completed successfully!")

# STEP 7: Audit conflicting feature vectors
print("\nAUDITING CONFLICTING FEATURE VECTORS", flush=True)

feature_hashes = pd.util.hash_pandas_object(
    df_clean[feature_columns],
    index=False
)

audit_df = pd.DataFrame({
    "Feature_Hash": feature_hashes.to_numpy(),
    "Binary_Label": df_clean["Binary_Label"].to_numpy()
})

label_counts = audit_df.groupby(
    "Feature_Hash"
)["Binary_Label"].nunique()

conflicting_hashes = label_counts.index[label_counts > 1]

print(f"Conflicting feature-hash groups: {len(conflicting_hashes):,}")

conflicting_mask = audit_df["Feature_Hash"].isin(
    conflicting_hashes
)

print(f"Records in conflicting groups: {conflicting_mask.sum():,}")
print("Conflict audit completed!")

# STEP 8: Remove conflicting feature vectors
print("\nFINAL DATA CLEANUP", flush=True)

# Confirm conflicting binary labels using exact feature equality.
# Preserve the original DataFrame indexes throughout this operation.
candidate_mask = feature_hashes.isin(conflicting_hashes)

candidates = df_clean.loc[
    candidate_mask,
    feature_columns + ["Binary_Label"]
].copy()

if len(candidates):
    conflict_counts = candidates.groupby(
        feature_columns,
        dropna=False,
        sort=False
    )["Binary_Label"].transform("nunique")

    conflicting_rows = candidates.index[
        conflict_counts > 1
    ]
else:
    conflicting_rows = candidates.index

print("Confirmed conflicting rows:", len(conflicting_rows))

# Drop the actual original indexes, not merge-generated indexes.
df_clean = df_clean.drop(index=conflicting_rows)

# Match the notebook's final full-record duplicate cleanup.
before = len(df_clean)
df_clean = df_clean.drop_duplicates(
    keep="first"
).reset_index(drop=True)

print("Additional duplicates removed:", before - len(df_clean))
print("Final cleaned records:", len(df_clean))

# STEP 9: Stratified train/validation/test split
from sklearn.model_selection import train_test_split

train_df, temp_df = train_test_split(
    df_clean,
    test_size=0.30,
    random_state=42,
    stratify=df_clean["Label"]
)

val_df, test_df = train_test_split(
    temp_df,
    test_size=0.50,
    random_state=42,
    stratify=temp_df["Label"]
)

del df_clean, temp_df

# STEP 10: Impute and scale using training data only
import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
import joblib

output_dir = PROJECT_ROOT / "experiments" / "deep_learning" / "processed"
output_dir.mkdir(parents=True, exist_ok=True)

imputer = SimpleImputer(strategy="median")
scaler = StandardScaler()

X_train = imputer.fit_transform(train_df[feature_columns])
X_train = scaler.fit_transform(X_train).astype(np.float32)

joblib.dump(imputer, output_dir / "imputer.joblib")
joblib.dump(scaler, output_dir / "scaler.joblib")

np.save(output_dir / "X_train.npy", X_train)
np.save(output_dir / "y_train.npy", train_df["Binary_Label"].to_numpy())

del X_train

for name, split_df in [
    ("val", val_df),
    ("test", test_df)
]:
    X = imputer.transform(split_df[feature_columns])
    X = scaler.transform(X).astype(np.float32)

    np.save(output_dir / f"X_{name}.npy", X)
    np.save(
        output_dir / f"y_{name}.npy",
        split_df["Binary_Label"].to_numpy()
    )
    del X

print("\nDATASET PREPARATION COMPLETE")
print("=" * 50)
print("Training records:", len(train_df))
print("Validation records:", len(val_df))
print("Testing records:", len(test_df))
print("Features:", len(feature_columns))
print("Saved to:", output_dir)
print("Ready for Deep Learning experiments!")
