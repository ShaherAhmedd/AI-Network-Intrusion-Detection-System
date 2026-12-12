from pathlib import Path
import json
import numpy as np
import pandas as pd
import torch
from torch import nn
ROOT = Path.cwd()
BASE = ROOT / 'experiments' / 'deep_learning'
OUTPUT = BASE / 'step213b_pure_vs_mixed_report.json'
if OUTPUT.exists():
    raise FileExistsError(f'Report already exists: {OUTPUT}')
torch.set_num_threads(2)

class BehavioralMLP(nn.Module):

    def __init__(self, input_size):
        super().__init__()
        self.network = nn.Sequential(nn.Linear(input_size, 64), nn.ReLU(), nn.Dropout(0.2), nn.Linear(64, 32), nn.ReLU(), nn.Linear(32, 1))

    def forward(self, x):
        return self.network(x).squeeze(-1)

def evaluate(version):
    folder = BASE / f'behavioral_{version}'
    artifacts = folder / 'experiment_002'
    results = json.loads((artifacts / 'results.json').read_text(encoding='utf-8'))
    checkpoint = torch.load(artifacts / 'behavioral_mlp.pt', map_location='cpu', weights_only=True)
    features = results['features']
    threshold = float(results['threshold'])
    if checkpoint['input_size'] != len(features):
        raise RuntimeError(f'{version}: input dimension mismatch')
    if checkpoint['features'] != features:
        raise RuntimeError(f'{version}: checkpoint feature mismatch')
    with np.load(artifacts / 'scaler.npz', allow_pickle=False) as scaler:
        mean = scaler['mean'].copy()
        scale = scaler['scale'].copy()
    if len(mean) != len(features):
        raise RuntimeError(f'{version}: scaler dimension mismatch')
    data = pd.read_csv(folder / 'behavioral_windows_60s.csv', usecols=['capture', 'label', *features])
    test = data[data['capture'].isin(results['test_captures'])].copy()
    purity_source = pd.read_csv(BASE / 'behavioral_v3' / 'behavioral_windows_60s.csv', usecols=['capture', 'source_ip', 'window_start', 'label', 'attack_flow_count', 'benign_flow_count'])
    original = data[data['capture'].isin(results['test_captures'])][['capture', 'label']].reset_index(drop=True)
    purity = purity_source[purity_source['capture'].isin(results['test_captures'])].reset_index(drop=True)
    if len(original) != len(purity):
        raise RuntimeError(f'{version}: dataset length mismatch')
    if not np.array_equal(original['capture'].to_numpy(), purity['capture'].to_numpy()):
        raise RuntimeError(f'{version}: capture ordering mismatch')
    if not np.array_equal(original['label'].to_numpy(), purity['label'].to_numpy()):
        raise RuntimeError(f'{version}: label ordering mismatch')
    x = test[features].to_numpy(dtype=np.float64)
    x = ((x - mean) / scale).astype(np.float32)
    model = BehavioralMLP(len(features))
    model.load_state_dict(checkpoint['state_dict'])
    model.eval()
    probabilities = []
    with torch.no_grad():
        for start in range(0, len(x), 4096):
            batch = torch.from_numpy(x[start:start + 4096])
            logits = model(batch)
            probs = torch.sigmoid(logits)
            probabilities.append(probs.numpy())
    probabilities = np.concatenate(probabilities)
    predictions = (probabilities >= threshold).astype(int)
    y = test['label'].to_numpy(dtype=int)
    tp = int(((predictions == 1) & (y == 1)).sum())
    fp = int(((predictions == 1) & (y == 0)).sum())
    fn = int(((predictions == 0) & (y == 1)).sum())
    tn = int(((predictions == 0) & (y == 0)).sum())
    actual = {'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn}
    expected = {key: int(results['test'][key]) for key in ['tp', 'fp', 'fn', 'tn']}
    if actual != expected:
        raise RuntimeError(f'{version}: predictions do not reproduce saved test results.\nExpected: {expected}\nActual: {actual}\nStop: model architecture, preprocessing, or row alignment needs verification.')
    purity['prediction'] = predictions
    purity['probability'] = probabilities
    purity['window_type'] = np.select([purity['attack_flow_count'].eq(0), purity['benign_flow_count'].eq(0)], ['BENIGN', 'PURE_ATTACK'], default='MIXED_ATTACK')

    def summarize(group):
        attack = group[group['label'] == 1]
        benign = group[group['label'] == 0]
        detected = int(attack['prediction'].sum())
        return {'windows': int(len(group)), 'attack_windows': int(len(attack)), 'detected_attacks': detected, 'missed_attacks': int(len(attack) - detected), 'recall': detected / len(attack) if len(attack) else None, 'false_positives': int(benign['prediction'].sum())}
    output = {'threshold': threshold, 'test': actual, 'overall': summarize(purity), 'by_window_type': {}, 'by_capture': {}}
    for name, group in purity.groupby('window_type'):
        output['by_window_type'][name] = summarize(group)
    for name, group in purity.groupby('capture'):
        output['by_capture'][name] = {'overall': summarize(group), 'pure_attack': summarize(group[group['window_type'] == 'PURE_ATTACK']), 'mixed_attack': summarize(group[group['window_type'] == 'MIXED_ATTACK'])}
    return output
print('=' * 85)
print('STEP 213B - PURE VS MIXED ATTACK RECALL')
print('=' * 85)
report = {}
for version in ['v2', 'v3']:
    print(f'\nEvaluating {version.upper()}...', flush=True)
    report[version] = evaluate(version)
    result = report[version]
    print('Threshold:', result['threshold'])
    print('Confusion matrix:', result['test'])
    for kind in ['PURE_ATTACK', 'MIXED_ATTACK']:
        row = result['by_window_type'].get(kind)
        if row:
            print(f"{kind}: {row['detected_attacks']}/{row['attack_windows']} detected | Recall={row['recall']:.4%}")
    print('\nBy capture:')
    for capture, details in result['by_capture'].items():
        print(f'  {capture}')
        for kind in ['pure_attack', 'mixed_attack']:
            row = details[kind]
            if row['attack_windows']:
                print(f"    {kind}: {row['detected_attacks']}/{row['attack_windows']} | Recall={row['recall']:.4%}")
        print('    False positives:', details['overall']['false_positives'])
OUTPUT.write_text(json.dumps(report, indent=2), encoding='utf-8')
print('\n' + '=' * 85)
print('STEP 213B COMPLETE')
print('Saved:', OUTPUT)
print('Both saved test confusion matrices reproduced.')
print('No training performed.')
print('Production models unchanged.')
