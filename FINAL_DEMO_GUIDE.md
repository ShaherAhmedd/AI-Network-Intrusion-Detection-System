# AI NETWORK INTRUSION DETECTION SYSTEM
## FINAL LIVE DEMO GUIDE

### Environment

- Windows 11: AI Detection Host
- Ubuntu Target: 192.168.56.101
- Windows Host-Only IP: 192.168.56.1
- Network: VirtualBox Host-Only
- Live Model: HistGradientBoostingClassifier
- Additional Detection: Behavioral PortScan Detector

### 1. Start Live Detection (Windows)

Open VS Code PowerShell:

.\.venv\Scripts\python.exe .\src\run_detection.py --interface "VirtualBox Host-Only Ethernet Adapter" --timeout 5

### 2. Generate Normal Traffic

Start HTTP server on Ubuntu Target:

python3 -m http.server 8080 --bind 192.168.56.101

On Windows PowerShell:

1..10 | ForEach-Object {
    Invoke-WebRequest -Uri "http://192.168.56.101:8080/" -UseBasicParsing | Out-Null
}

Expected: HTTP requests succeed. The model should produce flow predictions.

### 3. Generate Controlled PortScan Traffic

Connect to Ubuntu Target using SSH:

ssh idsuser@192.168.56.101

Run:

python3 - <<'PY'
import socket
import time

target = "192.168.56.1"
ports = range(9000, 9060)

start = time.monotonic()

for port in ports:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.03)
        s.connect_ex((target, port))

print("Ports tested:", len(ports))
print("Elapsed:", round(time.monotonic() - start, 3), "seconds")
PY

### 4. Stop Detection

On Windows detection terminal, press Ctrl+C.

Expected summary includes:
- Packets captured
- Flows analyzed
- Predicted BENIGN
- Predicted ATTACK
- Behavioral alerts

### 5. Inspect the JSON Log

Open the latest JSON file in outputs/.

Look for:

"event_type": "BEHAVIORAL"
"attack_type": "PORT_SCAN"
"classification": "ATTACK"

### 6. Explain Results

The HGB model classifies individual flows.

The Behavioral Detector identifies scanning patterns across multiple ports.

The CICIoT2023 MLP and CNN are offline research experiments, not part of this live capture pipeline.

### Limitations

- This is a controlled laboratory demonstration.
- Live detection is not equivalent to guaranteed real-world attack accuracy.
- CICIoT2023 models are not integrated with the 63-feature live traffic extractor.
- The present pipeline detects and logs events; automatic attack blocking has not been verified.
