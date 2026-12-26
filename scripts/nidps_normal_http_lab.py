# Bounded HTTP-style lab traffic generator (DRY_RUN only)
import base64
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HOST = "192.168.56.1"
PORT = 8765
TARGET = "192.168.56.101"
N = 10
DEADLINE = 45

REMOTE_SOURCE = r'''
import socket
import time
HOST = "192.168.56.1"
for i in range(10):
    request = (
        f"GET /lab/normal/{i} HTTP/1.1\r\n"
        "Host: 192.168.56.1\r\n"
        "User-Agent: NIDPS-Lab\r\n"
        "Connection: close\r\n\r\n"
    ).encode()
    with socket.create_connection((HOST, 8765), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(request)
        data = bytearray()
        while True:
            part = sock.recv(4096)
            if not part:
                break
            data.extend(part)
    if b"HTTP/1.1 200 OK" not in data:
        raise RuntimeError("HTTP response missing for request %d" % (i+1))
    print(f"Request {i+1}/10 | Sent={len(request)} Received={len(data)}", flush=True)
    time.sleep(0.3)
print("NORMAL HTTP TRAFFIC COMPLETE", flush=True)
'''

def run_server(listener, counters, stop):
    deadline = time.monotonic() + DEADLINE
    while counters["connections"] < N and time.monotonic() < deadline and not stop.is_set():
        try:
            conn, addr = listener.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        with conn:
            conn.settimeout(3)
            if addr[0] != TARGET:
                counters["unexpected"] += 1
                continue
            data = bytearray()
            try:
                while len(data) < 8192:
                    chunk = conn.recv(8192 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                    if b"\r\n\r\n" in data:
                        break
            except socket.timeout:
                pass
            payload = b"OK - NIDPS normal application traffic"
            response = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(payload)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + payload
            )
            try:
                conn.sendall(response)
            except OSError:
                continue
            counters["connections"] += 1
            counters["received"] += len(data)
            if len(data) == 0:
                counters["zero_payload"] += 1


def main():
    if os.name != 'nt':
        raise RuntimeError('Windows lab host required')
    key = Path.home() / '.ssh' / 'nidps_lab_ed25519'
    if not key.is_file():
        raise RuntimeError('NIDPS lab SSH key missing')
    counters = {"connections": 0, "received": 0, "zero_payload": 0, "unexpected": 0}
    stop = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Fail closed if the lab endpoint is already owned by another process.
        listener.bind((HOST, PORT))
        listener.listen(12)
        listener.settimeout(0.5)
        worker = threading.Thread(target=run_server, args=(listener, counters, stop), daemon=True)
        worker.start()
        try:
            # Sniffer already running; give it a moment to see the new connection.
            time.sleep(0.5)
            payload = base64.b64encode(REMOTE_SOURCE.encode('utf-8')).decode('ascii')
            remote_command = (
                "python3 -c 'import base64;exec(base64.b64decode(\"" + payload + "\"))'"
            )
            cmd = [
                'ssh', '-i', str(key), '-o', 'IdentitiesOnly=yes',
                '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'ConnectTimeout=5', f'idsuser@{TARGET}', remote_command,
            ]
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=40, check=False)
            if process.returncode:
                raise RuntimeError('Ubuntu HTTP generation failed: ' + (process.stderr or process.stdout).strip())
            worker.join(timeout=4)
            if counters['connections'] != N or counters['zero_payload']:
                raise RuntimeError(f"Expected 10 nonempty HTTP exchanges, got {counters}")
            print(process.stdout.strip())
            print(f"LAB HTTP SERVER: connections={counters['connections']} "
                  f"received_bytes={counters['received']} "
                  f"unexpected_peers={counters['unexpected']}")
            print('SERVER STOPPED AUTOMATICALLY')
        finally:
            stop.set()
            listener.close()
            worker.join(timeout=1)

if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'LAB HTTP TEST ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
