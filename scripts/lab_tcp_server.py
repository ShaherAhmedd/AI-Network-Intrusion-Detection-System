import socket
import time

HOST = "192.168.56.1"
PORT = 8765
MAX_CONNECTIONS = 10
DEADLINE_SECONDS = 120

received_total = 0
successful = 0

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(20)
    server.settimeout(1.0)

    print("LAB SERVER READY - 10 connections maximum", flush=True)

    deadline = time.monotonic() + DEADLINE_SECONDS

    while successful < MAX_CONNECTIONS and time.monotonic() < deadline:
        try:
            conn, addr = server.accept()
        except socket.timeout:
            continue

        with conn:
            conn.settimeout(3)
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
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                + f"Content-Length: {len(payload)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + payload
            )

            try:
                conn.sendall(response)
            except OSError:
                pass

            successful += 1
            received_total += len(data)

            print(
                f"Connection {successful}/10 | "
                f"Received {len(data)} bytes | "
                f"From {addr[0]}",
                flush=True
            )

print(f"TEST COMPLETE | Received total: {received_total} bytes")
print("SERVER STOPPED AUTOMATICALLY")
