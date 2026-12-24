#!/usr/bin/env python3
"""Simple demo: starts 2 fake functions (fast=5ms on :8080, slow=20ms on :8081)
and sends TCP requests to both so you can watch monitor.py measure each one."""
import socket
import socketserver
import threading
import time


class FakeFunction(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            time.sleep(self.server.delay_s)
            self.wfile.write(b"ok " + line)


def start_function(port: int, delay_ms: float):
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server(("127.0.0.1", port), FakeFunction)
    srv.delay_s = delay_ms / 1000.0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"Started function on :{port} (delay={delay_ms}ms)", flush=True)
    return srv


def send_load(port: int, stop: threading.Event):
    with socket.create_connection(("127.0.0.1", port)) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        f = sock.makefile("rwb", buffering=0)
        while not stop.is_set():
            f.write(b"ping\n")
            if not f.readline():
                break


def main():
    start_function(8080, delay_ms=5)
    start_function(8081, delay_ms=20)

    stop = threading.Event()
    # 4 concurrent clients per function
    for port in (8080, 8081):
        for _ in range(4):
            threading.Thread(target=send_load, args=(port, stop), daemon=True).start()

    print("Sending load to :8080 and :8081... (Ctrl-C to stop)", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()
        print("\nStopped.")


if __name__ == "__main__":
    main()
