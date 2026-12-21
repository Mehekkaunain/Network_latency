#!/usr/bin/env python3
"""
companion_probe_server.py
=========================
Companion UDP Echo & TCP/HTTP Health Server for controlled lab testing.

Project : Network Latency and Connectivity Forensic Analyzer
Student : MEHEK KAUNAIN SABA (Register No: 26MSDFR040)
Domain  : B - Wireless & Network Forensics

Purpose :
  Runs on the companion laptop / Raspberry Pi inside the authorised 2.4 GHz
  Wi-Fi test network. Replies to ESP32-S3 UDP Echo probes (port 5055) and
  TCP/HTTP health probes (port 8080) with optional controlled latency/loss
  fault injection so students can run repeatable forensic experiments.

Usage:
  # Normal clean baseline mode:
  python companion_probe_server.py

  # Controlled fault injection demo (e.g., 120 ms delay, 15% packet drop):
  python companion_probe_server.py --delay-ms 120 --drop-pct 15
"""

import argparse
import datetime
import json
import random
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATS = {
    "udp_received": 0,
    "udp_replied": 0,
    "udp_dropped": 0,
    "http_requests": 0,
    "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
}
STATS_LOCK = threading.Lock()


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def run_udp_echo(bind_ip: str, port: int, delay_ms: float, jitter_ms: float, drop_pct: float) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    print(f"[UDP] Echo probe server listening on {bind_ip}:{port} "
          f"(delay={delay_ms}ms, jitter=+/-{jitter_ms}ms, drop={drop_pct}%)")

    while True:
        data, addr = sock.recvfrom(2048)
        msg = data.decode("utf-8", errors="replace").strip()

        with STATS_LOCK:
            STATS["udp_received"] += 1

        if drop_pct > 0 and random.uniform(0, 100) < drop_pct:
            with STATS_LOCK:
                STATS["udp_dropped"] += 1
            print(f"[{utc_now()}] [UDP] INJECTED DROP from {addr[0]}:{addr[1]} | {msg}")
            continue

        total_delay = max(0.0, delay_ms + (random.uniform(-jitter_ms, jitter_ms) if jitter_ms > 0 else 0.0))
        if total_delay > 0:
            time.sleep(total_delay / 1000.0)

        sock.sendto(data, addr)
        with STATS_LOCK:
            STATS["udp_replied"] += 1
        print(f"[{utc_now()}] [UDP] ECHO -> {addr[0]}:{addr[1]} | delay={total_delay:.1f}ms | {msg}")


def make_http_handler(delay_ms: float, drop_pct: float):
    class HealthHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            with STATS_LOCK:
                STATS["http_requests"] += 1
                snapshot = dict(STATS)

            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)

            payload = {
                "service": "NLFA-Companion-Probe-Server",
                "register_number": "26MSDFR040",
                "timestamp_utc": utc_now(),
                "fault_injection": {"delay_ms": delay_ms, "drop_pct": drop_pct},
                "stats": snapshot,
            }
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            print(f"[{utc_now()}] [HTTP] {self.client_address[0]} - {format % args}")

    return HealthHandler


def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.168.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def main():
    parser = argparse.ArgumentParser(description="Companion UDP Echo & HTTP Probe Server (26MSDFR040)")
    parser.add_argument("--bind", default="0.0.0.0", help="IP interface to bind (default: 0.0.0.0)")
    parser.add_argument("--udp-port", type=int, default=5055, help="UDP Echo port (default: 5055)")
    parser.add_argument("--http-port", type=int, default=8080, help="TCP/HTTP health port (default: 8080)")
    parser.add_argument("--delay-ms", type=float, default=0.0, help="Controlled artificial delay in ms")
    parser.add_argument("--jitter-ms", type=float, default=0.0, help="Random +/- jitter around delay in ms")
    parser.add_argument("--drop-pct", type=float, default=0.0, help="Controlled artificial UDP packet drop %% (0-100)")
    args = parser.parse_args()

    print("=" * 70)
    print("  26MSDFR040 - Companion Network Probe Server")
    print(f"  Suggested ESP32-S3 PROBE_TARGET_HOST: {get_local_ip()}")
    print("=" * 70)

    udp_thread = threading.Thread(
        target=run_udp_echo,
        args=(args.bind, args.udp_port, args.delay_ms, args.jitter_ms, args.drop_pct),
        daemon=True,
    )
    udp_thread.start()

    server = ThreadingHTTPServer((args.bind, args.http_port), make_http_handler(args.delay_ms, args.drop_pct))
    print(f"[HTTP] Health endpoint listening on http://{args.bind}:{args.http_port}/")
    print("Press Ctrl+C to stop.\n")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Shutting down companion probe server.")
        server.server_close()


if __name__ == "__main__":
    main()
