#!/usr/bin/env python3
"""
live_network_probe.py
=====================
Companion Host-Side Live Network Latency & Connectivity Forensic Logger.

Allows running real controlled network tests directly from Windows/Linux/macOS
(using TCP handshake RTT or UDP Echo to companion_probe_server.py), producing
the EXACT same hash-chained JSONL/CSV schema as the ESP32-S3 firmware for
side-by-side cross-validation and Wireshark correlation.

Usage:
  python live_network_probe.py --host 192.168.1.1 --port 80 --mode tcp --count 60
  python live_network_probe.py --host 127.0.0.1 --port 5055 --mode udp --count 30
"""

import argparse
import csv
import datetime
import hashlib
import json
import os
import socket
import time
from collections import deque
from pathlib import Path

GENESIS_HASH = "0" * 64
CSV_COLUMNS = [
    "case_id", "device_id", "seq", "timestamp_utc", "time_status", "uptime_ms",
    "event_type", "target", "protocol", "status", "rtt_ms", "jitter_ms",
    "rolling_loss_pct", "cumulative_loss_pct", "rssi_dbm", "channel", "bssid",
    "local_ip", "outage_duration_ms", "anomaly_flag", "note", "prev_hash", "record_hash",
]


def canonical_payload(rec: dict) -> str:
    return (
        f"{rec['case_id']}|{rec['device_id']}|{rec['seq']}|{rec['timestamp_utc']}|"
        f"{rec['uptime_ms']}|{rec['event_type']}|{rec['target']}|{rec['protocol']}|"
        f"{rec['status']}|{rec['rtt_ms']:.2f}|{rec['jitter_ms']:.2f}|"
        f"{rec['rolling_loss_pct']:.1f}|{rec['cumulative_loss_pct']:.1f}|"
        f"{rec['rssi_dbm']}|{rec['channel']}|{rec['bssid']}|{rec['outage_duration_ms']}|"
        f"{rec['anomaly_flag']}|{rec['note']}|{rec['prev_hash']}"
    )


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def probe_tcp(host: str, port: int, timeout_s: float) -> float:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    t0 = time.perf_counter()
    try:
        sock.connect((host, port))
        return (time.perf_counter() - t0) * 1000.0
    except OSError:
        return -1.0
    finally:
        sock.close()


def probe_udp(host: str, port: int, seq: int, timeout_s: float) -> float:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    payload = f"NLFA|HOST-PROBE-01|{seq}".encode("utf-8")
    t0 = time.perf_counter()
    try:
        sock.sendto(payload, (host, port))
        data, _ = sock.recvfrom(1024)
        if data == payload:
            return (time.perf_counter() - t0) * 1000.0
        return -1.0
    except OSError:
        return -1.0
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="Host-side live forensic network latency probe (26MSDFR040)")
    parser.add_argument("--host", required=True, help="Target IP/hostname (router or companion probe server)")
    parser.add_argument("--port", type=int, default=80, help="Target port (80 for TCP gateway, 5055 for UDP echo)")
    parser.add_argument("--mode", choices=["tcp", "udp"], default="tcp", help="Probe protocol")
    parser.add_argument("--count", type=int, default=60, help="Number of probes to run")
    parser.add_argument("--interval", type=float, default=1.0, help="Interval between probes in seconds")
    parser.add_argument("--timeout", type=float, default=0.8, help="Timeout per probe in seconds")
    parser.add_argument("--case-id", default="CASE-2026-MSDFR040-HOST", help="Case ID")
    parser.add_argument("--out-dir", default="../03_Evidence_Dataset", help="Output directory")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    jsonl_path = out_dir / f"evidence_session_HOST_{stamp}.jsonl"
    csv_path = out_dir / f"evidence_session_HOST_{stamp}.csv"

    prev_hash = GENESIS_HASH
    seq = 0
    loss_win = deque(maxlen=20)
    total_probes = 0
    total_lost = 0
    prev_rtt = None
    jitter = 0.0
    consec_loss = 0
    in_outage = False
    outage_start = 0.0
    t_start = time.monotonic()

    def emit(event_type, status, rtt_ms, outage_dur_ms, flag, note):
        nonlocal prev_hash, seq
        seq += 1
        roll = (100.0 * sum(loss_win) / len(loss_win)) if loss_win else 0.0
        cum = (100.0 * total_lost / total_probes) if total_probes else 0.0
        rec = {
            "case_id": args.case_id,
            "device_id": "HOST-VALIDATOR-01",
            "seq": seq,
            "timestamp_utc": utc_now(),
            "time_status": "HOST_OS_UTC",
            "uptime_ms": int((time.monotonic() - t_start) * 1000),
            "event_type": event_type,
            "target": args.host,
            "protocol": "UDP_ECHO" if args.mode == "udp" else "TCP_HANDSHAKE",
            "status": status,
            "rtt_ms": round(rtt_ms, 2) if rtt_ms >= 0 else -1.0,
            "jitter_ms": round(jitter, 2),
            "rolling_loss_pct": round(roll, 1),
            "cumulative_loss_pct": round(cum, 1),
            "rssi_dbm": 0,
            "channel": 0,
            "bssid": "N/A_WIRED_OR_HOST",
            "local_ip": "LOCAL_HOST",
            "outage_duration_ms": int(outage_dur_ms),
            "anomaly_flag": flag,
            "note": note,
            "prev_hash": prev_hash,
        }
        rec["record_hash"] = hashlib.sha256(canonical_payload(rec).encode("utf-8")).hexdigest()
        prev_hash = rec["record_hash"]
        return rec

    print(f"[INFO] Starting {args.count} {args.mode.upper()} probes -> {args.host}:{args.port}")
    with open(jsonl_path, "w", encoding="utf-8") as fj, \
         open(csv_path, "w", encoding="utf-8", newline="") as fc:
        writer = csv.DictWriter(fc, fieldnames=CSV_COLUMNS)
        writer.writeheader()

        rec0 = emit("SESSION_START", "INIT", -1.0, 0, "NONE", "Host cross-validation session started")
        fj.write(json.dumps(rec0, separators=(",", ":")) + "\n")
        writer.writerow(rec0)

        for i in range(1, args.count + 1):
            loop_t0 = time.monotonic()
            total_probes += 1
            rtt = probe_udp(args.host, args.port, i, args.timeout) if args.mode == "udp" else probe_tcp(args.host, args.port, args.timeout)

            if rtt >= 0:
                loss_win.append(0)
                if prev_rtt is not None:
                    jitter += (abs(rtt - prev_rtt) - jitter) / 16.0
                prev_rtt = rtt
                flag = "CRITICAL_LATENCY" if rtt >= 250 else ("HIGH_LATENCY" if rtt >= 100 else "NONE")
                if in_outage:
                    dur = (time.monotonic() - outage_start) * 1000.0
                    in_outage = False
                    r_end = emit("OUTAGE_END", "RECOVERED", rtt, dur, "CONNECTIVITY_RESTORED", "Recovered")
                    fj.write(json.dumps(r_end, separators=(",", ":")) + "\n")
                    writer.writerow(r_end)
                consec_loss = 0
                r = emit("PROBE", "OK", rtt, 0, flag, "")
            else:
                total_lost += 1
                loss_win.append(1)
                consec_loss += 1
                r = emit("PROBE", "LOST", -1.0, 0, "PACKET_LOSS", "")
                if not in_outage and consec_loss >= 3:
                    in_outage = True
                    outage_start = time.monotonic()
                    r_st = emit("OUTAGE_START", "DOWN", -1.0, 0, "CONNECTIVITY_OUTAGE", f"ConsecutiveLosses={consec_loss}")
                    fj.write(json.dumps(r_st, separators=(",", ":")) + "\n")
                    writer.writerow(r_st)

            fj.write(json.dumps(r, separators=(",", ":")) + "\n")
            writer.writerow(r)
            print(f"  [{i:03d}/{args.count}] {r['status']:<5} | RTT={r['rtt_ms']:>7.2f} ms | "
                  f"Jitter={r['jitter_ms']:>5.2f} ms | RollLoss={r['rolling_loss_pct']:>5.1f}% | {r['anomaly_flag']}")

            sleep_left = args.interval - (time.monotonic() - loop_t0)
            if i < args.count and sleep_left > 0:
                time.sleep(sleep_left)

    print(f"\n[DONE] Saved {jsonl_path.name} (SHA-256: {sha256_file(jsonl_path)})")
    print(f"[DONE] Saved {csv_path.name} (SHA-256: {sha256_file(csv_path)})")


if __name__ == "__main__":
    main()
