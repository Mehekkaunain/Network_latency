#!/usr/bin/env python3
"""
serial_evidence_logger.py
=========================
USB Serial Evidence Acquisition & Sealing Tool for ESP32-S3.

Project : Network Latency and Connectivity Forensic Analyzer
Student : MEHEK KAUNAIN SABA (Register No: 26MSDFR040)
Domain  : B - Wireless & Network Forensics

Usage:
  python serial_evidence_logger.py --port COM5 --baud 115200 --duration 180
  python serial_evidence_logger.py --list-ports
"""

import argparse
import csv
import datetime
import hashlib
import json
import os
import sys
import time
from pathlib import Path

try:
    import serial
    import serial.tools.list_ports
except ImportError:
    serial = None

CSV_COLUMNS = [
    "case_id", "device_id", "seq", "timestamp_utc", "time_status", "uptime_ms",
    "event_type", "target", "protocol", "status", "rtt_ms", "jitter_ms",
    "rolling_loss_pct", "cumulative_loss_pct", "rssi_dbm", "channel", "bssid",
    "local_ip", "outage_duration_ms", "anomaly_flag", "note", "prev_hash", "record_hash",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def utc_stamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def main():
    parser = argparse.ArgumentParser(description="Capture ESP32-S3 forensic serial stream into sealed evidence files.")
    parser.add_argument("--port", help="Serial port (e.g., COM5 on Windows or /dev/ttyACM0 on Linux)")
    parser.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    parser.add_argument("--duration", type=int, default=120, help="Capture duration in seconds (0 = until Ctrl+C)")
    parser.add_argument("--out-dir", default="../03_Evidence_Dataset", help="Directory to store sealed evidence files")
    parser.add_argument("--case-id", default="CASE-2026-MSDFR040-LIVE", help="Forensic case identifier")
    parser.add_argument("--list-ports", action="store_true", help="List available serial ports and exit")
    args = parser.parse_args()

    if serial is None:
        print("[ERROR] 'pyserial' is not installed. Run: pip install pyserial")
        sys.exit(1)

    if args.list_ports:
        ports = list(serial.tools.list_ports.comports())
        if not ports:
            print("No serial ports detected. Check USB data cable and drivers.")
        for p in ports:
            print(f"  {p.device}  -  {p.description}")
        return

    if not args.port:
        print("[ERROR] Please specify --port (use --list-ports to discover connected ESP32-S3).")
        sys.exit(1)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = utc_stamp()
    jsonl_path = out_dir / f"evidence_session_LIVE_{stamp}.jsonl"
    csv_path = out_dir / f"evidence_session_LIVE_{stamp}.csv"
    manifest_path = out_dir / f"evidence_manifest_LIVE_{stamp}.json"
    hashes_path = out_dir / f"evidence_hashes_LIVE_{stamp}.sha256"

    print(f"[INFO] Opening {args.port} at {args.baud} baud...")
    ser = serial.Serial(args.port, args.baud, timeout=1.0)
    time.sleep(1.0)

    records = 0
    last_hash = None
    start_time = time.time()
    start_utc = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    print(f"[INFO] Capturing to {jsonl_path} (Ctrl+C to stop & seal)...")
    try:
        with open(jsonl_path, "w", encoding="utf-8") as fj, \
             open(csv_path, "w", encoding="utf-8", newline="") as fc:
            writer = csv.DictWriter(fc, fieldnames=CSV_COLUMNS)
            writer.writeheader()

            while True:
                if args.duration > 0 and (time.time() - start_time) >= args.duration:
                    print(f"\n[INFO] Reached capture duration ({args.duration}s).")
                    break

                raw = ser.readline().decode("utf-8", errors="replace").strip()
                if not raw:
                    continue

                if raw.startswith("#"):
                    print(raw)
                    continue

                if raw.startswith("{") and raw.endswith("}"):
                    try:
                        rec = json.loads(raw)
                    except json.JSONDecodeError:
                        print(f"[WARN] Skipped malformed JSON line: {raw[:80]}")
                        continue

                    fj.write(json.dumps(rec, separators=(",", ":")) + "\n")
                    writer.writerow({k: rec.get(k, "") for k in CSV_COLUMNS})
                    records += 1
                    last_hash = rec.get("record_hash", last_hash)

                    if records % 5 == 0 or rec.get("event_type") != "PROBE" or rec.get("anomaly_flag") != "NONE":
                        print(f"  [#{rec.get('seq')}] {rec.get('timestamp_utc')} | {rec.get('event_type')} | "
                              f"{rec.get('status')} | RTT={rec.get('rtt_ms')}ms | Loss={rec.get('rolling_loss_pct')}% | "
                              f"RSSI={rec.get('rssi_dbm')}dBm | Flag={rec.get('anomaly_flag')}")
                else:
                    print(f"[RAW] {raw}")
    except KeyboardInterrupt:
        print("\n[INFO] Capture stopped by examiner. Sealing evidence...")
    finally:
        ser.close()

    end_utc = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    jsonl_sha = sha256_file(jsonl_path)
    csv_sha = sha256_file(csv_path)

    manifest = {
        "case_id": args.case_id,
        "register_number": "26MSDFR040",
        "examiner_name": "MEHEK KAUNAIN SABA",
        "data_provenance": "LIVE_ESP32S3_SERIAL_CAPTURE",
        "serial_port": args.port,
        "baud_rate": args.baud,
        "capture_started_utc": start_utc,
        "capture_ended_utc": end_utc,
        "total_records": records,
        "chain_tip_hash": last_hash,
        "files": {
            jsonl_path.name: {"sha256": jsonl_sha, "bytes": os.path.getsize(jsonl_path)},
            csv_path.name: {"sha256": csv_sha, "bytes": os.path.getsize(csv_path)},
        },
    }
    with open(manifest_path, "w", encoding="utf-8") as fm:
        json.dump(manifest, fm, indent=2)

    with open(hashes_path, "w", encoding="utf-8") as fh:
        fh.write(f"{jsonl_sha}  {jsonl_path.name}\n")
        fh.write(f"{csv_sha}  {csv_path.name}\n")
        fh.write(f"{sha256_file(manifest_path)}  {manifest_path.name}\n")

    print("\n" + "=" * 70)
    print(f"[SEALED] Records captured : {records}")
    print(f"[SEALED] JSONL SHA-256    : {jsonl_sha}")
    print(f"[SEALED] CSV SHA-256      : {csv_sha}")
    print(f"[SEALED] Manifest         : {manifest_path}")
    print(f"[SEALED] Checksum file    : {hashes_path}")
    print("=" * 70)


if __name__ == "__main__":
    main()
