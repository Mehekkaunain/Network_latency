#!/usr/bin/env python3
"""
generate_sample_dataset.py
==========================
Generates a clearly labelled SIMULATED REFERENCE forensic dataset mirroring
the exact ESP32-S3 firmware schema and SHA-256 hash-chain format across 4
controlled test phases:
  Phase 1 (t=000..089s): Baseline Healthy 2.4 GHz Wi-Fi
  Phase 2 (t=090..179s): Controlled Network Congestion & High Latency Spikes
  Phase 3 (t=180..269s): Weak Signal (RF Attenuation) & Intermittent Packet Loss
  Phase 4 (t=270..359s): Simulated AP Disruption / Connectivity Outage & Recovery

NOTE: This dataset is EXPLICITLY LABELLED as SIMULATED_REFERENCE_DATA for
offline pipeline testing, reproducible analysis, and rubric validation.
"""

import csv
import datetime
import hashlib
import json
import os
import random
from collections import deque
from pathlib import Path

SEED = 26040
CASE_ID = "CASE-2026-MSDFR040-SIM"
DEVICE_ID = "ESP32S3-NLFA-01"
TARGET = "192.168.1.100"
BSSID = "A4:2B:B0:9C:4F:12"
CHANNEL = 6
LOCAL_IP = "192.168.1.42"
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


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    rng = random.Random(SEED)
    out_dir = Path(__file__).resolve().parent.parent / "03_Evidence_Dataset"
    out_dir.mkdir(parents=True, exist_ok=True)

    jsonl_path = out_dir / "evidence_session_SIM_20261221.jsonl"
    csv_path = out_dir / "evidence_session_SIM_20261221.csv"
    manifest_path = out_dir / "evidence_manifest_SIM_20261221.json"
    hashes_path = out_dir / "evidence_hashes_SIM_20261221.sha256"

    base_dt = datetime.datetime(2026, 12, 21, 5, 30, 0, tzinfo=datetime.timezone.utc)
    records = []
    prev_hash = GENESIS_HASH
    seq = 0
    loss_win = deque(maxlen=20)
    total_probes = 0
    total_lost = 0
    prev_rtt = None
    jitter = 0.0
    consec_loss = 0
    in_outage = False
    outage_start_sec = 0

    def add_record(sec_offset, ms_jitter, event_type, proto, status, rtt_ms, rssi, outage_dur_ms, flag, note):
        nonlocal prev_hash, seq
        seq += 1
        dt = base_dt + datetime.timedelta(seconds=sec_offset, milliseconds=ms_jitter)
        ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        uptime_ms = 5000 + sec_offset * 1000 + ms_jitter
        roll = (100.0 * sum(loss_win) / len(loss_win)) if loss_win else 0.0
        cum = (100.0 * total_lost / total_probes) if total_probes else 0.0
        rec = {
            "case_id": CASE_ID,
            "device_id": DEVICE_ID,
            "seq": seq,
            "timestamp_utc": ts_utc,
            "time_status": "NTP_SYNCED",
            "uptime_ms": uptime_ms,
            "event_type": event_type,
            "target": TARGET,
            "protocol": proto,
            "status": status,
            "rtt_ms": round(rtt_ms, 2) if rtt_ms >= 0 else -1.0,
            "jitter_ms": round(jitter, 2),
            "rolling_loss_pct": round(roll, 1),
            "cumulative_loss_pct": round(cum, 1),
            "rssi_dbm": int(rssi),
            "channel": CHANNEL if rssi > -99 else 0,
            "bssid": BSSID if rssi > -99 else "00:00:00:00:00:00",
            "local_ip": LOCAL_IP if rssi > -99 else "0.0.0.0",
            "outage_duration_ms": int(outage_dur_ms),
            "anomaly_flag": flag,
            "note": note,
            "prev_hash": prev_hash,
        }
        rec["record_hash"] = hashlib.sha256(canonical_payload(rec).encode("utf-8")).hexdigest()
        prev_hash = rec["record_hash"]
        records.append(rec)

    # Initial session & phase marker
    add_record(0, 0, "SESSION_START", "SYSTEM", "INIT", -1.0, -52, 0, "NONE",
               "SIMULATED_REFERENCE_DATA: Controlled 4-phase forensic test initiated")
    add_record(0, 120, "MANUAL_MARKER", "HW_INPUT", "MARKER", -1.0, -52, 0, "NONE",
               "Phase 1: Baseline healthy 2.4 GHz Wi-Fi")

    for t in range(360):
        ms_jit = rng.randint(15, 65)
        # Phase markers
        if t == 90:
            add_record(t, 0, "MANUAL_MARKER", "CLI", "MARKER", -1.0, -56, 0, "NONE",
                       "Phase 2: Controlled congestion & high latency test")
        elif t == 180:
            add_record(t, 0, "MANUAL_MARKER", "HW_INPUT", "MARKER", -1.0, -76, 0, "NONE",
                       "Phase 3: Weak RF signal attenuation & packet loss burst")
        elif t == 270:
            add_record(t, 0, "MANUAL_MARKER", "CLI", "MARKER", -1.0, -58, 0, "NONE",
                       "Phase 4: Controlled AP disruption & recovery test")

        # Simulated Wi-Fi L2 disconnect / reconnect events during Phase 4
        if t == 290:
            add_record(t, 10, "WIFI_DISCONNECTED", "L2_80211", "DOWN", -1.0, -100, 0,
                       "LINK_DROP", "Reason=200:BEACON_TIMEOUT")
        elif t == 314:
            add_record(t, 15, "WIFI_CONNECTED", "L2_80211", "UP", -1.0, -61, 0,
                       "NONE", "Associated to authorised AP")
        elif t == 315:
            add_record(t, 5, "WIFI_GOT_IP", "DHCP", "UP", -1.0, -59, 0,
                       "NONE", f"IP={LOCAL_IP}")

        # Determine probe outcome by phase
        total_probes += 1
        proto = "UDP_ECHO"
        status = "OK"
        rtt = -1.0
        rssi = -52
        note = ""

        if t < 90:
            # Phase 1: Healthy baseline
            rssi = int(rng.gauss(-52, 2.2))
            rtt = max(4.5, rng.gauss(14.8, 3.6))
            note = "P1_BASELINE"
        elif t < 180:
            # Phase 2: Congestion / high latency + occasional spikes & rare loss
            rssi = int(rng.gauss(-58, 2.8))
            if rng.random() < 0.055:
                status = "LOST"
                rtt = -1.0
            elif rng.random() < 0.22:
                rtt = rng.uniform(180.0, 345.0)
                proto = "TCP_HANDSHAKE" if rng.random() < 0.25 else "UDP_ECHO"
            else:
                rtt = max(35.0, rng.gauss(118.0, 28.0))
            note = "P2_CONGESTION"
        elif t < 270:
            # Phase 3: Weak RSSI attenuation & intermittent packet loss burst
            rssi = int(rng.gauss(-79, 3.8))
            in_burst = (210 <= t <= 216) or (240 <= t <= 243)
            drop_prob = 0.78 if in_burst else 0.18
            if rng.random() < drop_prob:
                status = "LOST"
                rtt = -1.0
            else:
                rtt = max(25.0, rng.gauss(76.0, 24.0) + (abs(rssi) - 70) * 3.1)
            note = "P3_WEAK_RF_LOSS"
        else:
            # Phase 4: Controlled AP outage (t=290..314) + secondary glitch (t=332..335) + recovery
            if 290 <= t <= 314:
                rssi = -100
                status = "DISCONNECTED"
                rtt = -1.0
                note = "P4_OUTAGE_BEACON_TIMEOUT"
            elif 332 <= t <= 335:
                rssi = int(rng.gauss(-63, 2.0))
                status = "LOST"
                rtt = -1.0
                note = "P4_TRANSIENT_DROP"
            elif 315 <= t <= 322:
                rssi = int(rng.gauss(-57, 2.5))
                rtt = max(18.0, rng.gauss(48.0, 14.0))
                note = "P4_POST_RECOVERY"
            else:
                rssi = int(rng.gauss(-54, 2.0))
                rtt = max(5.0, rng.gauss(16.5, 4.2))
                note = "P4_NORMAL"

        if rtt >= 0:
            loss_win.append(0)
            if prev_rtt is not None:
                jitter += (abs(rtt - prev_rtt) - jitter) / 16.0
            prev_rtt = rtt

            flag = "CRITICAL_LATENCY" if rtt >= 250.0 else ("HIGH_LATENCY" if rtt >= 100.0 else "NONE")
            if in_outage:
                dur_ms = (t - outage_start_sec) * 1000
                in_outage = False
                add_record(t, max(0, ms_jit - 10), "OUTAGE_END", proto, "RECOVERED", rtt, rssi,
                           dur_ms, "CONNECTIVITY_RESTORED", f"OutageDurationSec={t - outage_start_sec}")
            consec_loss = 0
            add_record(t, ms_jit, "PROBE", proto, status, rtt, rssi, 0, flag, note)
        else:
            total_lost += 1
            loss_win.append(1)
            consec_loss += 1
            flag = "WIFI_LINK_DOWN" if status == "DISCONNECTED" else "PACKET_LOSS"
            add_record(t, ms_jit, "PROBE", proto, status, -1.0, rssi, 0, flag, note)
            if not in_outage and consec_loss >= 3:
                in_outage = True
                outage_start_sec = t - consec_loss + 1
                add_record(t, ms_jit + 5, "OUTAGE_START", proto, "DOWN", -1.0, rssi,
                           0, "CONNECTIVITY_OUTAGE", f"ConsecutiveLosses={consec_loss}")

    add_record(360, 0, "SESSION_END", "SYSTEM", "CLOSED", -1.0, -54, 0, "NONE",
               "SIMULATED_REFERENCE_DATA: Controlled 4-phase test completed")

    with open(jsonl_path, "w", encoding="utf-8") as fj:
        for r in records:
            fj.write(json.dumps(r, separators=(",", ":")) + "\n")

    with open(csv_path, "w", encoding="utf-8", newline="") as fc:
        writer = csv.DictWriter(fc, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(records)

    jsonl_sha = sha256_file(jsonl_path)
    csv_sha = sha256_file(csv_path)

    manifest = {
        "case_id": CASE_ID,
        "register_number": "26MSDFR040",
        "examiner_name": "MEHEK KAUNAIN SABA",
        "device_id": DEVICE_ID,
        "data_provenance": "SIMULATED_REFERENCE_DATA",
        "simulation_seed": SEED,
        "disclaimer": (
            "Explicitly labelled simulated dataset generated for offline pipeline verification "
            "and reproducible forensic analysis. Replace with LIVE_ESP32S3_SERIAL_CAPTURE "
            "files when running hardware lab sessions."
        ),
        "test_phases": [
            {"phase": 1, "seconds": "0-89", "label": "Baseline Healthy 2.4 GHz Wi-Fi"},
            {"phase": 2, "seconds": "90-179", "label": "Controlled Congestion & High Latency"},
            {"phase": 3, "seconds": "180-269", "label": "Weak RF Signal & Packet Loss Burst"},
            {"phase": 4, "seconds": "270-359", "label": "AP Disruption (BEACON_TIMEOUT) & Recovery"},
        ],
        "start_utc": records[0]["timestamp_utc"],
        "end_utc": records[-1]["timestamp_utc"],
        "total_records": len(records),
        "total_probes": total_probes,
        "genesis_hash": GENESIS_HASH,
        "chain_tip_hash": prev_hash,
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

    print(f"[OK] Generated {len(records)} records ({total_probes} probes)")
    print(f"[OK] JSONL SHA-256 : {jsonl_sha}")
    print(f"[OK] CSV SHA-256   : {csv_sha}")
    print(f"[OK] Chain tip     : {prev_hash}")


if __name__ == "__main__":
    main()
