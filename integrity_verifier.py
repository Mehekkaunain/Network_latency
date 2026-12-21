#!/usr/bin/env python3
"""
integrity_verifier.py
=====================
Cryptographic Integrity & Hash-Chain Verification Utility.

Validates:
  1. File-level SHA-256 digests against the .sha256 checksum file and manifest.
  2. Record-by-record SHA-256 hash chain continuity (GENESIS -> record N).
  3. Sequence number monotonicity (detects deleted/reordered/inserted records).
  4. Optional --demo-tamper mode that copies the evidence file into a temporary
     sandbox copy, modifies a single RTT digit, and proves detection WITHOUT
     ever touching the original evidence!

Usage:
  python integrity_verifier.py --jsonl ../03_Evidence_Dataset/evidence_session_SIM_20261221.jsonl \
      --manifest ../03_Evidence_Dataset/evidence_manifest_SIM_20261221.json \
      --sha256 ../03_Evidence_Dataset/evidence_hashes_SIM_20261221.sha256
  python integrity_verifier.py --jsonl ../03_Evidence_Dataset/evidence_session_SIM_20261221.jsonl --demo-tamper
"""

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path

GENESIS_HASH = "0" * 64


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_payload(rec: dict) -> str:
    return (
        f"{rec['case_id']}|{rec['device_id']}|{rec['seq']}|{rec['timestamp_utc']}|"
        f"{rec['uptime_ms']}|{rec['event_type']}|{rec['target']}|{rec['protocol']}|"
        f"{rec['status']}|{float(rec['rtt_ms']):.2f}|{float(rec['jitter_ms']):.2f}|"
        f"{float(rec['rolling_loss_pct']):.1f}|{float(rec['cumulative_loss_pct']):.1f}|"
        f"{rec['rssi_dbm']}|{rec['channel']}|{rec['bssid']}|{rec['outage_duration_ms']}|"
        f"{rec['anomaly_flag']}|{rec['note']}|{rec['prev_hash']}"
    )


def verify_chain(jsonl_path: Path) -> tuple[bool, list[str], dict]:
    lines_out = []
    errors = 0
    expected_prev = GENESIS_HASH
    expected_seq = 1
    count = 0

    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line_no, raw in enumerate(f, start=1):
            raw = raw.strip()
            if not raw:
                continue
            count += 1
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError as exc:
                errors += 1
                lines_out.append(f"  [FAIL] Line {line_no}: Malformed JSON ({exc})")
                continue

            # Sequence check
            seq = rec.get("seq")
            if seq != expected_seq:
                errors += 1
                lines_out.append(f"  [FAIL] Line {line_no}: Sequence break (expected {expected_seq}, got {seq})")
            expected_seq = (seq + 1) if isinstance(seq, int) else expected_seq + 1

            # Chain link check
            if rec.get("prev_hash") != expected_prev:
                errors += 1
                lines_out.append(
                    f"  [FAIL] Seq {seq} (line {line_no}): prev_hash mismatch!\n"
                    f"         Expected : {expected_prev}\n"
                    f"         Found    : {rec.get('prev_hash')}"
                )

            # Record digest check
            recomputed = hashlib.sha256(canonical_payload(rec).encode("utf-8")).hexdigest()
            stored = rec.get("record_hash", "")
            if recomputed != stored:
                errors += 1
                lines_out.append(
                    f"  [FAIL] Seq {seq} (line {line_no}): RECORD TAMPERED (hash mismatch)!\n"
                    f"         Stored     : {stored}\n"
                    f"         Recomputed : {recomputed}"
                )

            expected_prev = stored

    stats = {
        "records_checked": count,
        "errors_found": errors,
        "chain_tip_hash": expected_prev,
        "valid": errors == 0,
    }
    return errors == 0, lines_out, stats


def verify_sha256_file(sha_path: Path) -> tuple[bool, list[str]]:
    out = []
    ok = True
    base = sha_path.parent
    with open(sha_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            expected_hash, filename = line.split(None, 1)
            target = base / filename.strip()
            if not target.exists():
                ok = False
                out.append(f"  [FAIL] Missing file: {filename}")
                continue
            actual = sha256_file(target)
            if actual == expected_hash:
                out.append(f"  [PASS] {filename} -> {actual}")
            else:
                ok = False
                out.append(f"  [FAIL] {filename} hash mismatch!\n         Expected: {expected_hash}\n         Actual  : {actual}")
    return ok, out


def run_tamper_demo(original_jsonl: Path) -> str:
    report = [
        "=" * 72,
        "  TAMPER-EVIDENCE DEMONSTRATION (ISOLATED TEMPORARY COPY)",
        "  Original evidence file is NEVER modified.",
        "=" * 72,
    ]
    with tempfile.TemporaryDirectory() as tmpdir:
        tampered = Path(tmpdir) / "TAMPERED_COPY.jsonl"
        with open(original_jsonl, "r", encoding="utf-8") as fin:
            rows = fin.readlines()

        # Alter a single RTT reading in record index 25 (simulate attacker hiding a latency spike)
        target_idx = min(25, len(rows) - 1)
        rec = json.loads(rows[target_idx])
        old_rtt = rec["rtt_ms"]
        new_rtt = round(float(old_rtt) + 5.00, 2) if float(old_rtt) >= 0 else 12.34
        rec["rtt_ms"] = new_rtt
        rows[target_idx] = json.dumps(rec, separators=(",", ":")) + "\n"

        with open(tampered, "w", encoding="utf-8") as fout:
            fout.writelines(rows)

        orig_sha = sha256_file(original_jsonl)
        tamp_sha = sha256_file(tampered)
        report.append(f"Original file SHA-256 : {orig_sha}")
        report.append(f"Tampered copy SHA-256 : {tamp_sha}")
        report.append(f"Modified field        : seq={rec['seq']} rtt_ms changed from {old_rtt} -> {new_rtt}")
        report.append("-" * 72)

        valid, details, stats = verify_chain(tampered)
        report.extend(details)
        report.append("-" * 72)
        report.append(f"Records checked       : {stats['records_checked']}")
        report.append(f"Integrity errors      : {stats['errors_found']}")
        report.append(f"VERDICT               : {'PASS' if valid else 'FAIL - TAMPERING DETECTED SUCCESSFULLY!'}")
        report.append("=" * 72)
    return "\n".join(report)


def main():
    parser = argparse.ArgumentParser(description="Verify forensic evidence SHA-256 hashes and chain integrity.")
    parser.add_argument("--jsonl", required=True, help="Path to evidence .jsonl file")
    parser.add_argument("--manifest", help="Optional path to evidence_manifest_*.json")
    parser.add_argument("--sha256", help="Optional path to .sha256 checksum file")
    parser.add_argument("--out-report", help="Optional path to save verification report text")
    parser.add_argument("--demo-tamper", action="store_true", help="Run isolated tamper-detection demo")
    parser.add_argument("--out-tamper", help="Optional path to save tamper demo output text")
    args = parser.parse_args()

    jsonl_path = Path(args.jsonl)
    lines = [
        "=" * 72,
        "  26MSDFR040 - FORENSIC EVIDENCE INTEGRITY VERIFICATION REPORT",
        "=" * 72,
        f"Evidence File : {jsonl_path.name}",
        f"File SHA-256  : {sha256_file(jsonl_path)}",
        "-" * 72,
    ]

    overall_ok = True

    if args.sha256:
        lines.append("[1] File-Level SHA-256 Checksum Verification:")
        ok_sha, det_sha = verify_sha256_file(Path(args.sha256))
        lines.extend(det_sha)
        overall_ok = overall_ok and ok_sha
        lines.append("-" * 72)

    lines.append("[2] Record-by-Record Hash-Chain & Sequence Verification:")
    ok_chain, det_chain, stats = verify_chain(jsonl_path)
    if det_chain:
        lines.extend(det_chain)
    else:
        lines.append(f"  [PASS] All {stats['records_checked']} records passed sequence, prev_hash, and SHA-256 validation.")
    lines.append(f"  Chain Tip Hash : {stats['chain_tip_hash']}")
    overall_ok = overall_ok and ok_chain

    if args.manifest:
        lines.append("-" * 72)
        lines.append("[3] Manifest Cross-Check:")
        with open(args.manifest, "r", encoding="utf-8") as fm:
            manifest = json.load(fm)
        m_tip = manifest.get("chain_tip_hash")
        m_cnt = manifest.get("total_records")
        tip_match = (m_tip == stats["chain_tip_hash"])
        cnt_match = (m_cnt == stats["records_checked"])
        lines.append(f"  [{'PASS' if tip_match else 'FAIL'}] Chain tip matches manifest : {tip_match}")
        lines.append(f"  [{'PASS' if cnt_match else 'FAIL'}] Record count matches manifest: {cnt_match} ({m_cnt} vs {stats['records_checked']})")
        overall_ok = overall_ok and tip_match and cnt_match

    lines.append("=" * 72)
    lines.append(f"OVERALL INTEGRITY VERDICT: {'VERIFIED - INTACT & ADMISSIBLE' if overall_ok else 'FAILED - INTEGRITY COMPROMISED'}")
    lines.append("=" * 72)

    text = "\n".join(lines)
    print(text)
    if args.out_report:
        Path(args.out_report).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_report).write_text(text + "\n", encoding="utf-8")

    if args.demo_tamper:
        demo_txt = run_tamper_demo(jsonl_path)
        print("\n" + demo_txt)
        if args.out_tamper:
            Path(args.out_tamper).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out_tamper).write_text(demo_txt + "\n", encoding="utf-8")

    sys.exit(0 if overall_ok else 2)


if __name__ == "__main__":
    main()
