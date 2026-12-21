#!/usr/bin/env python3
"""
forensic_analyzer.py
====================
Statistical Forensic Analysis, Outage Reconstruction & Visualization Engine.

Project : Network Latency and Connectivity Forensic Analyzer
Student : MEHEK KAUNAIN SABA (Register No: 26MSDFR040)
Domain  : B - Wireless & Network Forensics

Outputs:
  - forensic_analysis_summary.json
  - forensic_analysis_report.md
  - fig1_latency_timeline.png
  - fig2_packet_loss_outages.png
  - fig3_rtt_distribution_cdf.png
  - fig4_rssi_latency_correlation.png
  - fig5_forensic_dashboard_summary.png

Usage:
  python forensic_analyzer.py \
    --input ../03_Evidence_Dataset/evidence_session_SIM_20261221.csv \
    --manifest ../03_Evidence_Dataset/evidence_manifest_SIM_20261221.json \
    --out-dir ../04_Analysis_Output
"""

import argparse
import hashlib
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import numpy as np
import pandas as pd
from scipy import stats


# Consistent forensic color palette
C_BG = "#FFFFFF"
C_PRIMARY = "#1D4ED8"     # Deep blue
C_ACCENT = "#0EA5E9"      # Cyan-blue
C_WARN = "#D97706"        # Amber
C_CRIT = "#DC2626"        # Crimson
C_OK = "#059669"          # Emerald
C_DARK = "#0F172A"        # Slate dark
C_MUTED = "#64748B"       # Slate muted


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_data(input_path: Path) -> pd.DataFrame:
    if input_path.suffix.lower() == ".jsonl":
        rows = []
        with open(input_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        df = pd.DataFrame(rows)
    else:
        df = pd.read_csv(input_path)

    df["dt_utc"] = pd.to_datetime(df["timestamp_utc"], utc=True, errors="coerce")
    t0 = df["dt_utc"].dropna().min()
    df["elapsed_s"] = (df["dt_utc"] - t0).dt.total_seconds().fillna(0.0)
    for col in ["rtt_ms", "jitter_ms", "rolling_loss_pct", "cumulative_loss_pct", "rssi_dbm", "outage_duration_ms"]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    return df


def compute_phase_stats(probes: pd.DataFrame) -> list[dict]:
    phases = []
    bins = [
        ("Phase 1: Baseline (0–89s)", 0, 90),
        ("Phase 2: Congestion (90–179s)", 90, 180),
        ("Phase 3: Weak RF & Loss (180–269s)", 180, 270),
        ("Phase 4: AP Disruption & Recovery (270–360s)", 270, 365),
    ]
    for label, lo, hi in bins:
        sub = probes[(probes["elapsed_s"] >= lo) & (probes["elapsed_s"] < hi)]
        if len(sub) == 0:
            continue
        ok = sub[sub["rtt_ms"] >= 0]
        lost = sub[sub["rtt_ms"] < 0]
        phases.append({
            "phase": label,
            "total_probes": int(len(sub)),
            "received": int(len(ok)),
            "lost": int(len(lost)),
            "loss_pct": round(100.0 * len(lost) / len(sub), 2),
            "mean_rtt_ms": round(float(ok["rtt_ms"].mean()), 2) if len(ok) else None,
            "median_rtt_ms": round(float(ok["rtt_ms"].median()), 2) if len(ok) else None,
            "p95_rtt_ms": round(float(ok["rtt_ms"].quantile(0.95)), 2) if len(ok) else None,
            "max_rtt_ms": round(float(ok["rtt_ms"].max()), 2) if len(ok) else None,
            "mean_jitter_ms": round(float(ok["jitter_ms"].mean()), 2) if len(ok) else None,
            "mean_rssi_dbm": round(float(sub["rssi_dbm"].mean()), 2),
        })
    return phases


def generate_charts(df: pd.DataFrame, probes: pd.DataFrame, outages: list[dict], summary: dict,
                    out_dir: Path, provenance: str) -> list[str]:
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "axes.edgecolor": "#CBD5E1",
        "axes.linewidth": 0.9,
        "grid.color": "#E2E8F0",
        "grid.linestyle": "--",
        "grid.alpha": 0.85,
        "figure.facecolor": C_BG,
        "axes.facecolor": "#F8FAFC",
    })
    subtitle = f"Data Provenance: {provenance} | Case: {summary['case_id']} | Register No: 26MSDFR040"
    ok = probes[probes["rtt_ms"] >= 0]
    lost = probes[probes["rtt_ms"] < 0]
    markers = df[df["event_type"] == "MANUAL_MARKER"]
    saved = []

    # ------------------------------------------------------------------
    # Figure 1: Latency (RTT) & RFC 3550 Jitter Timeline
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(13, 7.2), sharex=True, gridspec_kw={"height_ratios": [2.2, 1]})
    fig.suptitle("Network Latency (RTT) & Jitter Forensic Timeline", fontsize=14, fontweight="bold", color=C_DARK, y=0.98)
    fig.text(0.5, 0.94, subtitle, ha="center", fontsize=9, color=C_MUTED)

    # Shade outage windows
    for i, o in enumerate(outages):
        ax1.axvspan(o["start_s"], o["end_s"], color=C_CRIT, alpha=0.14, label="Connectivity Outage Window" if i == 0 else None)
        ax2.axvspan(o["start_s"], o["end_s"], color=C_CRIT, alpha=0.14)

    rtt_series = probes["rtt_ms"].where(probes["rtt_ms"] >= 0, np.nan)
    ax1.plot(probes["elapsed_s"], rtt_series, color=C_PRIMARY, linewidth=1.25, label="Measured RTT (ms)")
    ax1.scatter(lost["elapsed_s"], [0] * len(lost), color=C_CRIT, marker="x", s=26, linewidths=1.2,
                zorder=5, label=f"Lost/Dropped Probes (n={len(lost)})")
    ax1.axhline(100, color=C_WARN, linestyle="--", linewidth=1.1, label="High Latency Threshold (100 ms)")
    ax1.axhline(250, color=C_CRIT, linestyle=":", linewidth=1.2, label="Critical Spike Threshold (250 ms)")

    for _, m in markers.iterrows():
        ax1.axvline(m["elapsed_s"], color="#475569", linestyle="-.", linewidth=0.9, alpha=0.65)
        ax1.text(m["elapsed_s"] + 2, ax1.get_ylim()[1] * 0.93 if ax1.get_ylim()[1] > 50 else 310,
                 str(m["note"]).split(":")[0], fontsize=8, color=C_DARK, rotation=0,
                 bbox=dict(boxstyle="round,pad=0.2", fc="white", ec="#CBD5E1", alpha=0.9))

    ax1.set_ylabel("Round-Trip Time (ms)", fontsize=10, fontweight="bold", color=C_DARK)
    ax1.set_ylim(-15, max(360, float(ok["rtt_ms"].max()) * 1.12))
    ax1.grid(True)
    ax1.legend(loc="upper right", fontsize=8.3, frameon=True, facecolor="white")

    ax2.fill_between(ok["elapsed_s"], ok["jitter_ms"], color=C_ACCENT, alpha=0.28)
    ax2.plot(ok["elapsed_s"], ok["jitter_ms"], color=C_ACCENT, linewidth=1.3, label="RFC 3550 Jitter (ms)")
    ax2.set_xlabel("Elapsed Test Time (seconds)", fontsize=10, fontweight="bold", color=C_DARK)
    ax2.set_ylabel("Jitter (ms)", fontsize=10, fontweight="bold", color=C_DARK)
    ax2.grid(True)
    ax2.legend(loc="upper left", fontsize=8.5, frameon=True, facecolor="white")

    plt.tight_layout(rect=[0, 0, 1, 0.925])
    p1 = out_dir / "fig1_latency_timeline.png"
    fig.savefig(p1, dpi=180)
    plt.close(fig)
    saved.append(p1.name)

    # ------------------------------------------------------------------
    # Figure 2: Rolling Packet Loss %, Cumulative Loss & Outage Events
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(13, 6.8), sharex=True, gridspec_kw={"height_ratios": [1.8, 1]})
    fig.suptitle("Packet Loss Rate & Connectivity Interruption Analysis", fontsize=14, fontweight="bold", color=C_DARK, y=0.98)
    fig.text(0.5, 0.94, subtitle, ha="center", fontsize=9, color=C_MUTED)

    ax1.fill_between(probes["elapsed_s"], probes["rolling_loss_pct"], color=C_WARN, alpha=0.26)
    ax1.plot(probes["elapsed_s"], probes["rolling_loss_pct"], color=C_WARN, linewidth=1.5, label="Rolling Loss % (20-probe window)")
    ax1.plot(probes["elapsed_s"], probes["cumulative_loss_pct"], color=C_DARK, linewidth=1.5, linestyle="--", label="Cumulative Loss %")
    for i, o in enumerate(outages):
        ax1.axvspan(o["start_s"], o["end_s"], color=C_CRIT, alpha=0.14, label="Outage Event" if i == 0 else None)
    ax1.set_ylabel("Packet Loss (%)", fontsize=10, fontweight="bold", color=C_DARK)
    ax1.set_ylim(-2, 105)
    ax1.grid(True)
    ax1.legend(loc="upper left", fontsize=8.8, frameon=True, facecolor="white")

    # Binary reachability strip
    reach = (probes["rtt_ms"] >= 0).astype(int)
    ax2.bar(probes["elapsed_s"], reach, width=1.0, color=[C_OK if v == 1 else C_CRIT for v in reach], alpha=0.9, linewidth=0)
    ax2.set_yticks([0, 1])
    ax2.set_yticklabels(["DOWN / LOST", "UP / OK"], fontsize=9, fontweight="bold")
    ax2.set_xlabel("Elapsed Test Time (seconds)", fontsize=10, fontweight="bold", color=C_DARK)
    ax2.set_ylabel("Link State", fontsize=10, fontweight="bold", color=C_DARK)
    ax2.grid(True, axis="x")

    # Annotate L2 disconnect reason if present
    l2_drops = df[df["event_type"] == "WIFI_DISCONNECTED"]
    for _, row in l2_drops.iterrows():
        ax2.annotate(f"L2 Drop\n{row['note']}", xy=(row["elapsed_s"], 0.1),
                     xytext=(max(10, row["elapsed_s"] - 65), 0.55),
                     arrowprops=dict(arrowstyle="->", color=C_CRIT, lw=1.2),
                     fontsize=8, fontweight="bold", color=C_CRIT,
                     bbox=dict(boxstyle="round,pad=0.25", fc="#FEF2F2", ec=C_CRIT))

    plt.tight_layout(rect=[0, 0, 1, 0.925])
    p2 = out_dir / "fig2_packet_loss_outages.png"
    fig.savefig(p2, dpi=180)
    plt.close(fig)
    saved.append(p2.name)

    # ------------------------------------------------------------------
    # Figure 3: RTT Distribution Histogram & Empirical CDF
    # ------------------------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.4))
    fig.suptitle("RTT Statistical Distribution & Percentile CDF", fontsize=14, fontweight="bold", color=C_DARK, y=0.98)
    fig.text(0.5, 0.93, subtitle, ha="center", fontsize=9, color=C_MUTED)

    vals = ok["rtt_ms"].values
    ax1.hist(vals, bins=34, color=C_PRIMARY, alpha=0.78, edgecolor="white")
    ax1.axvline(summary["rtt_stats"]["mean_ms"], color=C_DARK, linestyle="-", linewidth=1.6,
                label=f"Mean: {summary['rtt_stats']['mean_ms']} ms")
    ax1.axvline(summary["rtt_stats"]["median_ms"], color=C_OK, linestyle="--", linewidth=1.6,
                label=f"Median: {summary['rtt_stats']['median_ms']} ms")
    ax1.axvline(summary["rtt_stats"]["p95_ms"], color=C_WARN, linestyle="--", linewidth=1.6,
                label=f"P95: {summary['rtt_stats']['p95_ms']} ms")
    ax1.axvline(summary["rtt_stats"]["p99_ms"], color=C_CRIT, linestyle=":", linewidth=1.7,
                label=f"P99: {summary['rtt_stats']['p99_ms']} ms")
    ax1.set_xlabel("Round-Trip Time (ms)", fontsize=10, fontweight="bold")
    ax1.set_ylabel("Frequency (Probes)", fontsize=10, fontweight="bold")
    ax1.set_title("RTT Histogram", fontsize=11, fontweight="bold")
    ax1.grid(True)
    ax1.legend(fontsize=8.5, frameon=True, facecolor="white")

    sorted_vals = np.sort(vals)
    cdf = np.arange(1, len(sorted_vals) + 1) / len(sorted_vals) * 100.0
    ax2.plot(sorted_vals, cdf, color=C_PRIMARY, linewidth=2.0, label="Empirical CDF")
    for pct, col in [(50, C_OK), (95, C_WARN), (99, C_CRIT)]:
        pval = float(np.percentile(sorted_vals, pct))
        ax2.axhline(pct, color=col, linestyle="--", linewidth=1.0, alpha=0.7)
        ax2.scatter([pval], [pct], color=col, zorder=5, s=42)
        ax2.annotate(f"P{pct} = {pval:.1f} ms", xy=(pval, pct), xytext=(pval + 8, pct - 6),
                     fontsize=8.5, fontweight="bold", color=col)
    ax2.set_xlabel("Round-Trip Time (ms)", fontsize=10, fontweight="bold")
    ax2.set_ylabel("Cumulative Percentage (%)", fontsize=10, fontweight="bold")
    ax2.set_title("Cumulative Distribution Function (CDF)", fontsize=11, fontweight="bold")
    ax2.grid(True)

    plt.tight_layout(rect=[0, 0, 1, 0.91])
    p3 = out_dir / "fig3_rtt_distribution_cdf.png"
    fig.savefig(p3, dpi=180)
    plt.close(fig)
    saved.append(p3.name)

    # ------------------------------------------------------------------
    # Figure 4: Wi-Fi RSSI vs RTT Correlation
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(10.5, 5.6))
    fig.suptitle("RF Signal Strength (RSSI) vs. Network Latency (RTT) Correlation", fontsize=13.5, fontweight="bold", color=C_DARK, y=0.98)
    fig.text(0.5, 0.93, subtitle, ha="center", fontsize=9, color=C_MUTED)

    sc = ax.scatter(ok["rssi_dbm"], ok["rtt_ms"], c=ok["elapsed_s"], cmap="viridis", alpha=0.82, s=36, edgecolor="white", linewidth=0.3)
    cb = fig.colorbar(sc, ax=ax)
    cb.set_label("Elapsed Time (s)", fontsize=9.5, fontweight="bold")

    # Regression line
    slope, intercept, r_val, p_val, _ = stats.linregress(ok["rssi_dbm"], ok["rtt_ms"])
    xs = np.linspace(ok["rssi_dbm"].min(), ok["rssi_dbm"].max(), 100)
    ax.plot(xs, slope * xs + intercept, color=C_CRIT, linestyle="--", linewidth=1.7,
            label=f"Linear Fit (Pearson r = {r_val:.3f}, p = {p_val:.2e})")

    ax.set_xlabel("Wi-Fi RSSI (dBm)  [Stronger → Right]", fontsize=10, fontweight="bold")
    ax.set_ylabel("Round-Trip Time (ms)", fontsize=10, fontweight="bold")
    ax.grid(True)
    ax.legend(loc="upper right", fontsize=9, frameon=True, facecolor="white")

    plt.tight_layout(rect=[0, 0, 1, 0.91])
    p4 = out_dir / "fig4_rssi_latency_correlation.png"
    fig.savefig(p4, dpi=180)
    plt.close(fig)
    saved.append(p4.name)

    # ------------------------------------------------------------------
    # Figure 5: Executive Phase-by-Phase Forensic Dashboard Summary
    # ------------------------------------------------------------------
    phase_data = summary["phase_breakdown"]
    labels = [
        "Phase 1\nBaseline",
        "Phase 2\nCongestion",
        "Phase 3\nWeak RF & Loss",
        "Phase 4\nAP Drop & Recovery",
    ][:len(phase_data)]
    mean_rtts = [p["mean_rtt_ms"] or 0 for p in phase_data]
    p95_rtts = [p["p95_rtt_ms"] or 0 for p in phase_data]
    loss_pcts = [p["loss_pct"] for p in phase_data]
    rssi_vals = [abs(p["mean_rssi_dbm"]) for p in phase_data]

    fig, axes = plt.subplots(2, 2, figsize=(13, 7.6))
    fig.suptitle("Executive Forensic Summary Dashboard — Phase Comparison", fontsize=14, fontweight="bold", color=C_DARK, y=0.98)
    fig.text(0.5, 0.935, subtitle, ha="center", fontsize=9, color=C_MUTED)

    x = np.arange(len(labels))
    w = 0.36
    axes[0, 0].bar(x - w / 2, mean_rtts, w, color=C_PRIMARY, label="Mean RTT (ms)")
    axes[0, 0].bar(x + w / 2, p95_rtts, w, color=C_ACCENT, label="P95 RTT (ms)")
    axes[0, 0].set_xticks(x); axes[0, 0].set_xticklabels(labels, fontsize=8.5)
    axes[0, 0].set_ylabel("Latency (ms)", fontweight="bold")
    axes[0, 0].set_title("Mean vs. P95 Latency by Phase", fontweight="bold")
    axes[0, 0].legend(fontsize=8.5); axes[0, 0].grid(True, axis="y")

    bars = axes[0, 1].bar(x, loss_pcts, width=0.55, color=[C_OK if v < 2 else (C_WARN if v < 15 else C_CRIT) for v in loss_pcts])
    for b, v in zip(bars, loss_pcts):
        axes[0, 1].text(b.get_x() + b.get_width() / 2, v + 0.8, f"{v:.1f}%", ha="center", fontsize=9, fontweight="bold")
    axes[0, 1].set_xticks(x); axes[0, 1].set_xticklabels(labels, fontsize=8.5)
    axes[0, 1].set_ylabel("Packet Loss (%)", fontweight="bold")
    axes[0, 1].set_title("Packet Loss Rate by Phase", fontweight="bold")
    axes[0, 1].set_ylim(0, max(35, max(loss_pcts) * 1.25))
    axes[0, 1].grid(True, axis="y")

    # Anomaly counts bar
    anom = probes[probes["anomaly_flag"] != "NONE"]["anomaly_flag"].value_counts()
    axes[1, 0].barh(anom.index[::-1], anom.values[::-1], color=C_WARN, edgecolor="white")
    for idx, val in enumerate(anom.values[::-1]):
        axes[1, 0].text(val + 1.5, idx, str(val), va="center", fontsize=9, fontweight="bold")
    axes[1, 0].set_xlim(0, max(anom.values) * 1.16)
    axes[1, 0].set_xlabel("Event Count", fontweight="bold")
    axes[1, 0].set_title("Forensic Anomaly Classification Counts", fontweight="bold")
    axes[1, 0].grid(True, axis="x")

    # KPI Text Summary Panel
    axes[1, 1].axis("off")
    kpi_lines = [
        f"Total Probes Executed     :  {summary['total_probes']}",
        f"Successful Responses      :  {summary['received_probes']} ({100 - summary['overall_loss_pct']:.2f}%)",
        f"Lost / Dropped Probes     :  {summary['lost_probes']} ({summary['overall_loss_pct']:.2f}%)",
        f"Mean / Median RTT         :  {summary['rtt_stats']['mean_ms']} ms / {summary['rtt_stats']['median_ms']} ms",
        f"P95 / P99 / Max RTT       :  {summary['rtt_stats']['p95_ms']} / {summary['rtt_stats']['p99_ms']} / {summary['rtt_stats']['max_ms']} ms",
        f"Mean RFC 3550 Jitter      :  {summary['jitter_stats']['mean_ms']} ms",
        f"Connectivity Outages      :  {summary['outage_count']} events (MTTR: {summary['mttr_seconds']} s)",
        f"L2 Wi-Fi Disconnects      :  {summary['wifi_disconnect_count']} (BEACON_TIMEOUT)",
        f"RSSI–RTT Pearson r        :  {summary['rssi_rtt_correlation']['pearson_r']}",
        f"Total Forensic Availability:  {summary['availability_pct']:.2f}%",
    ]
    axes[1, 1].add_patch(plt.Rectangle((0.02, 0.02), 0.96, 0.95, facecolor="#F1F5F9", edgecolor="#94A3B8", lw=1.2, transform=axes[1, 1].transAxes))
    axes[1, 1].text(0.5, 0.89, "KEY FORENSIC INDICATORS", ha="center", va="center", fontsize=10.8, fontweight="bold", color=C_DARK, transform=axes[1, 1].transAxes)
    axes[1, 1].text(0.055, 0.80, "\n".join(kpi_lines), ha="left", va="top", fontsize=8.45, family="monospace",
                    color=C_DARK, linespacing=1.42, transform=axes[1, 1].transAxes)

    plt.tight_layout(rect=[0, 0, 1, 0.91])
    p5 = out_dir / "fig5_forensic_dashboard_summary.png"
    fig.savefig(p5, dpi=180)
    plt.close(fig)
    saved.append(p5.name)

    return saved


def write_markdown_report(summary: dict, charts: list[str], out_path: Path) -> None:
    md = [
        "# Forensic Analysis Report — Network Latency & Connectivity",
        "",
        f"- **Case ID:** `{summary['case_id']}`",
        f"- **Student / Examiner:** MEHEK KAUNAIN SABA (`26MSDFR040`)",
        f"- **Data Provenance:** `{summary['data_provenance']}`",
        f"- **Source File:** `{summary['source_file']}`",
        f"- **Source SHA-256:** `{summary['source_sha256']}`",
        f"- **Capture Window (UTC):** `{summary['start_utc']}` → `{summary['end_utc']}`",
        "",
        "## 1. Executive Summary Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total Probes | {summary['total_probes']} |",
        f"| Successful Responses | {summary['received_probes']} |",
        f"| Lost / Dropped Probes | {summary['lost_probes']} ({summary['overall_loss_pct']}%) |",
        f"| Link Availability | **{summary['availability_pct']}%** |",
        f"| RTT Min / Median / Mean | {summary['rtt_stats']['min_ms']} / {summary['rtt_stats']['median_ms']} / {summary['rtt_stats']['mean_ms']} ms |",
        f"| RTT P95 / P99 / Max | {summary['rtt_stats']['p95_ms']} / {summary['rtt_stats']['p99_ms']} / {summary['rtt_stats']['max_ms']} ms |",
        f"| Mean / Max RFC 3550 Jitter | {summary['jitter_stats']['mean_ms']} / {summary['jitter_stats']['max_ms']} ms |",
        f"| Connectivity Outages (≥3 consec. drops) | {summary['outage_count']} |",
        f"| Mean Time To Recover (MTTR) | {summary['mttr_seconds']} s |",
        f"| Wi-Fi Layer-2 Disconnects | {summary['wifi_disconnect_count']} |",
        f"| RSSI ↔ RTT Pearson Correlation | `r = {summary['rssi_rtt_correlation']['pearson_r']}` (`p = {summary['rssi_rtt_correlation']['p_value']}`) |",
        "",
        "## 2. Phase-by-Phase Breakdown",
        "",
        "| Phase | Probes | Lost | Loss % | Mean RTT (ms) | P95 RTT (ms) | Max RTT (ms) | Mean RSSI (dBm) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for p in summary["phase_breakdown"]:
        md.append(
            f"| {p['phase']} | {p['total_probes']} | {p['lost']} | {p['loss_pct']}% | "
            f"{p['mean_rtt_ms']} | {p['p95_rtt_ms']} | {p['max_rtt_ms']} | {p['mean_rssi_dbm']} |"
        )

    md += ["", "## 3. Reconstructed Connectivity Outages", ""]
    if summary["outages"]:
        md += ["| # | Start (UTC) | End (UTC) | Duration (s) | Trigger |", "|---:|---|---|---:|---|"]
        for i, o in enumerate(summary["outages"], 1):
            md.append(f"| {i} | `{o['start_utc']}` | `{o['end_utc']}` | {o['duration_s']} | {o['trigger']} |")
    else:
        md.append("No connectivity outages detected.")

    md += ["", "## 4. Anomaly Flag Distribution", "", "| Flag | Count |", "|---|---:|"]
    for k, v in summary["anomaly_counts"].items():
        md.append(f"| `{k}` | {v} |")

    md += ["", "## 5. Generated Forensic Visualisations", ""]
    for c in charts:
        md.append(f"- `{c}`")

    out_path.write_text("\n".join(md) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Forensic analysis & chart generator (26MSDFR040)")
    parser.add_argument("--input", required=True, help="Evidence CSV or JSONL file")
    parser.add_argument("--manifest", help="Optional evidence manifest JSON")
    parser.add_argument("--out-dir", default="../04_Analysis_Output", help="Output directory")
    args = parser.parse_args()

    in_path = Path(args.input)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    provenance = "UNKNOWN"
    if args.manifest and Path(args.manifest).exists():
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        provenance = manifest.get("data_provenance", "UNKNOWN")

    df = load_data(in_path)
    probes = df[df["event_type"] == "PROBE"].copy()
    ok = probes[probes["rtt_ms"] >= 0]
    lost = probes[probes["rtt_ms"] < 0]

    # Reconstruct outage windows from OUTAGE_START / OUTAGE_END
    outages = []
    current_start = None
    for _, row in df.iterrows():
        if row["event_type"] == "OUTAGE_START":
            current_start = row
        elif row["event_type"] == "OUTAGE_END" and current_start is not None:
            dur_s = round(float(row["outage_duration_ms"]) / 1000.0, 2)
            outages.append({
                "start_s": float(current_start["elapsed_s"]),
                "end_s": float(row["elapsed_s"]),
                "start_utc": str(current_start["timestamp_utc"]),
                "end_utc": str(row["timestamp_utc"]),
                "duration_s": dur_s,
                "trigger": str(current_start["note"]),
            })
            current_start = None

    total_outage_s = sum(o["duration_s"] for o in outages)
    mttr_s = round(total_outage_s / len(outages), 2) if outages else 0.0
    pearson_r, p_val = stats.pearsonr(ok["rssi_dbm"], ok["rtt_ms"]) if len(ok) > 2 else (0.0, 1.0)
    anom_counts = {str(k): int(v) for k, v in probes[probes["anomaly_flag"] != "NONE"]["anomaly_flag"].value_counts().items()}

    summary = {
        "case_id": str(df["case_id"].iloc[0]),
        "register_number": "26MSDFR040",
        "examiner_name": "MEHEK KAUNAIN SABA",
        "data_provenance": provenance,
        "source_file": in_path.name,
        "source_sha256": sha256_file(in_path),
        "start_utc": str(df["timestamp_utc"].iloc[0]),
        "end_utc": str(df["timestamp_utc"].iloc[-1]),
        "total_records": int(len(df)),
        "total_probes": int(len(probes)),
        "received_probes": int(len(ok)),
        "lost_probes": int(len(lost)),
        "overall_loss_pct": round(100.0 * len(lost) / len(probes), 2) if len(probes) else 0.0,
        "availability_pct": round(100.0 * len(ok) / len(probes), 2) if len(probes) else 0.0,
        "rtt_stats": {
            "min_ms": round(float(ok["rtt_ms"].min()), 2),
            "median_ms": round(float(ok["rtt_ms"].median()), 2),
            "mean_ms": round(float(ok["rtt_ms"].mean()), 2),
            "std_ms": round(float(ok["rtt_ms"].std(ddof=1)), 2),
            "p95_ms": round(float(ok["rtt_ms"].quantile(0.95)), 2),
            "p99_ms": round(float(ok["rtt_ms"].quantile(0.99)), 2),
            "max_ms": round(float(ok["rtt_ms"].max()), 2),
        },
        "jitter_stats": {
            "mean_ms": round(float(ok["jitter_ms"].mean()), 2),
            "max_ms": round(float(ok["jitter_ms"].max()), 2),
        },
        "rssi_stats": {
            "min_dbm": int(ok["rssi_dbm"].min()),
            "mean_dbm": round(float(ok["rssi_dbm"].mean()), 2),
            "max_dbm": int(ok["rssi_dbm"].max()),
        },
        "rssi_rtt_correlation": {
            "pearson_r": round(float(pearson_r), 4),
            "p_value": f"{p_val:.3e}",
        },
        "outage_count": len(outages),
        "total_outage_duration_s": round(total_outage_s, 2),
        "mttr_seconds": mttr_s,
        "wifi_disconnect_count": int((df["event_type"] == "WIFI_DISCONNECTED").sum()),
        "outages": outages,
        "anomaly_counts": anom_counts,
        "phase_breakdown": compute_phase_stats(probes),
    }

    json_out = out_dir / "forensic_analysis_summary.json"
    json_out.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    charts = generate_charts(df, probes, outages, summary, out_dir, provenance)
    md_out = out_dir / "forensic_analysis_report.md"
    write_markdown_report(summary, charts, md_out)

    print(f"[OK] Saved {json_out}")
    print(f"[OK] Saved {md_out}")
    print(f"[OK] Generated {len(charts)} high-resolution charts: {', '.join(charts)}")


if __name__ == "__main__":
    main()
