# Forensic Analysis Report — Network Latency & Connectivity

- **Case ID:** `CASE-2026-MSDFR040-SIM`
- **Student / Examiner:** MEHEK KAUNAIN SABA (`26MSDFR040`)
- **Data Provenance:** `SIMULATED_REFERENCE_DATA`
- **Source File:** `evidence_session_SIM_20261221.csv`
- **Source SHA-256:** `06a54704fa0f1074c2b88aba66b129cd66175ba5028ab7626f14b6ae6d4c9d60`
- **Capture Window (UTC):** `2026-12-21T05:30:00.000Z` → `2026-12-21T05:36:00.000Z`

## 1. Executive Summary Metrics

| Metric | Value |
|---|---|
| Total Probes | 360 |
| Successful Responses | 308 |
| Lost / Dropped Probes | 52 (14.44%) |
| Link Availability | **85.56%** |
| RTT Min / Median / Mean | 4.51 / 59.77 / 75.25 ms |
| RTT P95 / P99 / Max | 207.3 / 317.79 / 325.45 ms |
| Mean / Max RFC 3550 Jitter | 29.74 / 80.84 ms |
| Connectivity Outages (≥3 consec. drops) | 2 |
| Mean Time To Recover (MTTR) | 14.5 s |
| Wi-Fi Layer-2 Disconnects | 1 |
| RSSI ↔ RTT Pearson Correlation | `r = -0.3683` (`p = 2.496e-11`) |

## 2. Phase-by-Phase Breakdown

| Phase | Probes | Lost | Loss % | Mean RTT (ms) | P95 RTT (ms) | Max RTT (ms) | Mean RSSI (dBm) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Phase 1: Baseline (0–89s) | 90 | 0 | 0.0% | 14.37 | 20.84 | 24.97 | -51.03 |
| Phase 2: Congestion (90–179s) | 90 | 6 | 6.67% | 156.15 | 313.2 | 325.45 | -56.96 |
| Phase 3: Weak RF & Loss (180–269s) | 90 | 17 | 18.89% | 103.13 | 148.85 | 184.41 | -78.73 |
| Phase 4: AP Disruption & Recovery (270–360s) | 90 | 29 | 32.22% | 20.32 | 45.7 | 67.2 | -67.06 |

## 3. Reconstructed Connectivity Outages

| # | Start (UTC) | End (UTC) | Duration (s) | Trigger |
|---:|---|---|---:|---|
| 1 | `2026-12-21T05:34:52.059Z` | `2026-12-21T05:35:15.049Z` | 25.0 | ConsecutiveLosses=3 |
| 2 | `2026-12-21T05:35:34.043Z` | `2026-12-21T05:35:36.044Z` | 4.0 | ConsecutiveLosses=3 |

## 4. Anomaly Flag Distribution

| Flag | Count |
|---|---:|
| `HIGH_LATENCY` | 100 |
| `PACKET_LOSS` | 27 |
| `WIFI_LINK_DOWN` | 25 |
| `CRITICAL_LATENCY` | 11 |

## 5. Generated Forensic Visualisations

- `fig1_latency_timeline.png`
- `fig2_packet_loss_outages.png`
- `fig3_rtt_distribution_cdf.png`
- `fig4_rssi_latency_correlation.png`
- `fig5_forensic_dashboard_summary.png`
