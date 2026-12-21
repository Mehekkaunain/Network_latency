# Network Latency and Connectivity Forensic Analyzer

**Register Number:** `26MSDFR040`  
**Student Name:** MEHEK KAUNAIN SABA  
**Domain:** B – Wireless & Network Forensics  

---

## What Is This Project?

The **Network Latency and Connectivity Forensic Analyzer** is a portable, hardware-and-software digital forensics system built around an **ESP32-S3 microcontroller** and a companion analysis suite. It continuously measures **network latency (round-trip time)**, **jitter**, **packet loss**, **Wi-Fi signal strength (RSSI)**, and **connectivity interruptions** during controlled tests on an authorised 2.4 GHz Wi-Fi network.

Unlike ordinary troubleshooting tools such as `ping`—which only display temporary numbers on a screen—this project captures **structured, timestamped, tamper-evident forensic records**. Every measurement is cryptographically sealed so an investigator can later prove what happened, when it happened, and that the evidence was never altered.

### Why It Matters in Forensics
Network slowdowns, sudden packet-loss bursts, and brief disconnections are often symptoms of wireless congestion, signal attenuation, router misconfiguration, or availability attacks (such as denial-of-service or deauthentication disruptions). Because these events vanish quickly once a network recovers, standard logs rarely capture them with enough detail or integrity. This system solves that gap by preserving an objective, chronological record suitable for incident reconstruction and root-cause analysis.

---

## What Does It Measure & Record?

| Indicator | What It Reveals |
|---|---|
| **Round-Trip Time (RTT)** | Total time (in milliseconds) for a probe packet to travel to the target and return |
| **RFC 3550 Jitter** | Stability of latency over time (high jitter indicates congestion or instability) |
| **Rolling Packet Loss (%)** | Sudden short-term drop bursts across the most recent 20 probes |
| **Cumulative Packet Loss (%)** | Overall reliability across the entire test session |
| **Wi-Fi RSSI, Channel & BSSID** | Wireless signal strength and exact access point identity |
| **Layer-2 Disconnect Reason Codes** | Hardware-reported cause of Wi-Fi drops (e.g., `BEACON_TIMEOUT`, `NO_AP_FOUND`, `ASSOC_LEAVE`) |
| **Connectivity Outage Events** | Start time, end time, and exact duration of sustained disconnections |
| **Manual Event Markers** | Operator-inserted timestamps (via a physical push button) marking when a controlled test phase begins |
| **Cryptographic Hash Seal** | Chained SHA-256 digest linking every record to the one before it |

---

## How Does It Work?

The system operates as a continuous **five-stage forensic pipeline**:

```text
Authorised 2.4 GHz Network
          │
          ▼
1. Active Network Probing (ESP32-S3)
          │
          ▼
2. Event Correlation & Outage Detection
          │
          ▼
3. Time-Stamping & SHA-256 Hash Chaining
          │
          ▼
4. Dual Evidence Storage & Live Monitoring
          │
          ▼
5. Integrity Verification & Forensic Analysis
```

### 1. Active Network Probing
Connected to an authorised 2.4 GHz Wi-Fi test network, the **ESP32-S3** sends one lightweight probe per second to a companion probe server running on a laptop within the same network:
- **Primary Probe (UDP Echo):** Sends a uniquely numbered packet and measures the round-trip time using the ESP32-S3's internal microsecond timer (`esp_timer_get_time()`).
- **Fallback Probe (TCP Handshake):** If UDP is blocked or unanswered, the device automatically attempts a TCP connection handshake—first to the companion server, then to the router gateway—to distinguish a companion host failure from a full network outage.

### 2. Event Correlation & Outage Detection
On every probe cycle, the firmware simultaneously inspects the Wi-Fi radio state and applies forensic classification rules:
- **Normal:** Probe succeeds below warning thresholds.
- **High Latency / Critical Latency:** RTT meets or exceeds `100 ms` (warning) or `250 ms` (critical).
- **Packet Loss:** A single probe times out while Wi-Fi remains connected.
- **Wi-Fi Link Down:** The ESP32-S3 loses its Layer-2 association with the access point, capturing the exact disconnect reason code from the Wi-Fi driver.
- **Outage State Machine:** To avoid false alarms from a single collision, an **`OUTAGE_START`** event is opened only after **3 consecutive failed probes**. When connectivity returns, **`OUTAGE_END`** is recorded automatically along with the exact downtime duration in milliseconds.

Local hardware indicators mirror these states in real time: a **green LED** shows healthy probing, a **red LED** warns of high latency, loss, or outages, an optional **buzzer** provides audible outage alerts, and a **push button** lets the examiner insert manual markers at the start of each test phase.

### 3. Time-Stamping & Tamper-Evident Hash Chaining
- **UTC Time Provenance:** The device synchronizes its clock to UTC using NTP servers. Every record explicitly tags whether its timestamp is **`NTP_SYNCED`** or **`UNSYNCED_UPTIME_ONLY`**, always paired with a monotonic `uptime_ms` counter so exact event ordering is preserved even offline.
- **Chained SHA-256 Sealing:** Using the ESP32-S3's built-in hardware-accelerated SHA-256 (`mbedTLS`), each record hashes **its own contents together with the previous record's hash**, starting from an all-zero genesis hash:
  - If even a single digit (such as one latency measurement) is altered, or if any record is deleted or reordered, the chain breaks immediately at that exact sequence number.

### 4. Dual Evidence Storage & Live Monitoring
To prevent evidence loss, every sealed record is handled in parallel:
- **USB Serial Stream:** Sends structured **JSON Lines (JSONL)** or **CSV** records continuously to a companion computer, which saves and seals the session with file-level SHA-256 digests and a metadata manifest.
- **Onboard Flash Storage (`LittleFS`):** Persists a backup copy directly on the ESP32-S3 so logging continues even during standalone, power-bank operation.
- **Embedded Web Dashboard:** Serves a live read-only status page over the local test network showing RTT, jitter, packet loss, RSSI, outage count, and the latest SHA-256 chain seal.

### 5. Integrity Verification & Forensic Analysis
After collection, the companion Python analysis suite processes a working copy of the evidence without ever modifying the original:
- **Integrity Verification:** Confirms file-level SHA-256 checksums, sequence continuity, and full record-by-record hash-chain replay from genesis to chain tip.
- **Packet-Level Cross-Validation:** Exact UTC timestamps and probe sequence numbers allow correlation against passive **Wireshark** captures on the companion laptop.
- **Forensic Interpretation:** Reconstructs outage timelines, calculates percentile latency (median, P95, P99), mean time to recover (MTTR), and RSSI-to-latency correlation—allowing an investigator to clearly distinguish:
  - **Network Congestion** (strong RSSI, high RTT and jitter),
  - **RF Signal Attenuation** (weak RSSI, rising RTT and burst packet loss), and
  - **Access Point Disruption** (Layer-2 disconnect with reason codes such as `BEACON_TIMEOUT`).

---

## Core Design Principles
- **Forensic Soundness:** Structured schemas, explicit clock provenance, read-only analysis, and tamper-evident hash chaining.
- **Zero-Dependency Reliability:** Core probing, timing, hashing, and storage rely solely on built-in ESP32-S3 capabilities.
- **Ethical Scope:** Strictly designed and intended for controlled testing on **authorised 2.4 GHz Wi-Fi networks**.
