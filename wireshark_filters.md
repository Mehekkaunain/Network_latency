# Wireshark & tshark Correlation Filters (26MSDFR040)

Use these exact filters on the **companion laptop** while capturing on the authorised 2.4 GHz Wi-Fi test interface to independently cross-validate ESP32-S3 latency, packet-loss, and outage records.

> **Important:** Capture timestamps in Wireshark are stored in UTC epoch internally. Switch **View → Time Display Format → UTC Date and Time of Day** to align directly with the ESP32-S3 `timestamp_utc` column.

---

## 1. Display Filters (Wireshark GUI)

| Forensic Purpose | Wireshark Display Filter |
|---|---|
| All NLFA UDP Echo probes (port 5055) | `udp.port == 5055` |
| UDP probes from/to specific ESP32-S3 IP | `udp.port == 5055 && ip.addr == 192.168.1.42` |
| Companion HTTP/TCP fallback probes (port 8080) | `tcp.port == 8080` |
| Gateway TCP handshake fallback probes | `tcp.port == 80 && ip.addr == 192.168.1.42` |
| TCP retransmissions (congestion/loss indicator) | `tcp.analysis.retransmission && ip.addr == 192.168.1.42` |
| TCP handshake SYNs only | `tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.addr == 192.168.1.42` |
| NTP time synchronization packets | `ntp` |
| Optional ICMP echo/reply (if `ENABLE_ICMP_PING=1`) | `icmp && ip.addr == 192.168.1.42` |
| 802.11 Deauth / Disassoc frames *(monitor-mode capture)* | `wlan.fc.type_subtype == 0x0c || wlan.fc.type_subtype == 0x0a` |
| 802.11 Beacons from authorised test AP *(monitor mode)* | `wlan.fc.type_subtype == 0x08 && wlan.addr == a4:2b:b0:9c:4f:12` |

---

## 2. Command-Line `tshark` Capture & CSV Export

```bash
# Capture only relevant probe traffic for 360 seconds (authorised lab network)
tshark -i "Wi-Fi" -a duration:360 -f "udp port 5055 or tcp port 8080 or port 123" -w nlfa_correlation_capture.pcapng

# Export UDP probe summary with UTC timestamps & delta time
tshark -r nlfa_correlation_capture.pcapng -Y "udp.port == 5055" \
  -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_utc -e ip.src -e ip.dst -e frame.time_delta_displayed -e udp.length \
  > wireshark_udp_probes.csv

# Verify pcapng integrity with SHA-256
sha256sum nlfa_correlation_capture.pcapng > nlfa_correlation_capture.sha256
```

*(Windows PowerShell equivalent hash command:)*
```powershell
Get-FileHash -Algorithm SHA256 nlfa_correlation_capture.pcapng
```

---

## 3. Forensic Correlation Checklist
1. Match ESP32-S3 `seq` payload string (`NLFA|ESP32S3-NLFA-01|<seq>`) inside UDP packet bytes.
2. Confirm missing replies in Wireshark align with `status: LOST` rows in the ESP32-S3 CSV/JSONL.
3. Verify measured UDP Echo RTT in Wireshark (`frame.time_delta_displayed` between request & reply) falls within ±1–3 ms of ESP32-S3 `rtt_ms` (difference accounts for OS/driver scheduling).
4. During `OUTAGE_START` with `Reason=200:BEACON_TIMEOUT`, check monitor-mode capture for absent beacon frames or unexpected deauthentication frames.
