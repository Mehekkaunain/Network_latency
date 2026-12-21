/*
 * =============================================================================
 *  PROJECT : Network Latency and Connectivity Forensic Analyzer
 *  STUDENT : MEHEK KAUNAIN SABA (Register No: 26MSDFR040)
 *  DOMAIN  : B - Wireless & Network Forensics
 *  TARGET  : ESP32-S3 Development Board (2.4 GHz Wi-Fi)
 * =============================================================================
 *  DESCRIPTION:
 *    Performs controlled, timestamped network latency, jitter (RFC 3550),
 *    packet-loss, RSSI, and connectivity-outage acquisition. Every evidence
 *    record is sealed into a chained SHA-256 hash log (mbedTLS hardware SHA)
 *    streamed over USB Serial and optionally persisted to LittleFS flash.
 *
 *  FEATURES:
 *    - Dual zero-dependency RTT probing: UDP Echo (microsecond precision) +
 *      TCP 3-way handshake fallback (+ optional ICMP ping toggle).
 *    - Wi-Fi Layer-2 event capture (DISCONNECTED reason codes, GOT_IP, etc.).
 *    - NTP UTC timestamp synchronization with explicit sync-status flag.
 *    - Outage state machine (OUTAGE_START / OUTAGE_END with duration ms).
 *    - Hardware manual event marker button (injects MANUAL_MARKER into log).
 *    - Chained SHA-256 integrity seal (genesis hash -> record N prev_hash).
 *    - Interactive Serial CLI (HELP, STATUS, START, STOP, MARK, DUMP, HASH,
 *      JSON, CSV, CLEAR_CONFIRM).
 *    - Optional live HTTP Forensic Dashboard at http://<esp32-ip>/.
 * =============================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClient.h>
#include <WebServer.h>
#include <time.h>
#include <sys/time.h>
#include "mbedtls/sha256.h"
#include "config.h"

#if ENABLE_LITTLEFS_LOG
  #include <LittleFS.h>
#endif

#if ENABLE_ICMP_PING
  #include <ESPping.h>
#endif

// -----------------------------------------------------------------------------
// Global State & Forensics Structures
// -----------------------------------------------------------------------------
WiFiUDP udp;
#if ENABLE_WEB_DASHBOARD
WebServer webServer(WEB_SERVER_PORT);
#endif

static const char* GENESIS_HASH =
    "0000000000000000000000000000000000000000000000000000000000000000";

String prevHash = GENESIS_HASH;
uint32_t seqNum = 0;
uint32_t totalProbes = 0;
uint32_t totalSuccess = 0;
uint32_t totalLost = 0;
uint32_t totalOutages = 0;
uint32_t totalAnomalies = 0;
uint32_t wifiDisconnectCount = 0;

bool loggingEnabled = true;
bool outputJsonl = (DEFAULT_OUTPUT_FORMAT == 1);
bool ntpSynced = false;
bool littleFsReady = false;
bool inOutage = false;

uint32_t consecutiveLosses = 0;
uint64_t outageStartUptimeMs = 0;
String outageStartUtc = "";
String lastDisconnectReason = "NONE";
int lastRssi = 0;
float lastRttMs = -1.0f;
float prevRttMs = -1.0f;
float rfc3550JitterMs = 0.0f;
float minRttMs = 999999.0f;
float maxRttMs = 0.0f;
double sumRttMs = 0.0;

// Rolling loss buffer
uint8_t lossWindow[LOSS_WINDOW_SIZE] = {0};
uint8_t lossIdx = 0;
uint8_t lossCountFilled = 0;

// Timing
unsigned long lastProbeMs = 0;
unsigned long lastWifiAttemptMs = 0;
unsigned long lastNtpSyncMs = 0;
unsigned long lastBtnPressMs = 0;
bool lastBtnState = HIGH;

// Pending Wi-Fi events captured safely inside event callback
volatile bool pendingWifiEvent = false;
volatile uint8_t pendingEventType = 0;   // 1=CONNECTED, 2=GOT_IP, 3=DISCONNECTED
volatile int pendingDisconnectReason = 0;

String serialCmdBuf = "";
String lastTargetUsed = "";
String lastProbeProto = "";

// -----------------------------------------------------------------------------
// Helper: SHA-256 Hashing (mbedTLS)
// -----------------------------------------------------------------------------
String sha256Hex(const String& input) {
  uint8_t digest[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);  // 0 = SHA-256 (not SHA-224)
  mbedtls_sha256_update(&ctx, reinterpret_cast<const unsigned char*>(input.c_str()), input.length());
  mbedtls_sha256_finish(&ctx, digest);
  mbedtls_sha256_free(&ctx);

  static const char hexChars[] = "0123456789abcdef";
  char hexOut[65];
  for (int i = 0; i < 32; i++) {
    hexOut[i * 2]     = hexChars[(digest[i] >> 4) & 0x0F];
    hexOut[i * 2 + 1] = hexChars[digest[i] & 0x0F];
  }
  hexOut[64] = '\0';
  return String(hexOut);
}

// -----------------------------------------------------------------------------
// Helper: JSON String Escaping
// -----------------------------------------------------------------------------
String jsonEscape(const String& s) {
  String out;
  out.reserve(s.length() + 4);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"')       out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else                out += c;
  }
  return out;
}

// -----------------------------------------------------------------------------
// Helper: UTC ISO-8601 Timestamp with Milliseconds
// -----------------------------------------------------------------------------
String getUtcTimestamp() {
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  if (tv.tv_sec > 1700000000L) {
    ntpSynced = true;
    struct tm timeinfo;
    gmtime_r(&tv.tv_sec, &timeinfo);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
             timeinfo.tm_year + 1900,
             timeinfo.tm_mon + 1,
             timeinfo.tm_mday,
             timeinfo.tm_hour,
             timeinfo.tm_min,
             timeinfo.tm_sec,
             tv.tv_usec / 1000L);
    return String(buf);
  }
  ntpSynced = false;
  char fallback[32];
  snprintf(fallback, sizeof(fallback), "UPTIME_%010lums", millis());
  return String(fallback);
}

// -----------------------------------------------------------------------------
// Helper: Wi-Fi Disconnect Reason Decoder (Forensic Attribution)
// -----------------------------------------------------------------------------
const char* decodeDisconnectReason(int reason) {
  switch (reason) {
    case 1:   return "UNSPECIFIED";
    case 2:   return "AUTH_EXPIRE";
    case 3:   return "AUTH_LEAVE";
    case 4:   return "ASSOC_EXPIRE";
    case 5:   return "ASSOC_TOOMANY";
    case 6:   return "NOT_AUTHED";
    case 7:   return "NOT_ASSOCED";
    case 8:   return "ASSOC_LEAVE";
    case 15:  return "4WAY_HANDSHAKE_TIMEOUT";
    case 200: return "BEACON_TIMEOUT";
    case 201: return "NO_AP_FOUND";
    case 202: return "AUTH_FAIL";
    case 203: return "ASSOC_FAIL";
    case 204: return "HANDSHAKE_TIMEOUT";
    case 205: return "CONNECTION_FAIL";
    default:  return "OTHER_REASON";
  }
}

// -----------------------------------------------------------------------------
// Helper: Rolling Loss % Calculation
// -----------------------------------------------------------------------------
void pushLossWindow(bool isLost) {
  lossWindow[lossIdx] = isLost ? 1 : 0;
  lossIdx = (lossIdx + 1) % LOSS_WINDOW_SIZE;
  if (lossCountFilled < LOSS_WINDOW_SIZE) lossCountFilled++;
}

float getRollingLossPct() {
  if (lossCountFilled == 0) return 0.0f;
  uint8_t sum = 0;
  for (uint8_t i = 0; i < lossCountFilled; i++) sum += lossWindow[i];
  return (100.0f * sum) / lossCountFilled;
}

float getCumulativeLossPct() {
  if (totalProbes == 0) return 0.0f;
  return (100.0f * totalLost) / totalProbes;
}

// -----------------------------------------------------------------------------
// Helper: Audio/Visual Indicators
// -----------------------------------------------------------------------------
void alertBeep(uint16_t durationMs) {
#if ENABLE_BUZZER
  digitalWrite(PIN_BUZZER, HIGH);
  delay(durationMs);
  digitalWrite(PIN_BUZZER, LOW);
#else
  (void)durationMs;
#endif
}

// -----------------------------------------------------------------------------
// Evidence Writer (Hash-Chained JSONL / CSV -> Serial + LittleFS)
// -----------------------------------------------------------------------------
void recordEvidence(const String& eventType,
                    const String& target,
                    const String& protocol,
                    const String& status,
                    float rttMs,
                    int rssi,
                    uint32_t outageDurMs,
                    const String& anomalyFlag,
                    const String& note) {
  seqNum++;
  String tsUtc = getUtcTimestamp();
  unsigned long upMs = millis();
  float rollLoss = getRollingLossPct();
  float cumLoss  = getCumulativeLossPct();
  const char* timeStatus = ntpSynced ? "NTP_SYNCED" : "UNSYNCED_UPTIME_ONLY";
  String localIp = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : "0.0.0.0";
  String bssid   = (WiFi.status() == WL_CONNECTED) ? WiFi.BSSIDstr() : "00:00:00:00:00:00";
  int channel    = (WiFi.status() == WL_CONNECTED) ? WiFi.channel() : 0;

  // Canonical payload string hashed with previous record's SHA-256
  char rttStr[16];
  if (rttMs >= 0.0f) snprintf(rttStr, sizeof(rttStr), "%.2f", rttMs);
  else strcpy(rttStr, "-1.00");

  char jitterStr[16];
  snprintf(jitterStr, sizeof(jitterStr), "%.2f", rfc3550JitterMs);

  char rLossStr[12], cLossStr[12];
  snprintf(rLossStr, sizeof(rLossStr), "%.1f", rollLoss);
  snprintf(cLossStr, sizeof(cLossStr), "%.1f", cumLoss);

  String payload = String(CASE_ID) + "|" + DEVICE_ID + "|" + String(seqNum) + "|" +
                   tsUtc + "|" + String(upMs) + "|" + eventType + "|" +
                   target + "|" + protocol + "|" + status + "|" +
                   rttStr + "|" + jitterStr + "|" + rLossStr + "|" + cLossStr + "|" +
                   String(rssi) + "|" + String(channel) + "|" + bssid + "|" +
                   String(outageDurMs) + "|" + anomalyFlag + "|" + note + "|" +
                   prevHash;

  String currentHash = sha256Hex(payload);

  // Build JSONL line
  String jsonLine = "{";
  jsonLine += "\"case_id\":\"" + String(CASE_ID) + "\",";
  jsonLine += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  jsonLine += "\"seq\":" + String(seqNum) + ",";
  jsonLine += "\"timestamp_utc\":\"" + tsUtc + "\",";
  jsonLine += "\"time_status\":\"" + String(timeStatus) + "\",";
  jsonLine += "\"uptime_ms\":" + String(upMs) + ",";
  jsonLine += "\"event_type\":\"" + eventType + "\",";
  jsonLine += "\"target\":\"" + jsonEscape(target) + "\",";
  jsonLine += "\"protocol\":\"" + protocol + "\",";
  jsonLine += "\"status\":\"" + status + "\",";
  jsonLine += "\"rtt_ms\":" + String(rttStr) + ",";
  jsonLine += "\"jitter_ms\":" + String(jitterStr) + ",";
  jsonLine += "\"rolling_loss_pct\":" + String(rLossStr) + ",";
  jsonLine += "\"cumulative_loss_pct\":" + String(cLossStr) + ",";
  jsonLine += "\"rssi_dbm\":" + String(rssi) + ",";
  jsonLine += "\"channel\":" + String(channel) + ",";
  jsonLine += "\"bssid\":\"" + bssid + "\",";
  jsonLine += "\"local_ip\":\"" + localIp + "\",";
  jsonLine += "\"outage_duration_ms\":" + String(outageDurMs) + ",";
  jsonLine += "\"anomaly_flag\":\"" + anomalyFlag + "\",";
  jsonLine += "\"note\":\"" + jsonEscape(note) + "\",";
  jsonLine += "\"prev_hash\":\"" + prevHash + "\",";
  jsonLine += "\"record_hash\":\"" + currentHash + "\"";
  jsonLine += "}";

  prevHash = currentHash;

  if (outputJsonl) {
    Serial.println(jsonLine);
  } else {
    Serial.print(seqNum); Serial.print(',');
    Serial.print(tsUtc); Serial.print(',');
    Serial.print(upMs); Serial.print(',');
    Serial.print(eventType); Serial.print(',');
    Serial.print(target); Serial.print(',');
    Serial.print(protocol); Serial.print(',');
    Serial.print(status); Serial.print(',');
    Serial.print(rttStr); Serial.print(',');
    Serial.print(jitterStr); Serial.print(',');
    Serial.print(rLossStr); Serial.print(',');
    Serial.print(cLossStr); Serial.print(',');
    Serial.print(rssi); Serial.print(',');
    Serial.print(channel); Serial.print(',');
    Serial.print(bssid); Serial.print(',');
    Serial.print(outageDurMs); Serial.print(',');
    Serial.print(anomalyFlag); Serial.print(',');
    Serial.print(note); Serial.print(',');
    Serial.println(currentHash);
  }

#if ENABLE_LITTLEFS_LOG
  if (littleFsReady) {
    File f = LittleFS.open(LITTLEFS_LOG_PATH, FILE_APPEND);
    if (f) {
      if (f.size() < LITTLEFS_MAX_BYTES) {
        f.println(jsonLine);
      }
      f.close();
    }
  }
#endif
}

// -----------------------------------------------------------------------------
// Wi-Fi Event Handler (Deferred processing outside ISR/task context)
// -----------------------------------------------------------------------------
void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_STA_CONNECTED) {
    pendingEventType = 1;
    pendingWifiEvent = true;
  } else if (event == ARDUINO_EVENT_WIFI_STA_GOT_IP) {
    pendingEventType = 2;
    pendingWifiEvent = true;
  } else if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
    pendingDisconnectReason = info.wifi_sta_disconnected.reason;
    pendingEventType = 3;
    pendingWifiEvent = true;
  }
}

void processPendingWifiEvent() {
  if (!pendingWifiEvent) return;
  pendingWifiEvent = false;
  uint8_t ev = pendingEventType;
  int reason = pendingDisconnectReason;

  if (ev == 1) {
    recordEvidence("WIFI_CONNECTED", WIFI_SSID, "L2_80211", "UP", -1.0f, WiFi.RSSI(), 0,
                   "NONE", "Associated to authorised AP");
  } else if (ev == 2) {
    configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2, NTP_SERVER_3);
    lastNtpSyncMs = millis();
    recordEvidence("WIFI_GOT_IP", WiFi.gatewayIP().toString(), "DHCP", "UP", -1.0f, WiFi.RSSI(), 0,
                   "NONE", "IP=" + WiFi.localIP().toString());
  } else if (ev == 3) {
    wifiDisconnectCount++;
    lastDisconnectReason = String(reason) + ":" + decodeDisconnectReason(reason);
    recordEvidence("WIFI_DISCONNECTED", WIFI_SSID, "L2_80211", "DOWN", -1.0f, -100, 0,
                   "LINK_DROP", "Reason=" + lastDisconnectReason);
    digitalWrite(PIN_LED_ALERT, HIGH);
    alertBeep(120);
  }
}

// -----------------------------------------------------------------------------
// Probe Implementations
// -----------------------------------------------------------------------------
// 1. UDP Echo RTT Probe (microsecond precision with companion_probe_server.py)
float probeUdpEcho(const char* host, uint16_t port, uint32_t timeoutMs) {
  IPAddress ip;
  if (!WiFi.hostByName(host, ip)) return -1.0f;

  // Flush any stale packets
  while (udp.parsePacket() > 0) udp.read();

  char pkt[64];
  int len = snprintf(pkt, sizeof(pkt), "NLFA|%s|%lu", DEVICE_ID, (unsigned long)(seqNum + 1));

  uint64_t tStart = esp_timer_get_time();
  if (!udp.beginPacket(ip, port)) return -1.0f;
  udp.write(reinterpret_cast<const uint8_t*>(pkt), len);
  if (!udp.endPacket()) return -1.0f;

  while ((esp_timer_get_time() - tStart) < (uint64_t)timeoutMs * 1000ULL) {
    int pktLen = udp.parsePacket();
    if (pktLen > 0) {
      char rx[96];
      int n = udp.read(rx, sizeof(rx) - 1);
      if (n > 0) {
        rx[n] = '\0';
        if (strncmp(rx, pkt, len) == 0) {
          uint64_t tEnd = esp_timer_get_time();
          return (float)(tEnd - tStart) / 1000.0f;
        }
      }
    }
    delay(1);
  }
  return -1.0f;
}

// 2. TCP Connect RTT Probe (3-way handshake timing - zero extra server needed)
float probeTcpConnect(const IPAddress& ip, uint16_t port, uint32_t timeoutMs) {
  WiFiClient client;
  client.setTimeout(timeoutMs);
  uint64_t tStart = esp_timer_get_time();
  bool ok = client.connect(ip, port, timeoutMs);
  uint64_t tEnd = esp_timer_get_time();
  if (ok) {
    client.stop();
    return (float)(tEnd - tStart) / 1000.0f;
  }
  client.stop();
  return -1.0f;
}

// -----------------------------------------------------------------------------
// Print CSV Header
// -----------------------------------------------------------------------------
void printCsvHeader() {
  Serial.println("seq,timestamp_utc,uptime_ms,event_type,target,protocol,status,rtt_ms,jitter_ms,rolling_loss_pct,cumulative_loss_pct,rssi_dbm,channel,bssid,outage_duration_ms,anomaly_flag,note,record_hash");
}

// -----------------------------------------------------------------------------
// Web Dashboard (Optional)
// -----------------------------------------------------------------------------
#if ENABLE_WEB_DASHBOARD
void handleDashboardRoot() {
  String html = "<!DOCTYPE html><html><head><meta charset='utf-8'>";
  html += "<meta http-equiv='refresh' content='3'>";
  html += "<title>26MSDFR040 Forensic Analyzer</title>";
  html += "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;}";
  html += ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;}";
  html += ".card{background:#1e293b;padding:16px;border-radius:10px;border:1px solid #334155;}";
  html += ".val{font-size:1.8em;font-weight:700;color:#38bdf8;}.lbl{font-size:0.85em;color:#94a3b8;}";
  html += ".ok{color:#4ade80;}.warn{color:#f87171;}code{font-size:0.8em;word-break:break-all;}</style></head><body>";
  html += "<h2>Network Latency &amp; Connectivity Forensic Analyzer</h2>";
  html += "<p>Case: <b>" + String(CASE_ID) + "</b> | Examiner: <b>" + String(EXAMINER_NAME) + " (" + String(REGISTER_NUMBER) + ")</b></p>";
  html += "<div class='grid'>";
  html += "<div class='card'><div class='lbl'>Status</div><div class='val " + String(inOutage ? "warn" : "ok") + "'>" + String(inOutage ? "OUTAGE" : "ONLINE") + "</div></div>";
  html += "<div class='card'><div class='lbl'>Last RTT (ms)</div><div class='val'>" + String(lastRttMs, 2) + "</div></div>";
  html += "<div class='card'><div class='lbl'>RFC 3550 Jitter (ms)</div><div class='val'>" + String(rfc3550JitterMs, 2) + "</div></div>";
  html += "<div class='card'><div class='lbl'>Rolling Loss (%)</div><div class='val'>" + String(getRollingLossPct(), 1) + "</div></div>";
  html += "<div class='card'><div class='lbl'>RSSI (dBm)</div><div class='val'>" + String(lastRssi) + "</div></div>";
  html += "<div class='card'><div class='lbl'>Total Probes / Outages</div><div class='val'>" + String(totalProbes) + " / " + String(totalOutages) + "</div></div>";
  html += "</div><div class='card' style='margin-top:14px;'><div class='lbl'>Latest Chained SHA-256 Seal</div><code>" + prevHash + "</code></div>";
  html += "<p style='margin-top:14px;'><a style='color:#38bdf8' href='/api/metrics'>JSON Metrics</a> | <a style='color:#38bdf8' href='/api/download'>Download LittleFS Evidence JSONL</a></p>";
  html += "</body></html>";
  webServer.send(200, "text/html", html);
}

void handleApiMetrics() {
  float avgRtt = (totalSuccess > 0) ? (float)(sumRttMs / totalSuccess) : -1.0f;
  String json = "{";
  json += "\"case_id\":\"" + String(CASE_ID) + "\",";
  json += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  json += "\"timestamp_utc\":\"" + getUtcTimestamp() + "\",";
  json += "\"in_outage\":" + String(inOutage ? "true" : "false") + ",";
  json += "\"total_probes\":" + String(totalProbes) + ",";
  json += "\"total_success\":" + String(totalSuccess) + ",";
  json += "\"total_lost\":" + String(totalLost) + ",";
  json += "\"total_outages\":" + String(totalOutages) + ",";
  json += "\"wifi_disconnects\":" + String(wifiDisconnectCount) + ",";
  json += "\"last_rtt_ms\":" + String(lastRttMs, 2) + ",";
  json += "\"avg_rtt_ms\":" + String(avgRtt, 2) + ",";
  json += "\"min_rtt_ms\":" + String(totalSuccess > 0 ? minRttMs : -1.0f, 2) + ",";
  json += "\"max_rtt_ms\":" + String(totalSuccess > 0 ? maxRttMs : -1.0f, 2) + ",";
  json += "\"jitter_ms\":" + String(rfc3550JitterMs, 2) + ",";
  json += "\"rolling_loss_pct\":" + String(getRollingLossPct(), 1) + ",";
  json += "\"cumulative_loss_pct\":" + String(getCumulativeLossPct(), 1) + ",";
  json += "\"rssi_dbm\":" + String(lastRssi) + ",";
  json += "\"last_disconnect_reason\":\"" + lastDisconnectReason + "\",";
  json += "\"last_hash\":\"" + prevHash + "\"";
  json += "}";
  webServer.send(200, "application/json", json);
}

void handleApiDownload() {
#if ENABLE_LITTLEFS_LOG
  if (littleFsReady && LittleFS.exists(LITTLEFS_LOG_PATH)) {
    File f = LittleFS.open(LITTLEFS_LOG_PATH, FILE_READ);
    webServer.streamFile(f, "application/x-ndjson");
    f.close();
    return;
  }
#endif
  webServer.send(404, "text/plain", "No LittleFS evidence log available.");
}
#endif

// -----------------------------------------------------------------------------
// Interactive Serial CLI Handler
// -----------------------------------------------------------------------------
void handleSerialCommand(String cmd) {
  cmd.trim();
  if (cmd.length() == 0) return;

  String upper = cmd;
  upper.toUpperCase();

  if (upper == "HELP") {
    Serial.println(F("# === 26MSDFR040 Forensic Analyzer CLI ==="));
    Serial.println(F("# STATUS         - Show session summary & latest SHA-256 hash"));
    Serial.println(F("# START          - Resume evidence acquisition"));
    Serial.println(F("# STOP           - Pause evidence acquisition"));
    Serial.println(F("# MARK <text>    - Inject timestamped MANUAL_MARKER event"));
    Serial.println(F("# JSON           - Switch serial stream to hash-chained JSONL"));
    Serial.println(F("# CSV            - Switch serial stream to CSV"));
    Serial.println(F("# HASH           - Print current chain-tip SHA-256 digest"));
    Serial.println(F("# DUMP           - Dump persisted LittleFS evidence log"));
    Serial.println(F("# CLEAR_CONFIRM  - Erase LittleFS log & reset hash chain"));
  } else if (upper == "STATUS") {
    float avg = (totalSuccess > 0) ? (float)(sumRttMs / totalSuccess) : -1.0f;
    Serial.printf("# STATUS | Case=%s | Device=%s | Seq=%lu | Probes=%lu | Lost=%lu (%.1f%%) | Outages=%lu | AvgRTT=%.2fms | Jitter=%.2fms | RSSI=%ddBm | NTP=%s | ChainTip=%s\n",
                  CASE_ID, DEVICE_ID, (unsigned long)seqNum, (unsigned long)totalProbes,
                  (unsigned long)totalLost, getCumulativeLossPct(), (unsigned long)totalOutages,
                  avg, rfc3550JitterMs, lastRssi, ntpSynced ? "SYNCED" : "UNSYNCED", prevHash.c_str());
  } else if (upper == "START") {
    loggingEnabled = true;
    Serial.println(F("# Logging RESUMED"));
  } else if (upper == "STOP") {
    loggingEnabled = false;
    Serial.println(F("# Logging PAUSED"));
  } else if (upper.startsWith("MARK")) {
    String note = (cmd.length() > 5) ? cmd.substring(5) : "Operator manual marker";
    note.trim();
    recordEvidence("MANUAL_MARKER", "OPERATOR", "CLI", "MARKER", -1.0f,
                   (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : -100, 0, "NONE", note);
  } else if (upper == "JSON") {
    outputJsonl = true;
    Serial.println(F("# Serial output format set to JSONL"));
  } else if (upper == "CSV") {
    outputJsonl = false;
    printCsvHeader();
  } else if (upper == "HASH") {
    Serial.println("# CHAIN_TIP_SHA256=" + prevHash);
  } else if (upper == "DUMP") {
#if ENABLE_LITTLEFS_LOG
    if (littleFsReady && LittleFS.exists(LITTLEFS_LOG_PATH)) {
      Serial.println(F("# --- BEGIN LITTLEFS EVIDENCE DUMP ---"));
      File f = LittleFS.open(LITTLEFS_LOG_PATH, FILE_READ);
      while (f.available()) Serial.write(f.read());
      f.close();
      Serial.println(F("# --- END LITTLEFS EVIDENCE DUMP ---"));
    } else {
      Serial.println(F("# No LittleFS log file found."));
    }
#else
    Serial.println(F("# LittleFS disabled in config.h"));
#endif
  } else if (upper == "CLEAR_CONFIRM") {
#if ENABLE_LITTLEFS_LOG
    if (littleFsReady && LittleFS.exists(LITTLEFS_LOG_PATH)) {
      LittleFS.remove(LITTLEFS_LOG_PATH);
    }
#endif
    prevHash = GENESIS_HASH;
    seqNum = totalProbes = totalSuccess = totalLost = totalOutages = totalAnomalies = 0;
    Serial.println(F("# Evidence store cleared and hash chain reset to GENESIS."));
  } else {
    Serial.println("# Unknown command. Type HELP.");
  }
}

void pollSerialCli() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (serialCmdBuf.length() > 0) {
        handleSerialCommand(serialCmdBuf);
        serialCmdBuf = "";
      }
    } else if (serialCmdBuf.length() < 128) {
      serialCmdBuf += c;
    }
  }
}

// -----------------------------------------------------------------------------
// Hardware Button Check (Manual Event Marker during Controlled Tests)
// -----------------------------------------------------------------------------
void pollMarkerButton() {
  bool cur = digitalRead(PIN_BTN_MARKER);
  if (lastBtnState == HIGH && cur == LOW && (millis() - lastBtnPressMs > DEBOUNCE_MS)) {
    lastBtnPressMs = millis();
    recordEvidence("MANUAL_MARKER", "GPIO_BTN", "HW_INPUT", "MARKER", -1.0f,
                   (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : -100, 0,
                   "NONE", "Physical marker button pressed");
    alertBeep(40);
  }
  lastBtnState = cur;
}

// -----------------------------------------------------------------------------
// Setup
// -----------------------------------------------------------------------------
void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(800);

  pinMode(PIN_LED_STATUS, OUTPUT);
  pinMode(PIN_LED_ALERT, OUTPUT);
  pinMode(PIN_BTN_MARKER, INPUT_PULLUP);
#if ENABLE_BUZZER
  pinMode(PIN_BUZZER, OUTPUT);
  digitalWrite(PIN_BUZZER, LOW);
#endif
  digitalWrite(PIN_LED_STATUS, LOW);
  digitalWrite(PIN_LED_ALERT, LOW);

#if ENABLE_LITTLEFS_LOG
  littleFsReady = LittleFS.begin(true);
#endif

  Serial.println();
  Serial.println(F("# ==================================================================="));
  Serial.printf("#  CASE_ID=%s | DEVICE_ID=%s | REG_NO=%s\n", CASE_ID, DEVICE_ID, REGISTER_NUMBER);
  Serial.printf("#  EXAMINER=%s | FW=%s | FORMAT=%s\n", EXAMINER_NAME, FIRMWARE_VERSION, outputJsonl ? "JSONL" : "CSV");
  Serial.printf("#  GENESIS_HASH=%s\n", GENESIS_HASH);
  Serial.printf("#  LITTLEFS=%s\n", littleFsReady ? "READY" : "UNAVAILABLE");
  Serial.println(F("# ==================================================================="));
  if (!outputJsonl) printCsvHeader();

  WiFi.mode(WIFI_STA);
  WiFi.onEvent(onWiFiEvent);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long startWait = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - startWait) < WIFI_CONNECT_TIMEOUT_MS) {
    digitalWrite(PIN_LED_STATUS, !digitalRead(PIN_LED_STATUS));
    delay(250);
  }

  if (WiFi.status() == WL_CONNECTED) {
    digitalWrite(PIN_LED_STATUS, HIGH);
    configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2, NTP_SERVER_3);
    delay(1500);
    lastNtpSyncMs = millis();
    udp.begin(0);
    Serial.printf("# WIFI CONNECTED | IP=%s | GW=%s | RSSI=%ddBm | CH=%d\n",
                  WiFi.localIP().toString().c_str(),
                  WiFi.gatewayIP().toString().c_str(),
                  WiFi.RSSI(), WiFi.channel());
  } else {
    digitalWrite(PIN_LED_ALERT, HIGH);
    Serial.println(F("# WARNING: Initial Wi-Fi connection timed out. Continuing to record offline/reconnect events."));
  }

#if ENABLE_WEB_DASHBOARD
  webServer.on("/", handleDashboardRoot);
  webServer.on("/api/metrics", handleApiMetrics);
  webServer.on("/api/download", handleApiDownload);
  webServer.begin();
  Serial.println(F("# Web dashboard listening on HTTP port 80"));
#endif

  recordEvidence("SESSION_START", PROBE_TARGET_HOST, "SYSTEM", "INIT", -1.0f,
                 (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : -100, 0,
                 "NONE", "Forensic acquisition session initialised");
}

// -----------------------------------------------------------------------------
// Main Loop
// -----------------------------------------------------------------------------
void loop() {
  processPendingWifiEvent();
  pollSerialCli();
  pollMarkerButton();

#if ENABLE_WEB_DASHBOARD
  webServer.handleClient();
#endif

  unsigned long now = millis();

  // Periodic Wi-Fi reconnect safeguard
  if (WiFi.status() != WL_CONNECTED && (now - lastWifiAttemptMs >= WIFI_RECONNECT_INTERVAL_MS)) {
    lastWifiAttemptMs = now;
    WiFi.reconnect();
  }

  // Periodic NTP resynchronisation
  if (WiFi.status() == WL_CONNECTED && (now - lastNtpSyncMs >= NTP_RESYNC_INTERVAL_MS)) {
    configTime(0, 0, NTP_SERVER_1, NTP_SERVER_2, NTP_SERVER_3);
    lastNtpSyncMs = now;
  }

  // Periodic Probe Execution
  if (loggingEnabled && (now - lastProbeMs >= PROBE_INTERVAL_MS)) {
    lastProbeMs = now;
    totalProbes++;

    float rtt = -1.0f;
    String status = "LOST";
    String anomaly = "NONE";
    String note = "";
    lastTargetUsed = PROBE_TARGET_HOST;
    lastProbeProto = "UDP_ECHO";

    if (WiFi.status() != WL_CONNECTED) {
      lastRssi = -100;
      status = "DISCONNECTED";
      anomaly = "WIFI_LINK_DOWN";
      note = "LastReason=" + lastDisconnectReason;
    } else {
      lastRssi = WiFi.RSSI();
      digitalWrite(PIN_LED_STATUS, LOW);

      // Primary: UDP Echo probe to companion probe server
      rtt = probeUdpEcho(PROBE_TARGET_HOST, PROBE_UDP_PORT, PROBE_TIMEOUT_MS);
      if (rtt >= 0.0f) {
        status = "OK";
        lastProbeProto = "UDP_ECHO";
      } else {
        // Secondary: TCP connect to companion HTTP port
        IPAddress targetIp;
        if (WiFi.hostByName(PROBE_TARGET_HOST, targetIp)) {
          rtt = probeTcpConnect(targetIp, PROBE_TCP_PORT, PROBE_TIMEOUT_MS);
          if (rtt >= 0.0f) {
            status = "OK";
            lastProbeProto = "TCP_HANDSHAKE";
          }
        }
      }

#if USE_GATEWAY_FALLBACK
      if (rtt < 0.0f) {
        IPAddress gw = WiFi.gatewayIP();
        rtt = probeTcpConnect(gw, GATEWAY_TCP_PORT, PROBE_TIMEOUT_MS);
        if (rtt >= 0.0f) {
          status = "OK";
          lastTargetUsed = gw.toString();
          lastProbeProto = "GW_TCP_FALLBACK";
          note = "Companion unreachable; gateway responded";
        }
      }
#endif

#if ENABLE_ICMP_PING
      if (rtt < 0.0f) {
        if (Ping.ping(PROBE_TARGET_HOST, 1)) {
          rtt = Ping.averageTime();
          status = "OK";
          lastProbeProto = "ICMP_PING";
        }
      }
#endif
      digitalWrite(PIN_LED_STATUS, HIGH);
    }

    // Update statistics & anomaly classification
    if (rtt >= 0.0f) {
      totalSuccess++;
      pushLossWindow(false);
      lastRttMs = rtt;
      sumRttMs += rtt;
      if (rtt < minRttMs) minRttMs = rtt;
      if (rtt > maxRttMs) maxRttMs = rtt;

      // RFC 3550 Jitter calculation
      if (prevRttMs >= 0.0f) {
        float diff = fabsf(rtt - prevRttMs);
        rfc3550JitterMs += (diff - rfc3550JitterMs) / 16.0f;
      }
      prevRttMs = rtt;

      if (rtt >= CRIT_LATENCY_THRESH_MS) {
        anomaly = "CRITICAL_LATENCY";
        totalAnomalies++;
        digitalWrite(PIN_LED_ALERT, HIGH);
      } else if (rtt >= HIGH_LATENCY_THRESH_MS) {
        anomaly = "HIGH_LATENCY";
        totalAnomalies++;
        digitalWrite(PIN_LED_ALERT, HIGH);
      } else {
        digitalWrite(PIN_LED_ALERT, LOW);
      }

      // Close outage state if previously in outage
      if (inOutage) {
        uint32_t durMs = (uint32_t)(millis() - outageStartUptimeMs);
        inOutage = false;
        recordEvidence("OUTAGE_END", lastTargetUsed, lastProbeProto, "RECOVERED",
                       rtt, lastRssi, durMs, "CONNECTIVITY_RESTORED",
                       "Started=" + outageStartUtc);
        alertBeep(60);
      }
      consecutiveLosses = 0;

      recordEvidence("PROBE", lastTargetUsed, lastProbeProto, status,
                     rtt, lastRssi, 0, anomaly, note);
    } else {
      totalLost++;
      consecutiveLosses++;
      pushLossWindow(true);
      lastRttMs = -1.0f;
      if (anomaly == "NONE") anomaly = "PACKET_LOSS";
      totalAnomalies++;
      digitalWrite(PIN_LED_ALERT, HIGH);

      recordEvidence("PROBE", lastTargetUsed, lastProbeProto, status,
                     -1.0f, lastRssi, 0, anomaly, note);

      // Declare OUTAGE_START after threshold consecutive losses
      if (!inOutage && consecutiveLosses >= OUTAGE_CONSEC_LOSSES) {
        inOutage = true;
        totalOutages++;
        outageStartUptimeMs = millis();
        outageStartUtc = getUtcTimestamp();
        recordEvidence("OUTAGE_START", lastTargetUsed, lastProbeProto, "DOWN",
                       -1.0f, lastRssi, 0, "CONNECTIVITY_OUTAGE",
                       "ConsecutiveLosses=" + String(consecutiveLosses));
        alertBeep(250);
      }
    }
  }
}
