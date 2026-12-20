/*
 * FALCRON IoT Security Node - ESP32 (Ultra-Fast Keep-Alive Edition)
 * -----------------------------------------------------------------
 * Fixes 3-minute light delay & stuttering:
 *   1. Persistent TLS Keep-Alive (http.setReuse(true)) -> ~100ms response instead of 2-4s handshakes
 *   2. Automatically resets socket only on error (never hangs on dead connections)
 *   3. Balanced Wi-Fi TX power (15dBm) for both stability on long USB cables & strong signal
 *   4. Prioritizes Light button & Threat LED blink every ~400ms; Reset check every ~3s
 *   5. Single HTTP PATCH for /sensor.json; sends temperature only when changed (or every 15s)
 *
 * Pins:
 *   1. IR Sensor          (GPIO23) -> Counts people entered
 *   2. Interior Light     (GPIO2)  -> Controlled by Dashboard Button
 *   3. Temperature Sensor (GPIO22) -> DHT11 temperature in C
 *   4. Threat LED         (GPIO21) -> Blinks when alert is active
 */

#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <DHT.h>
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

// ======================== USER CONFIGURATION ========================
const char* WIFI_SSID     = "KM's F15";
const char* WIFI_PASSWORD = "12345678899";

const char* FIREBASE_HOST = "https://falcron-a761f-default-rtdb.asia-southeast1.firebasedatabase.app";

// Hardware Pins (ESP32)
#define IR_SENSOR_PIN      23
#define ROOM_LIGHT_PIN     2
#define DHT_PIN            22
#define THREAT_LED_PIN     21

#define DHT_TYPE           DHT11
#define IR_ACTIVE_LOW      true   // Most IR modules output LOW when hand/person detected
#define LIGHT_ACTIVE_LOW   false  // Set true if using an active-LOW relay module
// ====================================================================

DHT dht(DHT_PIN, DHT_TYPE);
WiFiClientSecure secureClient;
HTTPClient http;
bool httpInitialized = false;

// IR People Counter state
long peopleCount = 0;
long lastSyncedPeopleCount = -1;
bool irDirty = false;
bool lastIrDetected = false;
unsigned long lastIrChangeMs = 0;
const unsigned long IR_DEBOUNCE_MS = 280;

// Light & Threat LED state
bool roomLightOn = false;
bool threatBlinkActive = false;
bool threatLedState = false;
unsigned long lastBlinkMs = 0;
const unsigned long BLINK_INTERVAL_MS = 220;

// Temperature state
float latestTemp = 0.0;
float lastSentTemp = -999.0;
bool lastSentSensorOk = false;
unsigned long lastTempReadMs = 0;
unsigned long lastTempSendMs = 0;
const unsigned long TEMP_READ_INTERVAL_MS = 3000;
const unsigned long TEMP_FORCE_SEND_MS = 15000;

// Fast sync scheduler (1 tiny keep-alive GET every 400ms)
unsigned long lastSyncMs = 0;
const unsigned long SYNC_INTERVAL_MS = 400;
int syncTick = 0;
unsigned long lastErrorBackoffMs = 0;

void resetTlsSession() {
  if (httpInitialized) {
    http.end();
    httpInitialized = false;
  }
  secureClient.stop();
}

void applyRoomLightOutput(bool on) {
  roomLightOn = on;
  bool pinHigh = LIGHT_ACTIVE_LOW ? !on : on;
  digitalWrite(ROOM_LIGHT_PIN, pinHigh ? HIGH : LOW);
}

void tickThreatBlinker() {
  unsigned long now = millis();
  if (threatBlinkActive) {
    if (now - lastBlinkMs >= BLINK_INTERVAL_MS) {
      lastBlinkMs = now;
      threatLedState = !threatLedState;
      digitalWrite(THREAT_LED_PIN, threatLedState ? HIGH : LOW);
    }
  } else if (threatLedState) {
    threatLedState = false;
    digitalWrite(THREAT_LED_PIN, LOW);
  }
}

void checkIRSensor() {
  unsigned long now = millis();
  int rawIr = digitalRead(IR_SENSOR_PIN);
  bool irDetected = IR_ACTIVE_LOW ? (rawIr == LOW) : (rawIr == HIGH);

  if (irDetected != lastIrDetected && (now - lastIrChangeMs >= IR_DEBOUNCE_MS)) {
    lastIrChangeMs = now;
    lastIrDetected = irDetected;
    irDirty = true;

    if (irDetected) {
      peopleCount++;
      Serial.print("[IR] Person entered! count = ");
      Serial.println(peopleCount);
    } else {
      Serial.println("[IR] Cleared.");
    }
  }
}

bool firebasePatch(const String& path, const String& jsonBody) {
  if (WiFi.status() != WL_CONNECTED) return false;

  String url = String(FIREBASE_HOST) + path;
  http.setReuse(true);
  http.setTimeout(2500);

  if (!http.begin(secureClient, url)) {
    resetTlsSession();
    return false;
  }
  httpInitialized = true;

  http.addHeader("Content-Type", "application/json");
  int code = http.PATCH(jsonBody);
  if (code >= 200 && code < 300) {
    http.getString(); // Drain response body so keep-alive socket stays clean
    return true;
  }

  Serial.print("[FB PATCH ERR] ");
  Serial.print(path);
  Serial.print(" -> ");
  Serial.println(code);
  resetTlsSession();
  lastErrorBackoffMs = millis() + 800;
  return false;
}

String firebaseGet(const String& path, int* outCode = nullptr) {
  if (WiFi.status() != WL_CONNECTED) {
    if (outCode) *outCode = -1;
    return "";
  }

  unsigned long t0 = millis();
  String url = String(FIREBASE_HOST) + path;
  http.setReuse(true);
  http.setTimeout(2500);

  if (!http.begin(secureClient, url)) {
    if (outCode) *outCode = -2;
    resetTlsSession();
    return "";
  }
  httpInitialized = true;

  int code = http.GET();
  if (outCode) *outCode = code;

  if (code >= 200 && code < 300) {
    String payload = http.getString();
    payload.trim();
    unsigned long dt = millis() - t0;
    if (dt > 1200) {
      Serial.print("[FB SLOW] ");
      Serial.print(path);
      Serial.print(" took ");
      Serial.print(dt);
      Serial.println("ms");
    }
    return payload;
  }

  Serial.print("[FB GET ERR] ");
  Serial.print(path);
  Serial.print(" -> ");
  Serial.println(code);
  resetTlsSession();
  lastErrorBackoffMs = millis() + 800;
  return "";
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;

  resetTlsSession();
  Serial.print("[WIFI] Connecting to ");
  Serial.println(WIFI_SSID);

  WiFi.mode(WIFI_STA);
  WiFi.setTxPower(WIFI_POWER_15dBm); // Strong signal, lower peak than 19.5dBm
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long startAttempt = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startAttempt < 12000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[WIFI] CONNECTED! IP: ");
    Serial.print(WiFi.localIP());
    Serial.print(" | RSSI: ");
    Serial.println(WiFi.RSSI());
  } else {
    Serial.println("[WIFI] Timeout, retrying...");
  }
}

void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0); // Prevent reboot loops on long USB cables
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== FALCRON ESP32 Node (Keep-Alive Fast Edition) ===");

  pinMode(IR_SENSOR_PIN, INPUT);
  pinMode(ROOM_LIGHT_PIN, OUTPUT);
  pinMode(THREAT_LED_PIN, OUTPUT);

  // Quick hardware self-test (2 blinks on GPIO2 & GPIO21)
  for (int i = 0; i < 2; i++) {
    applyRoomLightOutput(true);
    digitalWrite(THREAT_LED_PIN, HIGH);
    delay(150);
    applyRoomLightOutput(false);
    digitalWrite(THREAT_LED_PIN, LOW);
    delay(150);
  }

  dht.begin();
  secureClient.setInsecure();
  secureClient.setTimeout(3);
  connectWiFi();

  // Initialize / load peopleCount & light immediately on boot
  if (WiFi.status() == WL_CONNECTED) {
    int code = 0;
    String cnt = firebaseGet("/sensor/peopleCount.json", &code);
    if (code == 200) {
      if (cnt == "null" || cnt.length() == 0) {
        peopleCount = 0;
        lastSyncedPeopleCount = 0;
        firebasePatch("/sensor.json", "{\"peopleCount\":0}");
      } else {
        peopleCount = cnt.toInt();
        lastSyncedPeopleCount = peopleCount;
      }
      Serial.print("[IR] Initial count = ");
      Serial.println(peopleCount);
    }

    String lgt = firebaseGet("/control/light.json", &code);
    if (code == 200 && lgt.length() > 0 && lgt != "null") {
      applyRoomLightOutput(lgt == "true" || lgt == "1");
      Serial.print("[LIGHT] Initial state = ");
      Serial.println(roomLightOn ? "ON" : "OFF");
    }
  }
}

void loop() {
  unsigned long now = millis();

  // Always run locally first — never blocked
  tickThreatBlinker();
  checkIRSensor();

  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    return;
  }

  // Short pause after a network error so we don't spam TLS retries
  if (now < lastErrorBackoffMs) {
    return;
  }

  // 1. Push IR count change immediately via single PATCH
  if (irDirty) {
    String body = String("{\"peopleCount\":") + peopleCount +
                  ",\"irTripped\":" + (lastIrDetected ? "true" : "false") + "}";
    if (firebasePatch("/sensor.json", body)) {
      irDirty = false;
      lastSyncedPeopleCount = peopleCount;
    }
    tickThreatBlinker();
    checkIRSensor();
  }

  // 2. Read DHT11 every 3s; upload only when changed >= 0.2C or every 15s
  if (now - lastTempReadMs >= TEMP_READ_INTERVAL_MS) {
    lastTempReadMs = now;
    float t = dht.readTemperature();
    bool ok = !isnan(t);

    if (ok) {
      latestTemp = t;
      Serial.print("[TEMP] ");
      Serial.print(latestTemp, 1);
      Serial.println(" C");
    }

    bool changed = (ok != lastSentSensorOk) || (ok && fabs(latestTemp - lastSentTemp) >= 0.2f);
    if (changed || (now - lastTempSendMs >= TEMP_FORCE_SEND_MS)) {
      lastTempSendMs = now;
      String body = ok
        ? String("{\"temperature\":") + String(latestTemp, 1) + ",\"sensorOK\":true}"
        : String("{\"sensorOK\":false}");
      if (firebasePatch("/sensor.json", body)) {
        if (ok) lastSentTemp = latestTemp;
        lastSentSensorOk = ok;
      }
    }
    tickThreatBlinker();
    checkIRSensor();
  }

  // 3. Fast Keep-Alive sync (Light checked ~every 0.8s, Threat ~every 0.8s, Reset ~every 3.2s)
  if (now - lastSyncMs >= SYNC_INTERVAL_MS) {
    lastSyncMs = now;
    int code = 0;

    if (syncTick % 2 == 0) {
      // Every even tick (0, 2, 4, 6...): check Interior Light button
      String resp = firebaseGet("/control/light.json", &code);
      if (code == 200 && resp.length() > 0 && resp != "null") {
        bool targetLight = (resp == "true" || resp == "1");
        if (targetLight != roomLightOn) {
          applyRoomLightOutput(targetLight);
          Serial.print("[LIGHT] -> ");
          Serial.println(targetLight ? "ON" : "OFF");
        }
      }
    } else if (syncTick == 7) {
      // Once every 8 ticks (~3.2s): check if dashboard clicked "Reset People Count"
      String resp = firebaseGet("/sensor/peopleCount.json", &code);
      if (code == 200 && resp == "0" && lastSyncedPeopleCount > 0 && !irDirty) {
        peopleCount = 0;
        lastSyncedPeopleCount = 0;
        Serial.println("[IR] Reset to 0 from dashboard.");
      }
    } else {
      // Odd ticks (1, 3, 5): check Outside Threat LED blink flag
      String resp = firebaseGet("/securityAlert/blink.json", &code);
      if (code == 200 && resp.length() > 0 && resp != "null") {
        bool shouldBlink = (resp == "true" || resp == "1");
        if (shouldBlink != threatBlinkActive) {
          threatBlinkActive = shouldBlink;
          Serial.print("[THREAT] -> ");
          Serial.println(threatBlinkActive ? "BLINKING!" : "SAFE");
        }
      }
    }

    syncTick = (syncTick + 1) % 8;
    tickThreatBlinker();
    checkIRSensor();
  }
}
