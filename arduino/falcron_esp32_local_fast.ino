// FALCRON IoT Security Node - ESP32 (INSTANT LOCAL HTTP EDITION)
// Talks directly to your laptop's python server.py over local Wi-Fi.
// No Firebase SSL lag -> ~0.2 second response for Light, Threat LED, IR, and Temp!
//
// Pins:
//   1. IR Sensor          (GPIO23) -> Counts people entered
//   2. Interior Light     (GPIO2)  -> Controlled by Dashboard Button
//   3. Temperature Sensor (GPIO22) -> DHT11 temperature in C
//   4. Threat LED         (GPIO21) -> Blinks when alert is active

#include <WiFi.h>
#include <HTTPClient.h>
#include <DHT.h>
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

// ======================== USER CONFIGURATION ========================
const char* WIFI_SSID     = "KM's F15";
const char* WIFI_PASSWORD = "12345678899";

// IMPORTANT: Replace ONLY the IP below with your main laptop's IPv4 Address from `ipconfig`
const char* SERVER_SYNC_URL = "http://192.168.1.100:8000/api/esp/sync";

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

long peopleCount = 0;
bool lastIrDetected = false;
unsigned long lastIrChangeMs = 0;
const unsigned long IR_DEBOUNCE_MS = 250;

bool roomLightOn = false;
bool threatBlinkActive = false;
bool threatLedState = false;
unsigned long lastBlinkMs = 0;
const unsigned long BLINK_INTERVAL_MS = 200;

float latestTemp = 0.0;
bool sensorOk = false;
unsigned long lastTempReadMs = 0;
const unsigned long TEMP_READ_INTERVAL_MS = 3000;

unsigned long lastSyncMs = 0;
const unsigned long SYNC_INTERVAL_MS = 250; // 4 times per second, instant!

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
    if (irDetected) {
      peopleCount++;
      Serial.print("[IR] Person entered! count = ");
      Serial.println(peopleCount);
    }
  }
}

bool extractBool(const String& json, const String& key, bool fallback) {
  String pat = "\"" + key + "\":";
  int idx = json.indexOf(pat);
  if (idx == -1) return fallback;
  String sub = json.substring(idx + pat.length());
  sub.trim();
  if (sub.startsWith("true")) return true;
  if (sub.startsWith("false")) return false;
  return fallback;
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  Serial.print("[WIFI] Connecting to ");
  Serial.println(WIFI_SSID);

  WiFi.mode(WIFI_STA);
  WiFi.setTxPower(WIFI_POWER_15dBm);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 12000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[WIFI] CONNECTED! ESP32 IP: ");
    Serial.print(WiFi.localIP());
    Serial.print(" | RSSI: ");
    Serial.println(WiFi.RSSI());
  } else {
    Serial.println("[WIFI] Retry later...");
  }
}

void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== FALCRON ESP32 (INSTANT LOCAL HTTP) ===");

  pinMode(IR_SENSOR_PIN, INPUT);
  pinMode(ROOM_LIGHT_PIN, OUTPUT);
  pinMode(THREAT_LED_PIN, OUTPUT);

  for (int i = 0; i < 2; i++) {
    applyRoomLightOutput(true);
    digitalWrite(THREAT_LED_PIN, HIGH);
    delay(150);
    applyRoomLightOutput(false);
    digitalWrite(THREAT_LED_PIN, LOW);
    delay(150);
  }

  dht.begin();
  connectWiFi();
}

void loop() {
  unsigned long now = millis();

  tickThreatBlinker();
  checkIRSensor();

  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    return;
  }

  if (now - lastTempReadMs >= TEMP_READ_INTERVAL_MS) {
    lastTempReadMs = now;
    float t = dht.readTemperature();
    if (!isnan(t)) {
      latestTemp = t;
      sensorOk = true;
    } else {
      sensorOk = false;
    }
  }

  if (now - lastSyncMs >= SYNC_INTERVAL_MS) {
    lastSyncMs = now;

    HTTPClient http;
    http.setTimeout(1000);
    http.begin(SERVER_SYNC_URL);
    http.addHeader("Content-Type", "application/json");

    String body = String("{\"peopleCount\":") + peopleCount +
                  ",\"irTripped\":" + (lastIrDetected ? "true" : "false") +
                  ",\"temperature\":" + String(latestTemp, 1) +
                  ",\"sensorOK\":" + (sensorOk ? "true" : "false") + "}";

    int code = http.POST(body);
    if (code == 200) {
      String resp = http.getString();

      bool targetLight = extractBool(resp, "light", roomLightOn);
      if (targetLight != roomLightOn) {
        applyRoomLightOutput(targetLight);
        Serial.print("[LIGHT] -> ");
        Serial.println(targetLight ? "ON" : "OFF");
      }

      bool shouldBlink = extractBool(resp, "blink", threatBlinkActive);
      if (shouldBlink != threatBlinkActive) {
        threatBlinkActive = shouldBlink;
        Serial.print("[THREAT] -> ");
        Serial.println(threatBlinkActive ? "BLINKING!" : "SAFE");
      }

      if (extractBool(resp, "resetCount", false)) {
        peopleCount = 0;
        Serial.println("[IR] Reset to 0 by dashboard.");
      }
    } else {
      Serial.print("[HTTP ERR] ");
      Serial.print(code);
      Serial.println(" (Check laptop IP & Firewall port 8000)");
    }
    http.end();
  }
}
