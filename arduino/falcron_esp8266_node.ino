/*
 * FALCRON IoT Security Node — ESP8266 (NodeMCU / Wemos D1 Mini)
 * -------------------------------------------------------------
 * Connects to Firebase RTDB so the FALCRON dashboard stays synced with:
 *   1. IR Sensor          (Pin D5 / GPIO14) -> Counts people entered
 *   2. Interior Light     (Pin D6 / GPIO12) -> Controlled by Dashboard Button (ON/OFF)
 *   3. Temperature Sensor (Pin D2 / GPIO4)  -> DHT11 live temperature in °C
 *   4. Outside Threat LED (Pin D1 / GPIO5)  -> Blinks rapidly when attack threat detected
 *
 * Required Arduino IDE Libraries:
 *   - ESP8266WiFi, ESP8266HTTPClient, WiFiClientSecure (built into ESP8266 Board Package)
 *   - DHT sensor library by Adafruit (+ Adafruit Unified Sensor)
 */

#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClientSecureBearSSL.h>
#include <DHT.h>

// ======================== USER CONFIGURATION ========================
const char* WIFI_SSID     = "YOUR_WIFI_NAME";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

// Your FALCRON Firebase Realtime Database URL (no trailing slash)
const char* FIREBASE_HOST = "https://falcron-a761f-default-rtdb.asia-southeast1.firebasedatabase.app";

// Hardware Pins (NodeMCU ESP8266)
#define IR_SENSOR_PIN      D5   // GPIO14 - IR sensor OUT pin
#define ROOM_LIGHT_PIN     D6   // GPIO12 - Interior Light (LED or Relay)
#define DHT_PIN            D2   // GPIO4  - DHT11 Data pin
#define THREAT_LED_PIN     D1   // GPIO5  - Outside Threat Alert LED (blinks on attack)

#define DHT_TYPE           DHT11
#define IR_ACTIVE_LOW      true  // Most IR modules output LOW when object/person detected
#define LIGHT_ACTIVE_LOW   false // Set true if using an active-LOW relay module
// ====================================================================

DHT dht(DHT_PIN, DHT_TYPE);

// Runtime state
long peopleCount = 0;
long lastSyncedPeopleCount = 0;
bool lastIrDetected = false;
unsigned long lastIrChangeMs = 0;
const unsigned long IR_DEBOUNCE_MS = 350;

bool roomLightOn = false;
bool threatBlinkActive = false;
bool threatLedState = false;
unsigned long lastBlinkMs = 0;
const unsigned long BLINK_INTERVAL_MS = 250; // Fast blink speed when threat detected

unsigned long lastTempReadMs = 0;
const unsigned long TEMP_INTERVAL_MS = 3000;

unsigned long lastCloudSyncMs = 0;
const unsigned long CLOUD_SYNC_INTERVAL_MS = 1200;

float latestTemp = 0.0;
bool sensorOk = false;

// Helper: Perform HTTP PUT to Firebase RTDB
bool firebasePut(const String& path, const String& jsonValue) {
  if (WiFi.status() != WL_CONNECTED) return false;

  std::unique_ptr<BearSSL::WiFiClientSecure> client(new BearSSL::WiFiClientSecure);
  client->setInsecure(); // Skip root CA check for easy prototype setup

  HTTPClient http;
  String url = String(FIREBASE_HOST) + path;
  if (!http.begin(*client, url)) return false;

  http.addHeader("Content-Type", "application/json");
  int code = http.PUT(jsonValue);
  http.end();
  return (code >= 200 && code < 300);
}

// Helper: Perform HTTP GET from Firebase RTDB
String firebaseGet(const String& path) {
  if (WiFi.status() != WL_CONNECTED) return "";

  std::unique_ptr<BearSSL::WiFiClientSecure> client(new BearSSL::WiFiClientSecure);
  client->setInsecure();

  HTTPClient http;
  String url = String(FIREBASE_HOST) + path;
  if (!http.begin(*client, url)) return "";

  int code = http.GET();
  String payload = (code >= 200 && code < 300) ? http.getString() : "";
  http.end();
  return payload;
}

// Extract simple boolean or number value from small Firebase JSON response
bool extractBoolField(const String& json, const String& key, bool defaultVal) {
  String pattern = "\"" + key + "\":";
  int idx = json.indexOf(pattern);
  if (idx == -1) return defaultVal;
  String sub = json.substring(idx + pattern.length());
  sub.trim();
  if (sub.startsWith("true")) return true;
  if (sub.startsWith("false")) return false;
  if (sub.startsWith("1")) return true;
  if (sub.startsWith("0")) return false;
  return defaultVal;
}

long extractLongField(const String& json, const String& key, long defaultVal) {
  String pattern = "\"" + key + "\":";
  int idx = json.indexOf(pattern);
  if (idx == -1) return defaultVal;
  String sub = json.substring(idx + pattern.length());
  sub.trim();
  int endIdx = 0;
  while (endIdx < (int)sub.length() && (isDigit(sub[endIdx]) || sub[endIdx] == '-')) {
    endIdx++;
  }
  if (endIdx == 0) return defaultVal;
  return sub.substring(0, endIdx).toInt();
}

void applyRoomLightOutput(bool on) {
  roomLightOn = on;
  bool pinHigh = LIGHT_ACTIVE_LOW ? !on : on;
  digitalWrite(ROOM_LIGHT_PIN, pinHigh ? HIGH : LOW);
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  Serial.print("Connecting to WiFi: ");
  Serial.println(WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long startAttempt = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - startAttempt < 15000) {
    delay(300);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("WiFi connected! IP: ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("WiFi connection timeout, retrying in loop...");
  }
}

void setup() {
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== FALCRON ESP8266 Node Booting ===");

  pinMode(IR_SENSOR_PIN, INPUT);
  pinMode(ROOM_LIGHT_PIN, OUTPUT);
  pinMode(THREAT_LED_PIN, OUTPUT);

  applyRoomLightOutput(false);
  digitalWrite(THREAT_LED_PIN, LOW);

  dht.begin();
  connectWiFi();

  // Initialize peopleCount from Firebase on boot if already present
  String sensorJson = firebaseGet("/sensor.json");
  if (sensorJson.length() > 2) {
    long remoteCount = extractLongField(sensorJson, "peopleCount", 0);
    if (remoteCount >= 0) {
      peopleCount = remoteCount;
      lastSyncedPeopleCount = remoteCount;
    }
  }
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

void loop() {
  unsigned long now = millis();

  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
  }

  // 1. NON-BLOCKING OUTSIDE THREAT LED BLINKER
  tickThreatBlinker();

  // 2. IR PEOPLE COUNTER (counts rising entry edge with debounce)
  int rawIr = digitalRead(IR_SENSOR_PIN);
  bool irDetected = IR_ACTIVE_LOW ? (rawIr == LOW) : (rawIr == HIGH);

  if (irDetected != lastIrDetected && (now - lastIrChangeMs >= IR_DEBOUNCE_MS)) {
    lastIrChangeMs = now;
    lastIrDetected = irDetected;

    if (irDetected) {
      peopleCount++;
      Serial.print("[IR] Person entered! Total count = ");
      Serial.println(peopleCount);
      firebasePut("/sensor/peopleCount.json", String(peopleCount));
      firebasePut("/sensor/irTripped.json", "true");
      lastSyncedPeopleCount = peopleCount;
    } else {
      firebasePut("/sensor/irTripped.json", "false");
    }
    tickThreatBlinker();
  }

  // 3. TEMPERATURE SENSOR (DHT11)
  if (now - lastTempReadMs >= TEMP_INTERVAL_MS) {
    lastTempReadMs = now;
    float t = dht.readTemperature();
    if (!isnan(t)) {
      latestTemp = t;
      sensorOk = true;
      Serial.print("[TEMP] Reading: ");
      Serial.print(latestTemp, 1);
      Serial.println(" C");

      firebasePut("/sensor/temperature.json", String(latestTemp, 1));
      firebasePut("/sensor/sensorOK.json", "true");
    } else {
      sensorOk = false;
      Serial.println("[TEMP] Failed to read from DHT11 sensor!");
      firebasePut("/sensor/sensorOK.json", "false");
    }
    tickThreatBlinker();
  }

  // 4. SINGLE-REQUEST SYNC FOR LIGHT BUTTON, THREAT BLINK & COUNT RESET
  if (now - lastCloudSyncMs >= CLOUD_SYNC_INTERVAL_MS) {
    lastCloudSyncMs = now;

    String dbJson = firebaseGet("/.json");
    if (dbJson.length() > 2) {
      // Sync Light Button state (/control/light)
      bool targetLight = extractBoolField(dbJson, "light", roomLightOn);
      if (targetLight != roomLightOn) {
        applyRoomLightOutput(targetLight);
        Serial.print("[LIGHT] Dashboard button set Light -> ");
        Serial.println(targetLight ? "ON" : "OFF");
      }

      // Sync Outside Threat Light blink state (/securityAlert/blink or attackDetected)
      bool shouldBlink = extractBoolField(dbJson, "blink", false) ||
                         extractBoolField(dbJson, "attackDetected", false);
      if (shouldBlink != threatBlinkActive) {
        threatBlinkActive = shouldBlink;
        Serial.print("[THREAT] Outside Threat Light -> ");
        Serial.println(threatBlinkActive ? "BLINKING!" : "OFF (SAFE)");
      }

      // Sync Reset People Count from dashboard
      long remoteCount = extractLongField(dbJson, "peopleCount", peopleCount);
      if (remoteCount == 0 && lastSyncedPeopleCount > 0 && peopleCount == lastSyncedPeopleCount) {
        peopleCount = 0;
        lastSyncedPeopleCount = 0;
        Serial.println("[IR] People count reset to 0 from dashboard.");
      }
    }
    tickThreatBlinker();
  }
}
