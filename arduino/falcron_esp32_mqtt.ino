// FALCRON IoT Security Node - ESP32 (Public MQTT Edition)
// Works smoothly across DIFFERENT Wi-Fi networks!
//   - ESP32 stays on:  KM's F15
//   - Laptop stays on: Home Wi-Fi
//   - Both talk via:   broker.emqx.io (port 1883, plain TCP, no TLS lag!)
//
// Required Arduino IDE Libraries:
//   - PubSubClient (by Nick O'Leary)
//   - DHT sensor library (by Adafruit) + Adafruit Unified Sensor
//
// Hardware Pins (ESP32):
//   1. IR Sensor          (GPIO23) -> Counts people entered
//   2. Interior Light     (GPIO2)  -> Controlled by Dashboard Button
//   3. Temperature Sensor (GPIO22) -> DHT11 temperature in C
//   4. Threat LED         (GPIO21) -> Blinks when alert is active

#include <WiFi.h>
#include <PubSubClient.h>
#include <DHT.h>
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"

// ======================== USER CONFIGURATION ========================
const char* WIFI_SSID     = "KM's F15";
const char* WIFI_PASSWORD = "12345678899";

const char* MQTT_BROKER   = "broker.emqx.io";
const int   MQTT_PORT     = 1883;
const char* MQTT_PREFIX   = "falcron_shaha_01"; // Must match server.py

// Hardware Pins (ESP32)
#define IR_SENSOR_PIN      23
#define ROOM_LIGHT_PIN     2
#define DHT_PIN            22
#define THREAT_LED_PIN     21

#define DHT_TYPE           DHT11
#define IR_ACTIVE_LOW      true   // Most IR modules output LOW when object detected
#define LIGHT_ACTIVE_LOW   false  // Set true if using an active-LOW relay module
// ====================================================================

DHT dht(DHT_PIN, DHT_TYPE);
WiFiClient wifiClient;
PubSubClient mqtt(wifiClient);

// Topics
String topicIr;
String topicTemp;
String topicLight;
String topicBlink;
String topicReset;

// State
long peopleCount = 0;
bool lastIrDetected = false;
unsigned long lastIrChangeMs = 0;
const unsigned long IR_DEBOUNCE_MS = 250;

bool roomLightOn = false;
bool threatBlinkActive = false;
bool threatLedState = false;
unsigned long lastBlinkMs = 0;
const unsigned long BLINK_INTERVAL_MS = 200;

unsigned long lastTempMs = 0;
const unsigned long TEMP_INTERVAL_MS = 3000;

unsigned long lastMqttRetryMs = 0;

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

void publishIrState() {
  if (!mqtt.connected()) return;
  String payload = String("{\"peopleCount\":") + peopleCount +
                   ",\"irTripped\":" + (lastIrDetected ? "true" : "false") + "}";
  mqtt.publish(topicIr.c_str(), payload.c_str());
}

void onMqttMessage(char* topic, byte* payload, unsigned int length) {
  String msg = "";
  for (unsigned int i = 0; i < length; i++) {
    msg += (char)payload[i];
  }
  msg.trim();
  String t = String(topic);

  if (t == topicLight) {
    bool targetOn = (msg == "1" || msg == "true" || msg == "ON");
    applyRoomLightOutput(targetOn);
    Serial.print("[LIGHT] -> ");
    Serial.println(targetOn ? "ON" : "OFF");
  } else if (t == topicBlink) {
    bool shouldBlink = (msg == "1" || msg == "true" || msg == "ON");
    threatBlinkActive = shouldBlink;
    Serial.print("[THREAT] -> ");
    Serial.println(shouldBlink ? "BLINKING!" : "SAFE");
  } else if (t == topicReset) {
    peopleCount = 0;
    Serial.println("[IR] Reset to 0 from dashboard.");
    publishIrState();
  }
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
    Serial.print("[WIFI] CONNECTED! IP: ");
    Serial.print(WiFi.localIP());
    Serial.print(" | RSSI: ");
    Serial.println(WiFi.RSSI());
  } else {
    Serial.println("[WIFI] Retry later...");
  }
}

void ensureMqttConnected() {
  if (mqtt.connected()) return;
  unsigned long now = millis();
  if (now - lastMqttRetryMs < 2500) return;
  lastMqttRetryMs = now;

  String clientId = String("falcron_esp32_") + String((uint32_t)ESP.getEfuseMac(), HEX);
  Serial.print("[MQTT] Connecting to ");
  Serial.print(MQTT_BROKER);
  Serial.print(" ... ");

  if (mqtt.connect(clientId.c_str())) {
    Serial.println("CONNECTED!");
    mqtt.subscribe(topicLight.c_str());
    mqtt.subscribe(topicBlink.c_str());
    mqtt.subscribe(topicReset.c_str());
    publishIrState();
  } else {
    Serial.print("FAILED rc=");
    Serial.println(mqtt.state());
  }
}

void setup() {
  WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0); // Prevent reboot loops on long USB cables
  Serial.begin(115200);
  delay(200);
  Serial.println("\n=== FALCRON ESP32 (Public MQTT Edition) ===");

  topicIr    = String(MQTT_PREFIX) + "/sensor/ir";
  topicTemp  = String(MQTT_PREFIX) + "/sensor/temp";
  topicLight = String(MQTT_PREFIX) + "/control/light";
  topicBlink = String(MQTT_PREFIX) + "/control/blink";
  topicReset = String(MQTT_PREFIX) + "/control/reset";

  pinMode(IR_SENSOR_PIN, INPUT);
  pinMode(ROOM_LIGHT_PIN, OUTPUT);
  pinMode(THREAT_LED_PIN, OUTPUT);

  // Quick LED self-test (both LEDs blink twice)
  for (int i = 0; i < 2; i++) {
    applyRoomLightOutput(true);
    digitalWrite(THREAT_LED_PIN, HIGH);
    delay(150);
    applyRoomLightOutput(false);
    digitalWrite(THREAT_LED_PIN, LOW);
    delay(150);
  }

  dht.begin();
  mqtt.setServer(MQTT_BROKER, MQTT_PORT);
  mqtt.setCallback(onMqttMessage);
  mqtt.setKeepAlive(30);

  connectWiFi();
  ensureMqttConnected();
}

void loop() {
  unsigned long now = millis();

  // Always responsive locally
  tickThreatBlinker();

  // IR PEOPLE COUNTER
  int rawIr = digitalRead(IR_SENSOR_PIN);
  bool irDetected = IR_ACTIVE_LOW ? (rawIr == LOW) : (rawIr == HIGH);

  if (irDetected != lastIrDetected && (now - lastIrChangeMs >= IR_DEBOUNCE_MS)) {
    lastIrChangeMs = now;
    lastIrDetected = irDetected;
    if (irDetected) {
      peopleCount++;
      Serial.print("[IR] Person entered! count = ");
      Serial.println(peopleCount);
    } else {
      Serial.println("[IR] Cleared.");
    }
    publishIrState();
  }

  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
    return;
  }

  ensureMqttConnected();
  mqtt.loop();

  // TEMPERATURE SENSOR (DHT11 every 3 seconds)
  if (now - lastTempMs >= TEMP_INTERVAL_MS) {
    lastTempMs = now;
    float t = dht.readTemperature();
    bool ok = !isnan(t);
    if (ok) {
      Serial.print("[TEMP] ");
      Serial.print(t, 1);
      Serial.println(" C");
      if (mqtt.connected()) {
        String payload = String("{\"temperature\":") + String(t, 1) + ",\"sensorOK\":true}";
        mqtt.publish(topicTemp.c_str(), payload.c_str());
      }
    } else {
      Serial.println("[TEMP] DHT11 read failed.");
      if (mqtt.connected()) {
        mqtt.publish(topicTemp.c_str(), "{\"sensorOK\":false}");
      }
    }
  }
}
