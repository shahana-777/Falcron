"""
FALCRON Autonomous Cyber Defense Gateway v2.0
---------------------------------------------
Real-time IoT payload inspection, threat detection, blocking, 
and WebSocket alerting for the FALCRON frontend.

Live Firebase integration — ingests live sensor telemetry
from Physical IoT Hardware Nodes via Firebase RTDB.

Run with:  python server.py
"""

import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import random
import re
import secrets
import sqlite3
import string
import time
import uuid
import sys
from collections import Counter, defaultdict

# Fix Windows terminal encoding
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from datetime import datetime
from typing import List, Optional
from urllib.request import urlopen, Request as UrlRequest
from urllib.error import URLError

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Header, WebSocket, WebSocketDisconnect, Request as FastApiRequest
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse


def _load_dotenv_file():
    """Load key=value pairs from local .env without external dependencies."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as fp:
        for raw_line in fp:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v


_load_dotenv_file()

# ─────────────────────────────────────────────
#  App Setup & CORS / Security Headers
# ─────────────────────────────────────────────
app = FastAPI(title="FALCRON Security Server", version="2.1.0")

ALLOWED_ORIGIN_REGEX = (
    r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)(:\d+)?$"
    r"|^https://falcron03\.netlify\.app$"
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=ALLOWED_ORIGIN_REGEX,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-CSRF-Token"],
)


@app.middleware("http")
async def add_security_headers(request: FastApiRequest, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.url.path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    return response

# ─────────────────────────────────────────────
#  Firebase Config & Public MQTT Bridge (broker.emqx.io)
# ─────────────────────────────────────────────
FIREBASE_URL = "https://falcron-a761f-default-rtdb.asia-southeast1.firebasedatabase.app"
MQTT_BROKER = os.environ.get("FALCRON_MQTT_BROKER", "broker.emqx.io").strip()
MQTT_PORT = int(os.environ.get("FALCRON_MQTT_PORT", "1883"))
MQTT_PREFIX = os.environ.get("FALCRON_MQTT_PREFIX", "falcron_shaha_01").strip().strip("/")

try:
    import paho.mqtt.client as mqtt_client
    HAS_PAHO = True
except ImportError:
    HAS_PAHO = False

_mqtt_instance = None
_main_loop = None
mqtt_connected = False


def _on_mqtt_connect(client, userdata, flags, reason_code, properties=None):
    global mqtt_connected
    ok = (reason_code == 0)
    mqtt_connected = ok
    if ok:
        sub_topic = f"{MQTT_PREFIX}/sensor/#"
        client.subscribe(sub_topic)
        print(f"[MQTT] Connected to {MQTT_BROKER}:{MQTT_PORT} | Subscribed: {sub_topic}")
    else:
        print(f"[MQTT] Connection failed (code={reason_code})")


def _on_mqtt_disconnect(client, userdata, disconnect_flags=None, reason_code=None, properties=None):
    global mqtt_connected
    mqtt_connected = False
    print("[MQTT] Disconnected from broker. Will auto-reconnect...")


def _on_mqtt_message(client, userdata, msg):
    global esp_local_last_seen_at
    try:
        topic = msg.topic
        raw = msg.payload.decode("utf-8", errors="replace").strip()
        if not raw:
            return
        data = json.loads(raw)
        if not isinstance(data, dict):
            return

        now = datetime.now()
        time_str = now.strftime("%H:%M")
        full_time = now.strftime("%H:%M:%S")
        changed = False

        if topic.endswith("/sensor/ir"):
            esp_local_last_seen_at = time.time()
            raw_count = data.get("peopleCount")
            ir_tripped = data.get("irTripped")
            for d in DEVICES:
                if d["id"] == "dev-ir-02":
                    if isinstance(raw_count, (int, float)) and d["value"] != int(raw_count):
                        d["value"] = int(raw_count)
                        d["history"].append({"time": time_str, "value": d["value"]})
                        if len(d["history"]) > 20:
                            d["history"] = d["history"][-20:]
                        changed = True
                    if isinstance(ir_tripped, bool) and d.get("beamTripped") != ir_tripped:
                        d["beamTripped"] = ir_tripped
                        changed = True
                    d["lastSeen"] = f"MQTT @ {full_time}"
            print(f"[MQTT] IR -> count={raw_count} | tripped={ir_tripped}")

        elif topic.endswith("/sensor/temp"):
            esp_local_last_seen_at = time.time()
            raw_temp = data.get("temperature")
            sensor_ok = bool(data.get("sensorOK", True))
            if isinstance(raw_temp, (int, float)):
                temp_val = round(float(raw_temp), 1)
                for d in DEVICES:
                    if d["id"] == "dev-temp-01":
                        if d["value"] != temp_val:
                            d["history"].append({"time": time_str, "value": temp_val})
                            if len(d["history"]) > 20:
                                d["history"] = d["history"][-20:]
                            changed = True
                        d["value"] = temp_val
                        d["status"] = "normal"
                        d["lastSeen"] = f"MQTT @ {full_time}"
                print(f"[MQTT] TEMP -> {temp_val}C | ok={sensor_ok}")

        if changed and _main_loop is not None:
            asyncio.run_coroutine_threadsafe(
                broadcast({"type": "devices_update", "devices": DEVICES}),
                _main_loop,
            )
    except Exception as e:
        print(f"[MQTT] Message parse error: {e}")


def start_mqtt_bridge(loop):
    """Connect persistent MQTT client to broker.emqx.io for instant ESP32 sync across different Wi-Fi networks."""
    global _mqtt_instance, _main_loop
    _main_loop = loop
    if not HAS_PAHO:
        print("[MQTT] paho-mqtt not installed. Run: pip install paho-mqtt")
        return
    try:
        cid = f"falcron_srv_{secrets.token_hex(4)}"
        if hasattr(mqtt_client, "CallbackAPIVersion"):
            client = mqtt_client.Client(mqtt_client.CallbackAPIVersion.VERSION2, client_id=cid)
        else:
            client = mqtt_client.Client(client_id=cid)
        client.on_connect = _on_mqtt_connect
        client.on_disconnect = _on_mqtt_disconnect
        client.on_message = _on_mqtt_message
        client.reconnect_delay_set(min_delay=1, max_delay=10)
        client.connect_async(MQTT_BROKER, MQTT_PORT, keepalive=30)
        client.loop_start()
        _mqtt_instance = client
        print(f"[MQTT] Connecting to {MQTT_BROKER}:{MQTT_PORT} (prefix: {MQTT_PREFIX})...")
    except Exception as e:
        print(f"[MQTT] Could not start MQTT bridge: {e}")


def publish_mqtt_alert(is_alert: bool):
    """Publish outside threat blink flag immediately over MQTT."""
    if not _mqtt_instance:
        return
    try:
        msg = "1" if is_alert else "0"
        _mqtt_instance.publish(f"{MQTT_PREFIX}/control/blink", msg, qos=1, retain=False)
        print(f"[MQTT] Published {MQTT_PREFIX}/control/blink -> {msg}")
    except Exception as e:
        print(f"[MQTT] Error publishing alert: {e}")


def publish_mqtt_light(is_on: bool):
    """Publish interior light ON/OFF immediately over MQTT (retained so ESP32 syncs on boot)."""
    if not _mqtt_instance:
        return
    try:
        msg = "1" if is_on else "0"
        _mqtt_instance.publish(f"{MQTT_PREFIX}/control/light", msg, qos=1, retain=True)
        print(f"[MQTT] Published {MQTT_PREFIX}/control/light -> {msg}")
    except Exception as e:
        print(f"[MQTT] Error publishing light: {e}")


def publish_mqtt_reset():
    """Publish IR people counter reset signal over MQTT."""
    if not _mqtt_instance:
        return
    try:
        _mqtt_instance.publish(f"{MQTT_PREFIX}/control/reset", "1", qos=1, retain=False)
        print(f"[MQTT] Published {MQTT_PREFIX}/control/reset -> 1")
    except Exception as e:
        print(f"[MQTT] Error publishing reset: {e}")

def fetch_firebase_data():
    """Fetch real sensor data from Physical IoT Edge Nodes via Firebase Realtime Database."""
    try:
        response = urlopen(f"{FIREBASE_URL}/.json", timeout=5)
        data = json.loads(response.read().decode("utf-8"))
        return data
    except Exception as e:
        print(f"[FIREBASE] Error fetching data: {e}")
        return None

def update_firebase_alert(is_alert: bool):
    """Write alert signal to Firebase quickly so outside threat hardware LED blinks immediately."""
    try:
        val_bool = bool(is_alert)
        val_int = 1 if val_bool else 0

        # Single fast PUT to /securityAlert.json (ESP32 listens to /securityAlert/blink.json)
        payload = json.dumps({
            "alert": val_bool,
            "attackDetected": val_bool,
            "blink": val_bool,
            "redLed": val_bool,
            "led": val_int
        }).encode('utf-8')
        req = UrlRequest(
            f"{FIREBASE_URL}/securityAlert.json",
            data=payload,
            method="PUT",
            headers={"Content-Type": "application/json"},
        )
        urlopen(req, timeout=4)
        print(f"[FIREBASE] Sent outside threat blink trigger to Firebase: {val_bool}")
    except Exception as e:
        print(f"[FIREBASE] Error sending alert signal: {e}")


def update_firebase_light(is_on: bool):
    """Write manual light state to Firebase so hardware relay/LED turns ON or OFF."""
    try:
        val_bool = bool(is_on)
        req = UrlRequest(
            f"{FIREBASE_URL}/control/light.json",
            data=json.dumps(val_bool).encode("utf-8"),
            method="PUT",
            headers={"Content-Type": "application/json"},
        )
        urlopen(req, timeout=5)
        print(f"[FIREBASE] Updated /control/light -> {val_bool}")
    except Exception as e:
        print(f"[FIREBASE] Error updating light state: {e}")


def reset_firebase_people_count():
    """Reset IR people entered counter in Firebase RTDB."""
    try:
        req = UrlRequest(
            f"{FIREBASE_URL}/sensor/peopleCount.json",
            data=json.dumps(0).encode("utf-8"),
            method="PUT",
            headers={"Content-Type": "application/json"},
        )
        urlopen(req, timeout=5)
        print("[FIREBASE] Reset /sensor/peopleCount -> 0")
    except Exception as e:
        print(f"[FIREBASE] Error resetting peopleCount: {e}")

# ─────────────────────────────────────────────
#  In-Memory State
# ─────────────────────────────────────────────
alerts: List[dict] = []
blocked_ips: set = set()
active_websockets: List[WebSocket] = []
threat_alert_generation: int = 0
last_light_manual_set_at: float = 0.0
esp_local_last_seen_at: float = 0.0
ir_reset_pending: bool = False

# Store Firebase history for charts
firebase_history: List[dict] = []

DEVICES = [
    {
        "id": "dev-ir-02",
        "name": "IR People Counter",
        "type": "ir",
        "location": "Entry Gate - IR Sensor",
        "value": 0,
        "unit": "People",
        "beamTripped": False,
        "status": "normal",
        "history": [{"time": "10:30", "value": 0}],
        "lastSeen": "Connecting...",
        "ip": "Firebase RTDB",
        "firmware": "IR-COUNTER-v2.0",
        "mqttTopic": "firebase/sensor/peopleCount",
        "voltage": 5.0,
        "source": "firebase",
    },
    {
        "id": "dev-light-01",
        "name": "Interior Light",
        "type": "light",
        "location": "Main Room - Button Control",
        "value": 0,
        "unit": "State",
        "status": "normal",
        "history": [{"time": "10:30", "value": 0}],
        "lastSeen": "Ready",
        "ip": "Firebase RTDB",
        "firmware": "RELAY-LED-v1.0",
        "mqttTopic": "firebase/control/light",
        "voltage": 3.3,
        "source": "firebase",
    },
    {
        "id": "dev-temp-01",
        "name": "Temperature Sensor",
        "type": "temperature",
        "location": "Room Environment - DHT11",
        "value": 24.0,
        "unit": "°C",
        "status": "normal",
        "history": [{"time": "10:30", "value": 24.0}],
        "lastSeen": "Connecting...",
        "ip": "Firebase RTDB",
        "firmware": "DHT11-ESP-v2.0",
        "mqttTopic": "firebase/sensor/temperature",
        "voltage": 3.3,
        "source": "firebase",
    },
    {
        "id": "dev-threat-light",
        "name": "Outside Threat Light",
        "type": "threat_light",
        "location": "Exterior Perimeter - Blink LED",
        "value": 0,
        "unit": "Beacon",
        "status": "normal",
        "history": [{"time": "10:30", "value": 0}],
        "lastSeen": "Armed",
        "ip": "Firebase RTDB",
        "firmware": "ALERT-BEACON-v1.0",
        "mqttTopic": "firebase/securityAlert/blink",
        "voltage": 3.3,
        "source": "firebase",
    },
]

# ─────────────────────────────────────────────
#  Firebase Live Poller (background task)
# ─────────────────────────────────────────────
async def firebase_polling_loop():
    """Polls Firebase every 2 seconds and pushes real sensor data to all frontends."""
    print("[FIREBASE] Starting live telemetry ingestion from Physical Hardware Nodes...")
    prev_temp = None
    prev_people = None
    prev_light = None

    while True:
        try:
            # When ESP32 is syncing directly over local LAN HTTP, avoid overwriting with slower Firebase polls
            if time.time() - esp_local_last_seen_at < 6.0:
                await asyncio.sleep(2)
                continue

            loop = asyncio.get_event_loop()
            data = await loop.run_in_executor(None, fetch_firebase_data)

            if data and isinstance(data, dict):
                sensor = data.get("sensor") or {}
                control = data.get("control") or {}
                sec_alert = data.get("securityAlert") or {}

                now = datetime.now()
                time_str = now.strftime("%H:%M")
                full_time = now.strftime("%H:%M:%S")

                temp = sensor.get("temperature")
                people_count = sensor.get("peopleCount", sensor.get("irCount"))
                ir_tripped = bool(sensor.get("irTripped", False))
                sensor_ok = sensor.get("sensorOK", True)
                light_on = control.get("light") if "light" in control else None
                threat_blink = bool(sec_alert.get("alert", False) or sec_alert.get("blink", False))

                for d in DEVICES:
                    if d["id"] == "dev-temp-01" and isinstance(temp, (int, float)):
                        d["value"] = round(float(temp), 1)
                        d["status"] = "normal"
                        d["lastSeen"] = f"Live @ {full_time}"
                        d["history"].append({"time": time_str, "value": d["value"]})
                        if len(d["history"]) > 20:
                            d["history"] = d["history"][-20:]

                    elif d["id"] == "dev-ir-02":
                        if isinstance(people_count, (int, float)):
                            d["value"] = int(people_count)
                            d["history"].append({"time": time_str, "value": d["value"]})
                            if len(d["history"]) > 20:
                                d["history"] = d["history"][-20:]
                        d["beamTripped"] = ir_tripped
                        d["lastSeen"] = f"Live @ {full_time}"

                    elif d["id"] == "dev-light-01" and light_on is not None:
                        if time.time() - last_light_manual_set_at > 3.5:
                            d["value"] = 1 if bool(light_on) else 0
                            d["lastSeen"] = f"Synced @ {full_time}"

                    elif d["id"] == "dev-threat-light":
                        # Only reflect Firebase alert state when securityAlert key exists
                        if sec_alert:
                            d["value"] = 1 if threat_blink else 0
                            d["status"] = "alert" if threat_blink else "normal"
                            d["lastSeen"] = "THREAT BLINKING" if threat_blink else f"Armed @ {full_time}"

                await broadcast({
                    "type": "firebase_update",
                    "firebase": {
                        "temperature": temp,
                        "peopleCount": people_count,
                        "irTripped": ir_tripped,
                        "light": light_on,
                        "threatBlink": threat_blink,
                        "sensorOK": sensor_ok,
                        "timestamp": full_time,
                    },
                    "devices": DEVICES,
                })

                if temp != prev_temp or people_count != prev_people or light_on != prev_light:
                    print(f"[FIREBASE] Live -> Temp: {temp}C | People: {people_count} | Light: {light_on} | Threat: {threat_blink}")
                    prev_temp = temp
                    prev_people = people_count
                    prev_light = light_on

        except Exception as e:
            print(f"[FIREBASE] Poll error: {e}")

        await asyncio.sleep(2)


@app.on_event("startup")
async def startup_event():
    """Initialize Auth DB, MQTT bridge, and Firebase polling when server starts."""
    init_auth_db()
    loop = asyncio.get_running_loop()
    start_mqtt_bridge(loop)
    asyncio.create_task(firebase_polling_loop())
    print("[AUTH] SQLite parameterized auth DB initialized.")
    print("[FIREBASE] Live polling task started.")

# ─────────────────────────────────────────────
#  FALCRON Hardened Authentication & Auth WAF
# ─────────────────────────────────────────────
AUTH_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "falcron_auth.db")
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "").strip()


def supabase_insert_row(table: str, row: dict):
    """Persist a record to Supabase Postgres via REST API when configured."""
    if not SUPABASE_URL or not SUPABASE_SERVICE_ROLE_KEY:
        return
    if "YOUR_PROJECT_REF" in SUPABASE_URL or "YOUR_SUPABASE" in SUPABASE_SERVICE_ROLE_KEY:
        return
    try:
        req = UrlRequest(
            f"{SUPABASE_URL}/rest/v1/{table}",
            data=json.dumps(row).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "apikey": SUPABASE_SERVICE_ROLE_KEY,
                "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
                "Prefer": "return=minimal",
            },
        )
        urlopen(req, timeout=4)
    except Exception as e:
        print(f"[SUPABASE] Sync skipped ({table}): {e}")
AUTH_SECRET_KEY = os.environ.get("FALCRON_SECRET_KEY") or secrets.token_hex(32)
TOKEN_TTL_SECONDS = 1800  # 30 minutes
MAX_FAILED_ATTEMPTS = 3
RATE_WINDOW_SECONDS = 180
LOCKOUT_SECONDS = 120
DUMMY_PBKDF2_SALT = secrets.token_bytes(16)
PBKDF2_ITERATIONS = 200_000

USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.+-]{3,48}(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?$")

AUTH_WAF_PATTERNS = [
    (r"(\bOR\b|\bAND\b)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?", "SQL Injection: tautology bypass attempt"),
    (r"(['\"`]\s*(OR|AND)\s+['\"`0-9])", "SQL Injection: quote-based boolean injection"),
    (r"(UNION\s+(ALL\s+)?SELECT|DROP\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)", "SQL Injection: DDL/DML payload"),
    (r"(--|#|/\*|\*/|;\s*SELECT|;\s*DROP|WAITFOR\s+DELAY|BENCHMARK\s*\(|SLEEP\s*\()", "SQL Injection: comment/time-based probe"),
    (r"(\$ne|\$gt|\$gte|\$lt|\$lte|\$where|\$regex|\$exists)", "NoSQL / JSON operator injection attempt"),
    (r"(<\s*script|javascript:|onerror\s*=|onload\s*=|alert\s*\()", "XSS injection attempt in login field"),
    (r"(\.\./|\.\.\\|/etc/passwd|;\s*(cat|ls|rm|whoami|curl|wget|bash|sh)\b)", "Command / path traversal injection attempt"),
]

# In-memory security state for sliding-window rate limiting & token revocation
ip_failed_timestamps: dict = defaultdict(list)
ip_locked_until: dict = {}
revoked_token_jtis: set = set()
auth_security_metrics = {
    "sqli_blocked": 0,
    "bypass_blocked": 0,
    "bruteforce_blocked": 0,
    "xss_blocked": 0,
    "successful_logins": 0,
}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password_pbkdf2(password: str, salt: Optional[bytes] = None) -> tuple:
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return dk.hex(), salt.hex()


def verify_password_pbkdf2(password: str, stored_hash_hex: str, salt_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    computed_hex, _ = hash_password_pbkdf2(password, salt)
    return hmac.compare_digest(computed_hex, stored_hash_hex)


def create_signed_token(username: str, role: str) -> tuple:
    now = int(time.time())
    jti = str(uuid.uuid4())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "role": role,
        "iss": "falcron-gateway",
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
        "jti": jti,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, payload


def verify_signed_token(token: str) -> Optional[dict]:
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(AUTH_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("iss") != "falcron-gateway":
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if payload.get("jti") in revoked_token_jtis:
            return None
        return payload
    except Exception:
        return None


def _get_db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(AUTH_DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_auth_db():
    """Create parameterized SQLite tables and seed default hardened accounts if empty."""
    conn = _get_db_conn()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL DEFAULT 'operator',
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                event_type TEXT NOT NULL,
                reason TEXT NOT NULL
            )
            """
        )
        cur.execute("SELECT COUNT(*) FROM users")
        count = cur.fetchone()[0]
        if count == 0:
            now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            seed_accounts = []
            admin_user = os.environ.get("FALCRON_ADMIN_USERNAME", "").strip()
            admin_pw = os.environ.get("FALCRON_ADMIN_PASSWORD", "").strip()
            op_user = os.environ.get("FALCRON_OPERATOR_USERNAME", "").strip()
            op_pw = os.environ.get("FALCRON_OPERATOR_PASSWORD", "").strip()

            if admin_user and admin_pw:
                seed_accounts.append((admin_user, "admin", admin_pw))
            if op_user and op_pw:
                seed_accounts.append((op_user, "operator", op_pw))

            for uname, role, pw in seed_accounts:
                pw_hash, salt_hex = hash_password_pbkdf2(pw)
                cur.execute(
                    "INSERT INTO users (username, role, password_hash, salt, failed_attempts, locked_until, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)",
                    (uname, role, pw_hash, salt_hex, now_iso),
                )
        conn.commit()
    finally:
        conn.close()


def log_auth_event(username: str, source_ip: str, event_type: str, reason: str):
    """Record authentication & attack events using strictly parameterized SQL."""
    init_auth_db()
    conn = _get_db_conn()
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        conn.execute(
            "INSERT INTO auth_audit_log (timestamp, username, source_ip, event_type, reason) VALUES (?, ?, ?, ?, ?)",
            (now_str, username[:64], source_ip[:64], event_type, reason[:256]),
        )
        conn.commit()
    finally:
        conn.close()
    supabase_insert_row(
        "auth_audit_log",
        {
            "timestamp": now_str,
            "username": username[:64],
            "source_ip": source_ip[:64],
            "event_type": event_type,
            "reason": reason[:256],
        },
    )


PASSWORD_WAF_PATTERNS = [
    (r"(\bOR\b|\bAND\b)\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?", "SQL Injection: tautology bypass attempt"),
    (r"(['\"`]\s*(OR|AND)\s+['\"`0-9])", "SQL Injection: quote-based boolean injection"),
    (r"(UNION\s+(ALL\s+)?SELECT|DROP\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)", "SQL Injection: DDL/DML payload"),
    (r"(;\s*SELECT|;\s*DROP|WAITFOR\s+DELAY|BENCHMARK\s*\(|SLEEP\s*\()", "SQL Injection: time-based/stacked query probe"),
    (r"(\$ne|\$gt|\$gte|\$lt|\$lte|\$where|\$regex|\$exists)", "NoSQL / JSON operator injection attempt"),
    (r"(<\s*script|javascript:|onerror\s*=|onload\s*=|alert\s*\()", "XSS injection attempt in login field"),
    (r"(\.\./|\.\.\\|/etc/passwd|;\s*(cat|ls|rm|whoami|curl|wget|bash|sh)\b)", "Command / path traversal injection attempt"),
]


def detect_auth_attack(username: str, password: str) -> Optional[tuple]:
    """Scan login fields for SQLi, XSS, NoSQL, or syntax-bypass payloads without blocking valid password symbols like #."""
    for pattern, reason in AUTH_WAF_PATTERNS:
        if re.search(pattern, username, re.IGNORECASE):
            if "XSS" in reason:
                return ("xss_blocked", reason)
            if "NoSQL" in reason:
                return ("bypass_blocked", reason)
            return ("sqli_blocked", reason)
    for pattern, reason in PASSWORD_WAF_PATTERNS:
        if re.search(pattern, password, re.IGNORECASE):
            if "XSS" in reason:
                return ("xss_blocked", reason)
            if "NoSQL" in reason:
                return ("bypass_blocked", reason)
            return ("sqli_blocked", reason)
    if not USERNAME_REGEX.match(username):
        return ("bypass_blocked", "Username failed strict alphanumeric allowlist (potential syntax/bypass probe)")
    return None


async def emit_auth_threat_alert(source_ip: str, reason: str, snippet: str, severity: str = "critical"):
    """Push blocked auth attack into FALCRON Live Monitor & WebSocket alerts."""
    now = datetime.now()
    time_str = now.strftime("%H:%M:%S")
    payload_hash = sha256_hash(snippet + time_str)
    alert = {
        "id": f"auth-alert-{int(time.time() * 1000)}",
        "timestamp": time_str,
        "deviceId": "falcron-auth-gateway",
        "deviceName": "FALCRON Auth Gateway",
        "verdict": "Malicious",
        "severity": severity,
        "reason": reason,
        "payloadSnippet": snippet[:120],
        "hash": payload_hash,
        "anomalyScore": 0.99 if severity == "critical" else 0.89,
        "entropy": calculate_shannon_entropy(snippet),
        "sourceIp": source_ip,
    }
    alerts.insert(0, alert)
    supabase_insert_row(
        "threat_alerts",
        {
            "id": alert["id"],
            "timestamp": alert["timestamp"],
            "device_id": alert["deviceId"],
            "device_name": alert["deviceName"],
            "verdict": alert["verdict"],
            "severity": alert["severity"],
            "reason": alert["reason"],
            "payload_snippet": alert["payloadSnippet"],
            "hash": alert["hash"],
            "anomaly_score": alert["anomalyScore"],
            "source_ip": source_ip,
        },
    )
    await broadcast({
        "type": "new_alert",
        "alert": alert,
        "blocked": True,
    })


def _extract_token(request: FastApiRequest, authorization: Optional[str]) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    cookie_token = request.cookies.get("falcron_session")
    if cookie_token:
        return cookie_token.strip()
    return None


async def get_current_user(
    request: FastApiRequest,
    authorization: Optional[str] = Header(default=None),
) -> dict:
    token = _extract_token(request, authorization)
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    payload = verify_signed_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired session token.")
    return payload


async def require_admin(user: dict = Depends(get_current_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator privileges required.")
    return user

# ─────────────────────────────────────────────
#  FALCRON AI Detection Engine
# ─────────────────────────────────────────────
MALICIOUS_PATTERNS = [
    # Shellcode / buffer overflow
    (r"\\x[0-9a-fA-F]{2}", "Shellcode hex escape sequence detected"),
    (r"\x90+",              "NOP sled (shellcode buffer overflow pattern)"),
    (r"(OVERWRITE|OVERRIDE|EXPLOIT|INJECT|SHELLCODE)", "Dangerous command keyword detected"),
    # SQL Injection
    (r"(\bOR\b|\bAND\b).{0,10}=.{0,10}--",  "SQL injection pattern: tautology attack"),
    (r"(UNION\s+SELECT|DROP\s+TABLE|INSERT\s+INTO)", "SQL injection: DDL/DML command injection"),
    (r"';\s*--",            "SQL injection: comment terminator pattern"),
    # XSS
    (r"<script[\s>]",       "XSS: script tag injection"),
    (r"javascript:",        "XSS: javascript URI scheme"),
    (r"onerror\s*=",        "XSS: onerror event handler injection"),
    (r"alert\s*\(",         "XSS: alert() call injection"),
    # Path traversal
    (r"\.\./\.\./",         "Path traversal attack detected"),
    (r"/etc/passwd",        "Sensitive file access attempt: /etc/passwd"),
    # Command injection
    (r";\s*(rm|del|format|shutdown|reboot|wget|curl|bash|sh)\b", "Command injection: OS command detected"),
    (r"\|\s*(bash|sh|cmd|powershell)", "Command injection: pipe to shell"),
    # IoT-specific
    (r"SIG_MASK\s*=\s*0xFF",       "IoT sensor override: signal mask tampering"),
    (r"VOLTAGE_PULSE\s*=\s*HIGH",  "IoT attack: voltage pulse injection"),
    (r"delta_rate.*C/s",           "Thermal spike: impossible temperature gradient"),
    (r"0xDEADBEEF",                "Invalid CRC magic bytes: 0xDEADBEEF"),
    (r"EEPROM",                    "Unauthorized EEPROM memory access attempt"),
]

def sha256_hash(data: str) -> str:
    return "0x" + hashlib.sha256(data.encode()).hexdigest()

def calculate_shannon_entropy(data: str) -> float:
    """
    Calculates Shannon Entropy H(X) = -sum(P(x) * log2(P(x))).
    Measures information randomness and payload density:
    - Normal IoT JSON telemetry: 2.5 - 4.5 bits/symbol
    - Encrypted / polymorphic shellcode & packed malware: > 5.5 bits/symbol
    - Repetitive NOP sleds (\\x90\\x90\\x90): < 1.5 bits/symbol
    """
    if not data:
        return 0.0
    freqs = Counter(data)
    total_len = len(data)
    entropy = -sum((count / total_len) * math.log2(count / total_len) for count in freqs.values())
    return round(entropy, 3)

def inspect_payload(payload: str, source_ip: str) -> dict:
    """
    Run the FALCRON AI detection engine against a payload string.
    Combines Heuristic Pattern DPI with Statistical Shannon Entropy.
    Returns a verdict dict with malicious=True/False, reason, and entropy.
    """
    # Calculate statistical entropy
    entropy = calculate_shannon_entropy(payload)

    # Check if IP is already blocked
    if source_ip in blocked_ips:
        return {
            "malicious": True,
            "reason": f"Source IP {source_ip} is on the FALCRON block list",
            "score": 1.0,
            "entropy": entropy,
            "blocked": True,
        }

    # Statistical Entropy Anomaly: Detect polymorphic/encrypted shellcode
    if entropy > 5.8 and len(payload) > 80:
        return {
            "malicious": True,
            "reason": f"Statistical Entropy Anomaly (H={entropy:.2f} bits/symbol): High randomness indicates encrypted/polymorphic shellcode",
            "score": round(min(0.99, 0.75 + (entropy / 20.0)), 2),
            "entropy": entropy,
            "blocked": False,
        }

    # Pattern matching (DPI)
    for pattern, reason in MALICIOUS_PATTERNS:
        if re.search(pattern, payload, re.IGNORECASE):
            return {
                "malicious": True,
                "reason": reason,
                "score": round(random.uniform(0.88, 0.99), 2),
                "entropy": entropy,
                "blocked": False,
            }

    # Size anomaly
    if len(payload) > 2048:
        return {
            "malicious": True,
            "reason": f"Payload size anomaly: {len(payload)} bytes exceeds 2KB IoT frame limit",
            "score": 0.82,
            "entropy": entropy,
            "blocked": False,
        }

    # Clean
    return {
        "malicious": False,
        "reason": f"Payload passed all FALCRON heuristic checks. Verified safe (Entropy: {entropy:.2f}).",
        "score": round(random.uniform(0.01, 0.06), 2),
        "entropy": entropy,
        "blocked": False,
    }

# ─────────────────────────────────────────────
#  WebSocket Manager
# ─────────────────────────────────────────────
async def broadcast(event: dict):
    """Send a JSON event to all connected frontends via WebSocket."""
    dead = []
    for ws in active_websockets:
        try:
            await ws.send_text(json.dumps(event))
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in active_websockets:
            active_websockets.remove(ws)

# ─────────────────────────────────────────────
#  Auth Routes (Hardened Login & Security Audit)
# ─────────────────────────────────────────────

def _record_ip_failure(source_ip: str) -> Optional[int]:
    """Track per-IP failed attempts in sliding window; return lockout seconds if exceeded."""
    now = time.time()
    recent = [ts for ts in ip_failed_timestamps[source_ip] if now - ts <= RATE_WINDOW_SECONDS]
    recent.append(now)
    ip_failed_timestamps[source_ip] = recent
    if len(recent) >= MAX_FAILED_ATTEMPTS:
        ip_locked_until[source_ip] = now + LOCKOUT_SECONDS
        ip_failed_timestamps[source_ip] = []
        auth_security_metrics["bruteforce_blocked"] += 1
        return LOCKOUT_SECONDS
    return None


@app.post("/api/auth/login")
async def login(request: FastApiRequest):
    init_auth_db()
    source_ip = request.client.host if request.client else "unknown"
    now = time.time()

    # 1. Check IP-level brute-force lockout
    locked_until = ip_locked_until.get(source_ip, 0)
    if locked_until > now:
        retry_after = int(math.ceil(locked_until - now))
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={
                "detail": f"Too many failed attempts. IP temporarily locked for {retry_after}s.",
                "code": "RATE_LIMITED",
                "retryAfter": retry_after,
            },
        )

    # 2. Strict JSON schema & type validation (blocks NoSQL/type-juggling/mass assignment)
    try:
        raw = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "Malformed JSON payload."})

    if not isinstance(raw, dict) or set(raw.keys()) != {"username", "password"}:
        auth_security_metrics["bypass_blocked"] += 1
        log_auth_event("<invalid-schema>", source_ip, "BYPASS_BLOCKED", "Unexpected JSON fields or structure")
        await emit_auth_threat_alert(source_ip, "Auth bypass probe: unexpected JSON keys", str(raw)[:100])
        return JSONResponse(
            status_code=403,
            content={"detail": "Security policy violation: invalid login schema.", "code": "SCHEMA_VIOLATION"},
        )

    username_raw = raw.get("username")
    password_raw = raw.get("password")

    if not isinstance(username_raw, str) or not isinstance(password_raw, str):
        auth_security_metrics["bypass_blocked"] += 1
        log_auth_event("<type-juggling>", source_ip, "BYPASS_BLOCKED", "Non-string credentials (NoSQL/type-juggling probe)")
        await emit_auth_threat_alert(source_ip, "NoSQL / type-juggling login bypass attempt", str(raw)[:100])
        return JSONResponse(
            status_code=403,
            content={"detail": "Security policy violation: invalid credential types.", "code": "TYPE_JUGGLING_BLOCKED"},
        )

    username = username_raw.strip()
    password = password_raw

    if not username or not password:
        return JSONResponse(status_code=400, content={"detail": "Username and password are required."})

    if len(username) > 64 or len(password) > 128:
        auth_security_metrics["bypass_blocked"] += 1
        log_auth_event(username[:32], source_ip, "BYPASS_BLOCKED", "Oversized credential buffer rejected")
        return JSONResponse(status_code=400, content={"detail": "Credential length exceeds allowed bounds."})

    # 3. Pre-query WAF check for SQLi / XSS / Login Bypass payloads
    waf_hit = detect_auth_attack(username, password)
    if waf_hit:
        metric_key, reason = waf_hit
        auth_security_metrics[metric_key] += 1
        log_auth_event(username, source_ip, "WAF_BLOCKED", reason)
        await emit_auth_threat_alert(source_ip, f"Login WAF Blocked: {reason}", f"user={username}")
        lock_sec = _record_ip_failure(source_ip)
        if lock_sec:
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(lock_sec)},
                content={
                    "detail": f"Malicious input blocked and IP locked for {lock_sec}s.",
                    "code": "WAF_AND_RATE_LOCKED",
                    "retryAfter": lock_sec,
                },
            )
        return JSONResponse(
            status_code=403,
            content={
                "detail": f"Security policy violation: {reason}.",
                "code": "WAF_BLOCKED",
            },
        )

    # 4. Parameterized SQL lookup (immune to SQL injection)
    conn = _get_db_conn()
    try:
        row = conn.execute(
            "SELECT id, username, role, password_hash, salt, failed_attempts, locked_until FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if row is None:
            # Constant-time dummy PBKDF2 work to defeat timing-based username enumeration
            hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), DUMMY_PBKDF2_SALT, PBKDF2_ITERATIONS)
            lock_sec = _record_ip_failure(source_ip)
            log_auth_event(username, source_ip, "LOGIN_FAILED", "Unknown username (generic 401 returned)")
            if lock_sec:
                await emit_auth_threat_alert(source_ip, "Brute-force login threshold exceeded (IP locked)", f"user={username}", "high")
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(lock_sec)},
                    content={"detail": f"Too many failed attempts. Locked for {lock_sec}s.", "code": "RATE_LIMITED", "retryAfter": lock_sec},
                )
            return JSONResponse(status_code=401, content={"detail": "Invalid username or password.", "code": "INVALID_CREDENTIALS"})

        # Check account-level lockout
        if row["locked_until"] > now:
            retry_after = int(math.ceil(row["locked_until"] - now))
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(retry_after)},
                content={"detail": f"Account temporarily locked. Try again in {retry_after}s.", "code": "ACCOUNT_LOCKED", "retryAfter": retry_after},
            )

        # 5. Constant-time PBKDF2-HMAC-SHA256 verification
        if not verify_password_pbkdf2(password, row["password_hash"], row["salt"]):
            new_fails = int(row["failed_attempts"]) + 1
            new_lock = now + LOCKOUT_SECONDS if new_fails >= MAX_FAILED_ATTEMPTS else 0
            conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                (new_fails, new_lock, row["id"]),
            )
            conn.commit()
            ip_lock_sec = _record_ip_failure(source_ip)
            log_auth_event(username, source_ip, "LOGIN_FAILED", f"Incorrect password (attempt {new_fails}/{MAX_FAILED_ATTEMPTS})")

            if new_lock > 0 or ip_lock_sec:
                auth_security_metrics["bruteforce_blocked"] += 1
                await emit_auth_threat_alert(source_ip, f"Brute-force lockout triggered on account '{username}'", f"attempts={new_fails}", "high")
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(LOCKOUT_SECONDS)},
                    content={
                        "detail": f"Account temporarily locked due to repeated failed logins ({LOCKOUT_SECONDS}s).",
                        "code": "ACCOUNT_LOCKED",
                        "retryAfter": LOCKOUT_SECONDS,
                    },
                )
            return JSONResponse(
                status_code=401,
                content={
                    "detail": "Invalid username or password.",
                    "code": "INVALID_CREDENTIALS",
                    "remainingAttempts": max(0, MAX_FAILED_ATTEMPTS - new_fails),
                },
            )

        # 5b. Check revoked status
        if row["role"] == "revoked":
            log_auth_event(username, source_ip, "REVOKED_LOGIN", "Login denied: account revoked")
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Account access has been revoked by an administrator.",
                    "code": "ACCOUNT_REVOKED",
                },
            )

        # 6. Success: Reset counters, issue signed token & HttpOnly SameSite=Strict cookie
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
            (row["id"],),
        )
        conn.commit()
        ip_failed_timestamps.pop(source_ip, None)
        ip_locked_until.pop(source_ip, None)
        auth_security_metrics["successful_logins"] += 1
        log_auth_event(username, source_ip, "LOGIN_SUCCESS", f"Authenticated role={row['role']}")

        token, claims = create_signed_token(row["username"], row["role"])
        response = JSONResponse(
            status_code=200,
            content={
                "status": "AUTHENTICATED",
                "user": {"username": row["username"], "role": row["role"]},
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECONDS,
                "expires_at": claims["exp"],
                "security": auth_security_metrics,
            },
        )
        response.set_cookie(
            key="falcron_session",
            value=token,
            max_age=TOKEN_TTL_SECONDS,
            httponly=True,
            samesite="strict",
            secure=(request.url.scheme == "https"),
            path="/",
        )
        return response
    finally:
        conn.close()


def _validate_strong_password(password: str) -> Optional[str]:
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return "Password must include at least one special character."
    return None


@app.post("/api/auth/register")
async def register(request: FastApiRequest):
    """Hardened operator registration: WAF + strong password + forced 'operator' role (no admin self-escalation)."""
    init_auth_db()
    source_ip = request.client.host if request.client else "unknown"
    now = time.time()

    locked_until = ip_locked_until.get(source_ip, 0)
    if locked_until > now:
        retry_after = int(math.ceil(locked_until - now))
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={"detail": f"Too many attempts. Try again in {retry_after}s.", "code": "RATE_LIMITED", "retryAfter": retry_after},
        )

    try:
        raw = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "Malformed JSON payload."})

    if not isinstance(raw, dict) or set(raw.keys()) != {"username", "password"}:
        auth_security_metrics["bypass_blocked"] += 1
        log_auth_event("<invalid-register>", source_ip, "BYPASS_BLOCKED", "Unexpected JSON fields on register (mass-assignment probe)")
        await emit_auth_threat_alert(source_ip, "Register mass-assignment / schema probe blocked", str(raw)[:100])
        return JSONResponse(
            status_code=403,
            content={"detail": "Security policy violation: invalid registration schema.", "code": "SCHEMA_VIOLATION"},
        )

    username_raw = raw.get("username")
    password_raw = raw.get("password")
    if not isinstance(username_raw, str) or not isinstance(password_raw, str):
        auth_security_metrics["bypass_blocked"] += 1
        return JSONResponse(
            status_code=403,
            content={"detail": "Security policy violation: invalid credential types.", "code": "TYPE_JUGGLING_BLOCKED"},
        )

    username = username_raw.strip().lower()
    password = password_raw
    if not username or not password:
        return JSONResponse(status_code=400, content={"detail": "Email/ID and password are required."})
    if len(username) > 64 or len(password) > 128:
        return JSONResponse(status_code=400, content={"detail": "Credential length exceeds allowed bounds."})

    waf_hit = detect_auth_attack(username, password)
    if waf_hit:
        metric_key, reason = waf_hit
        auth_security_metrics[metric_key] += 1
        log_auth_event(username, source_ip, "WAF_BLOCKED", f"Register WAF: {reason}")
        await emit_auth_threat_alert(source_ip, f"Register WAF Blocked: {reason}", f"user={username}")
        lock_sec = _record_ip_failure(source_ip)
        if lock_sec:
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(lock_sec)},
                content={
                    "detail": f"Malicious input blocked and IP locked for {lock_sec}s.",
                    "code": "WAF_AND_RATE_LOCKED",
                    "retryAfter": lock_sec,
                },
            )
        return JSONResponse(
            status_code=403,
            content={"detail": f"Security policy violation: {reason}.", "code": "WAF_BLOCKED"},
        )

    pw_err = _validate_strong_password(password)
    if pw_err:
        return JSONResponse(status_code=400, content={"detail": pw_err, "code": "WEAK_PASSWORD"})

    conn = _get_db_conn()
    try:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            return JSONResponse(status_code=409, content={"detail": "An account with this identifier already exists.", "code": "USER_EXISTS"})

        pw_hash, salt_hex = hash_password_pbkdf2(password)
        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        # Always force least-privilege 'operator' role — never allow self-escalation to 'admin'
        conn.execute(
            "INSERT INTO users (username, role, password_hash, salt, failed_attempts, locked_until, created_at) VALUES (?, 'operator', ?, ?, 0, 0, ?)",
            (username, pw_hash, salt_hex, now_iso),
        )
        conn.commit()
        log_auth_event(username, source_ip, "REGISTER_SUCCESS", "New operator registered with role=operator")
        return JSONResponse(
            status_code=201,
            content={
                "status": "REGISTERED",
                "message": "Account created! You can now sign in.",
                "username": username,
                "role": "operator",
            },
        )
    finally:
        conn.close()


@app.get("/api/admin/users")
async def list_registered_users(admin_user: dict = Depends(require_admin)):
    init_auth_db()
    conn = _get_db_conn()
    try:
        rows = conn.execute(
            "SELECT id, username, role, failed_attempts, created_at FROM users ORDER BY id DESC"
        ).fetchall()
        return {"users": [dict(r) for r in rows]}
    finally:
        conn.close()


@app.post("/api/admin/users/{user_id}/role")
async def update_user_role(
    user_id: int,
    request: FastApiRequest,
    admin_user: dict = Depends(require_admin),
):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload.")
    new_role = body.get("role") if isinstance(body, dict) else None
    if new_role not in ("admin", "operator", "pending", "revoked"):
        raise HTTPException(status_code=400, detail="Role must be admin, operator, pending, or revoked.")

    init_auth_db()
    conn = _get_db_conn()
    try:
        row = conn.execute("SELECT username, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found.")
        if row["username"] == admin_user.get("sub") and new_role != "admin":
            raise HTTPException(status_code=400, detail="Cannot demote your own active admin session.")
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, user_id))
        conn.commit()
        source_ip = request.client.host if request.client else "unknown"
        log_auth_event(row["username"], source_ip, "ROLE_UPDATED", f"{admin_user.get('sub')} changed role {row['role']} -> {new_role}")
        return {"status": "UPDATED", "id": user_id, "username": row["username"], "role": new_role}
    finally:
        conn.close()


@app.post("/api/auth/logout")
async def logout(
    request: FastApiRequest,
    authorization: Optional[str] = Header(default=None),
):
    token = _extract_token(request, authorization)
    if token:
        payload = verify_signed_token(token)
        if payload and payload.get("jti"):
            revoked_token_jtis.add(payload["jti"])
            source_ip = request.client.host if request.client else "unknown"
            log_auth_event(payload.get("sub", "unknown"), source_ip, "LOGOUT", "Session token revoked")
    response = JSONResponse(status_code=200, content={"status": "LOGGED_OUT"})
    response.delete_cookie("falcron_session", path="/")
    return response


@app.get("/api/auth/me")
async def auth_me(user: dict = Depends(get_current_user)):
    return {
        "authenticated": True,
        "user": {"username": user["sub"], "role": user["role"]},
        "expires_at": user["exp"],
        "security": auth_security_metrics,
    }


@app.get("/api/auth/security-events")
async def get_auth_security_events(user: dict = Depends(get_current_user)):
    init_auth_db()
    conn = _get_db_conn()
    try:
        rows = conn.execute(
            "SELECT id, timestamp, username, source_ip, event_type, reason FROM auth_audit_log ORDER BY id DESC LIMIT 20"
        ).fetchall()
        return {
            "events": [dict(r) for r in rows],
            "metrics": auth_security_metrics,
        }
    finally:
        conn.close()


# ─────────────────────────────────────────────
#  Routes
# ─────────────────────────────────────────────

@app.get("/api/devices")
async def get_devices():
    return DEVICES

@app.get("/api/alerts")
async def get_alerts():
    return alerts[:50]

@app.get("/api/blocked-ips")
async def get_blocked_ips():
    return {"blocked": list(blocked_ips)}

@app.post("/api/unblock/{ip}")
async def unblock_ip(ip: str, user: dict = Depends(require_admin)):
    blocked_ips.discard(ip)
    return {"status": "unblocked", "ip": ip, "by": user["sub"]}

@app.get("/api/firebase")
async def get_firebase():
    """Direct endpoint to see current Firebase data."""
    data = fetch_firebase_data()
    return {
        "source": FIREBASE_URL,
        "live_data": data,
        "last_check": datetime.now().strftime("%H:%M:%S"),
    }


@app.post("/api/light")
async def set_light_state(request: FastApiRequest):
    """Toggle or set the interior light ON/OFF and sync to Firebase RTDB."""
    global last_light_manual_set_at
    try:
        body = await request.json()
    except Exception:
        body = {}

    light_dev = next((d for d in DEVICES if d["id"] == "dev-light-01"), None)
    current_on = bool(light_dev and light_dev.get("value") == 1)
    if isinstance(body, dict) and "on" in body:
        next_on = bool(body["on"])
    else:
        next_on = not current_on

    last_light_manual_set_at = time.time()
    now_str = datetime.now().strftime("%H:%M:%S")
    time_short = now_str[:5]
    if light_dev:
        light_dev["value"] = 1 if next_on else 0
        light_dev["lastSeen"] = f"Manual @ {now_str}"
        light_dev["history"].append({"time": time_short, "value": light_dev["value"]})
        if len(light_dev["history"]) > 20:
            light_dev["history"] = light_dev["history"][-20:]

    await broadcast({"type": "devices_update", "devices": DEVICES})
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, publish_mqtt_light, next_on)
    await loop.run_in_executor(None, update_firebase_light, next_on)

    return {"status": "OK", "on": next_on, "value": 1 if next_on else 0}


@app.post("/api/ir/reset")
async def reset_ir_people_count():
    """Reset IR people entered counter to 0 and sync to ESP32 (MQTT) + Firebase RTDB."""
    global ir_reset_pending
    ir_reset_pending = True
    now_str = datetime.now().strftime("%H:%M:%S")
    for d in DEVICES:
        if d["id"] == "dev-ir-02":
            d["value"] = 0
            d["beamTripped"] = False
            d["lastSeen"] = f"Reset @ {now_str}"
            d["history"].append({"time": now_str[:5], "value": 0})
            if len(d["history"]) > 20:
                d["history"] = d["history"][-20:]

    await broadcast({"type": "devices_update", "devices": DEVICES})
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, publish_mqtt_reset)
    await loop.run_in_executor(None, reset_firebase_people_count)
    return {"status": "OK", "peopleCount": 0}


@app.post("/api/esp/sync")
async def esp_local_sync(request: FastApiRequest):
    """
    Ultra-fast local Wi-Fi endpoint for ESP32 (plain HTTP, zero TLS delay).
    Accepts {peopleCount, irTripped, temperature, sensorOK} and returns {light, blink, resetCount}.
    """
    global esp_local_last_seen_at, ir_reset_pending
    esp_local_last_seen_at = time.time()

    try:
        body = await request.json()
    except Exception:
        body = {}

    now = datetime.now()
    time_str = now.strftime("%H:%M")
    full_time = now.strftime("%H:%M:%S")

    changed = False
    if isinstance(body, dict):
        if "temperature" in body and isinstance(body["temperature"], (int, float)):
            temp_val = round(float(body["temperature"]), 1)
            sensor_ok = bool(body.get("sensorOK", True))
            for d in DEVICES:
                if d["id"] == "dev-temp-01":
                    if d["value"] != temp_val:
                        changed = True
                        d["history"].append({"time": time_str, "value": temp_val})
                        if len(d["history"]) > 20:
                            d["history"] = d["history"][-20:]
                    d["value"] = temp_val
                    d["status"] = "normal"
                    d["lastSeen"] = f"ESP @ {full_time}"

        if not ir_reset_pending:
            raw_count = body.get("peopleCount")
            ir_tripped = body.get("irTripped")
            for d in DEVICES:
                if d["id"] == "dev-ir-02":
                    if isinstance(raw_count, (int, float)) and d["value"] != int(raw_count):
                        d["value"] = int(raw_count)
                        d["history"].append({"time": time_str, "value": d["value"]})
                        if len(d["history"]) > 20:
                            d["history"] = d["history"][-20:]
                        changed = True
                    if isinstance(ir_tripped, bool) and d.get("beamTripped") != ir_tripped:
                        d["beamTripped"] = ir_tripped
                        changed = True
                    d["lastSeen"] = f"ESP @ {full_time}"

    if changed:
        await broadcast({"type": "devices_update", "devices": DEVICES})

    light_dev = next((d for d in DEVICES if d["id"] == "dev-light-01"), None)
    threat_dev = next((d for d in DEVICES if d["id"] == "dev-threat-light"), None)

    should_reset = ir_reset_pending
    if should_reset:
        ir_reset_pending = False

    return {
        "light": bool(light_dev and light_dev.get("value") == 1),
        "blink": bool(threat_dev and (threat_dev.get("status") == "alert" or threat_dev.get("value") == 1)),
        "resetCount": should_reset,
    }


@app.post("/api/threat-light/clear")
async def clear_threat_light():
    """Manually clear the blinking outside threat light."""
    global threat_alert_generation
    threat_alert_generation += 1
    now_str = datetime.now().strftime("%H:%M:%S")
    for d in DEVICES:
        if d["id"] == "dev-threat-light":
            d["status"] = "normal"
            d["value"] = 0
            d["lastSeen"] = f"Cleared @ {now_str}"
        elif d["status"] == "alert":
            d["status"] = "normal"

    await broadcast({"type": "devices_update", "devices": DEVICES})
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, update_firebase_alert, False)
    await loop.run_in_executor(None, publish_mqtt_alert, False)
    return {"status": "OK", "alert": False}


@app.post("/attack")
async def receive_attack(request: FastApiRequest):
    """
    Main ingestion endpoint - Receives payload streams for deep packet inspection.
    FALCRON inspects it, logs the result, and broadcasts to frontend.
    """
    global threat_alert_generation
    source_ip = request.client.host if request.client else "unknown"
    now = datetime.now()
    time_str = now.strftime("%H:%M:%S")

    # Parse body
    try:
        body = await request.body()
        payload_str = body.decode("utf-8", errors="replace")
    except Exception:
        payload_str = "<unreadable payload>"

    requested_device_id = None
    force_malicious = False
    custom_reason = None
    try:
        parsed_json = json.loads(payload_str)
        if isinstance(parsed_json, dict):
            requested_device_id = parsed_json.get("target_device")
            force_malicious = bool(parsed_json.get("force_malicious", False))
            custom_reason = parsed_json.get("custom_reason")
            if "payload" in parsed_json and isinstance(parsed_json["payload"], str):
                inspect_target = parsed_json["payload"]
            else:
                inspect_target = payload_str
        else:
            inspect_target = payload_str
    except Exception:
        inspect_target = payload_str

    # Run detection
    result = inspect_payload(inspect_target, source_ip)
    if force_malicious and not result["malicious"]:
        result = {
            "malicious": True,
            "reason": custom_reason or "Simulated malicious attack payload detected",
            "score": 0.97,
            "entropy": result.get("entropy", 0.0),
            "blocked": False,
        }

    # Generate hash
    payload_hash = sha256_hash(payload_str + time_str)

    # Pick target device (match requested_device_id if provided)
    target_device = next((d for d in DEVICES if d["id"] == requested_device_id), None)
    if not target_device:
        target_device = random.choice(DEVICES)

    # Build alert record
    alert = {
        "id": f"alert-{int(time.time() * 1000)}",
        "timestamp": time_str,
        "deviceId": target_device["id"],
        "deviceName": target_device["name"],
        "verdict": "Malicious" if result["malicious"] else "Clean",
        "severity": "critical" if result["score"] > 0.9 else ("high" if result["score"] > 0.7 else "low"),
        "reason": result["reason"],
        "payloadSnippet": inspect_target[:120],
        "hash": payload_hash,
        "anomalyScore": result["score"],
        "entropy": result.get("entropy", 0.0),
        "sourceIp": source_ip,
    }

    alerts.insert(0, alert)
    supabase_insert_row(
        "threat_alerts",
        {
            "id": alert["id"],
            "timestamp": alert["timestamp"],
            "device_id": alert["deviceId"],
            "device_name": alert["deviceName"],
            "verdict": alert["verdict"],
            "severity": alert["severity"],
            "reason": alert["reason"],
            "payload_snippet": alert["payloadSnippet"],
            "hash": alert["hash"],
            "anomaly_score": alert["anomalyScore"],
            "source_ip": source_ip,
        },
    )

    # Block external attacker IP if malicious (do not lock out localhost simulator)
    if result["malicious"] and not result.get("blocked") and source_ip not in ("127.0.0.1", "::1", "localhost"):
        blocked_ips.add(source_ip)
        print(f"[BLOCKED] IP: {source_ip}")

    # Broadcast to all connected frontends
    await broadcast({
        "type": "new_alert",
        "alert": alert,
        "blocked": result["malicious"],
    })

    # Update device status & blink outside threat light if malicious
    if result["malicious"]:
        threat_alert_generation += 1
        current_gen = threat_alert_generation

        for d in DEVICES:
            if d["id"] == target_device["id"] or d["id"] == "dev-threat-light":
                d["status"] = "alert"
            if d["id"] == "dev-threat-light":
                d["value"] = 1
                d["lastSeen"] = f"THREAT @ {time_str}"
                d["history"].append({"time": time_str[:5], "value": 1})
                if len(d["history"]) > 20:
                    d["history"] = d["history"][-20:]

        await broadcast({"type": "devices_update", "devices": DEVICES})

        # Trigger hardware outside blink LED in Firebase AND local Mosquitto MQTT
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, update_firebase_alert, True)
        await loop.run_in_executor(None, publish_mqtt_alert, True)

        # Reset device status and turn off blinking LED after 15 seconds (unless a newer alert arrived)
        async def reset_device(gen: int):
            await asyncio.sleep(15)
            if gen != threat_alert_generation:
                return
            for d in DEVICES:
                if d["id"] == target_device["id"] or d["id"] == "dev-threat-light":
                    d["status"] = "normal"
                if d["id"] == "dev-threat-light":
                    d["value"] = 0
                    d["lastSeen"] = "Armed"
                    d["history"].append({"time": datetime.now().strftime("%H:%M"), "value": 0})
                    if len(d["history"]) > 20:
                        d["history"] = d["history"][-20:]
            await broadcast({"type": "devices_update", "devices": DEVICES})
            await loop.run_in_executor(None, update_firebase_alert, False)
            await loop.run_in_executor(None, publish_mqtt_alert, False)

        asyncio.create_task(reset_device(current_gen))

    # Response to Client
    if result["malicious"]:
        print(f"[ALERT] [{time_str}] MALICIOUS payload from {source_ip} - BLOCKED | {result['reason']} (Entropy: {result.get('entropy', 0.0)})")
        return JSONResponse(
            status_code=403,
            content={
                "status": "BLOCKED",
                "verdict": "Malicious",
                "reason": result["reason"],
                "anomalyScore": result["score"],
                "entropy": result.get("entropy", 0.0),
                "hash": payload_hash,
                "message": "[BLOCKED] Your payload was detected and blocked by FALCRON AI.",
            },
        )
    else:
        print(f"[CLEAN] [{time_str}] Clean payload from {source_ip} | {result['reason']} (Entropy: {result.get('entropy', 0.0)})")
        return JSONResponse(
            status_code=200,
            content={
                "status": "ACCEPTED",
                "verdict": "Clean",
                "reason": result["reason"],
                "anomalyScore": result["score"],
                "entropy": result.get("entropy", 0.0),
                "hash": payload_hash,
                "message": "[PASS] Payload passed FALCRON security inspection.",
            },
        )


@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket - FALCRON frontend connects here to receive live alerts."""
    await websocket.accept()
    active_websockets.append(websocket)
    print(f"[WS] Frontend connected. Total: {len(active_websockets)}")
    try:
        # Send current state immediately on connect
        await websocket.send_text(json.dumps({
            "type": "init",
            "alerts": alerts[:20],
            "devices": DEVICES,
        }))
        # Keep connection alive
        while True:
            await asyncio.sleep(30)
            await websocket.send_text(json.dumps({"type": "ping"}))
    except WebSocketDisconnect:
        print("[WS] Frontend disconnected.")
    except Exception:
        pass
    finally:
        if websocket in active_websockets:
            active_websockets.remove(websocket)


@app.get("/attacker", response_class=HTMLResponse)
async def attacker_page():
    """Serve the Adversary Emulation / Red Team testing console."""
    file_path = os.path.join(os.path.dirname(__file__), "public", "attacker.html")
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(content="<h1>attacker.html not found</h1>", status_code=404)


@app.get("/")
async def root():
    return {
        "service": "FALCRON Autonomous Cyber Defense Gateway",
        "version": "2.0.0 - Production Core",
        "status": "operational",
        "endpoints": {
            "ingest": "POST /attack  <- Security Inspection & Ingestion Pipeline",
            "simulator": "GET  /attacker <- Adversary Emulation & Penetration Test Console",
            "alerts": "GET  /api/alerts",
            "devices": "GET  /api/devices",
            "telemetry": "GET  /api/firebase <- Live Sensor Telemetry Stream",
            "websocket": "WS   /ws/live  <- Real-time Threat Broadcast Channel",
            "blocked_ips": "GET  /api/blocked-ips",
        },
    }


# ─────────────────────────────────────────────
#  Run
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import os
    print("=" * 60)
    print("  FALCRON Autonomous Cyber Defense Gateway v2.0")
    print("=" * 60)
    print(f"  Firebase RTDB: {FIREBASE_URL}")
    print("  POST /attack        <- Payload Ingestion & DPI Pipeline")
    print("  GET  /attacker      <- Adversary Emulation Suite")
    print("  WS   /ws/live       <- Real-time WebSocket Threat Stream")
    print("  GET  /api/firebase  <- Live Sensor Telemetry")
    print("  Gateway Active: http://0.0.0.0:8000")
    print("=" * 60)
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
