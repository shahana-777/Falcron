/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 * 
 * FALCRON IoT Security - API & Real-time Integration Service
 * Configured for Supabase Postgres/Realtime + Python backend (FastAPI) via HTTP & WebSockets,
 * with comprehensive high-fidelity simulation fallbacks.
 */

import { supabase, isSupabaseConfigured } from '../lib/supabase';

export interface DeviceReading {
  time: string;
  value: number;
}

export interface Device {
  id: string;
  name: string;
  type: 'temperature' | 'ir' | 'light' | 'threat_light' | 'esp_node';
  location: string;
  value: number;
  unit: string;
  beamTripped?: boolean;
  status: 'normal' | 'alert' | 'offline';
  history: DeviceReading[];
  lastSeen: string;
  ip: string;
  firmware: string;
  mqttTopic: string;
  rssi?: number;
  uptime?: string;
  voltage?: number;
}

export interface ThreatAlert {
  id: string;
  timestamp: string;
  deviceId: string;
  deviceName: string;
  verdict: 'Clean' | 'Malicious';
  severity: 'low' | 'medium' | 'high' | 'critical';
  reason: string;
  payloadSnippet: string;
  hash: string;
  rawBytes?: string;
  anomalyScore?: number;
}

// Configurable endpoints (override with environment variables if deployed)
export const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';
export const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:8000/ws/live';
export const FIREBASE_RTDB_URL =
  import.meta.env.VITE_FIREBASE_URL ||
  'https://falcron-a761f-default-rtdb.asia-southeast1.firebasedatabase.app';

// Initial 4 focused dashboard devices
const INITIAL_DEVICES: Device[] = [
  {
    id: 'dev-ir-02',
    name: 'IR People Counter',
    type: 'ir',
    location: 'Entry Gate - IR Sensor',
    value: 0,
    unit: 'People',
    beamTripped: false,
    status: 'normal',
    history: [
      { time: '10:00', value: 0 },
      { time: '10:05', value: 0 },
      { time: '10:10', value: 0 },
      { time: '10:15', value: 0 },
    ],
    lastSeen: 'Waiting for IR...',
    ip: 'Firebase RTDB',
    firmware: 'IR-COUNTER-v2.0',
    mqttTopic: 'firebase/sensor/peopleCount',
    voltage: 5.0,
  },
  {
    id: 'dev-light-01',
    name: 'Interior Light',
    type: 'light',
    location: 'Main Room - Button Control',
    value: 0,
    unit: 'State',
    status: 'normal',
    history: [
      { time: '10:00', value: 0 },
      { time: '10:15', value: 0 },
    ],
    lastSeen: 'Ready',
    ip: 'Firebase RTDB',
    firmware: 'RELAY-LED-v1.0',
    mqttTopic: 'firebase/control/light',
    voltage: 3.3,
  },
  {
    id: 'dev-temp-01',
    name: 'Temperature Sensor',
    type: 'temperature',
    location: 'Room Environment - DHT11',
    value: 24.0,
    unit: '°C',
    status: 'normal',
    history: [
      { time: '10:00', value: 23.6 },
      { time: '10:05', value: 23.8 },
      { time: '10:10', value: 24.1 },
      { time: '10:15', value: 24.0 },
    ],
    lastSeen: 'Waiting for sensor...',
    ip: 'Firebase RTDB',
    firmware: 'DHT11-ESP-v2.0',
    mqttTopic: 'firebase/sensor/temperature',
    voltage: 3.3,
  },
  {
    id: 'dev-threat-light',
    name: 'Outside Threat Light',
    type: 'threat_light',
    location: 'Exterior Perimeter - Blink LED',
    value: 0,
    unit: 'Beacon',
    status: 'normal',
    history: [
      { time: '10:00', value: 0 },
      { time: '10:15', value: 0 },
    ],
    lastSeen: 'Armed',
    ip: 'Firebase RTDB',
    firmware: 'ALERT-BEACON-v1.0',
    mqttTopic: 'firebase/securityAlert/blink',
    voltage: 3.3,
  },
];

// Initial baseline threat records
const INITIAL_ALERTS: ThreatAlert[] = [
  {
    id: 'alert-1094',
    timestamp: '10:29:44',
    deviceId: 'dev-threat-light',
    deviceName: 'Outside Threat Light',
    verdict: 'Malicious',
    severity: 'critical',
    reason: 'Malformed MQTT CONNECT frame with shellcode NOP sled',
    payloadSnippet: '\\x90\\x90\\x90\\x90\\x31\\xc0\\x50\\x68\\x2f\\x2f\\x73\\x68...',
    hash: '0x8f2d65c401b876e93ca910fa3e56bc7492193b2a1a89c72e2d9b4f61c37b018e',
    anomalyScore: 0.98,
  },
  {
    id: 'alert-1093',
    timestamp: '10:28:12',
    deviceId: 'dev-temp-01',
    deviceName: 'Temperature Sensor',
    verdict: 'Clean',
    severity: 'low',
    reason: 'Nominal telemetry packet accepted. CRC32 valid',
    payloadSnippet: '{"temp": 24.1, "vcc": 3.30, "seq": 49102}',
    hash: '0x3a9f018e4726b219c088fe65d3a1290bbfa76c381e490518ab449210ecba9811',
    anomalyScore: 0.02,
  },
  {
    id: 'alert-1092',
    timestamp: '10:26:05',
    deviceId: 'dev-ir-02',
    deviceName: 'IR People Counter',
    verdict: 'Malicious',
    severity: 'high',
    reason: 'IR sensor blind attempt: sustained high impedance override',
    payloadSnippet: 'INTRUDER_OVERRIDE_PIN=13;SIG_MASK=0xFF',
    hash: '0x5c7b3992e8fa1194ac29b76301f22e894aa9d61823bb0391cf8e92004a88bc91',
    anomalyScore: 0.94,
  },
  {
    id: 'alert-1091',
    timestamp: '10:24:50',
    deviceId: 'dev-light-01',
    deviceName: 'Interior Light',
    verdict: 'Clean',
    severity: 'low',
    reason: 'Authorized light state sync packet verified',
    payloadSnippet: '{"control":"light", "state": false}',
    hash: '0x1e88ba920f3a4789c6291a88b30f488219ae035789bc44109fae2837bc901a88',
    anomalyScore: 0.01,
  },
];

// In-memory runtime state for live updates
let currentDevices = [...INITIAL_DEVICES];
let currentAlerts = [...INITIAL_ALERTS];
const deviceSubscribers: Set<(devices: Device[]) => void> = new Set();
const alertSubscribers: Set<(alerts: ThreatAlert[]) => void> = new Set();
let simulationInterval: ReturnType<typeof setInterval> | null = null;
let firebaseFallbackInterval: ReturnType<typeof setInterval> | null = null;
let isSimulationRunning = true;
let lastHardwareSyncAt = 0;
let threatResetTimer: ReturnType<typeof setTimeout> | null = null;

function isHardwareLive(): boolean {
  return Date.now() - lastHardwareSyncAt < 10000;
}

/**
 * Fetch current devices list
 */
export async function getDevices(): Promise<Device[]> {
  try {
    const res = await fetch(`${API_URL}/api/devices`, { credentials: 'omit' });
    if (res.ok) {
      const data = await res.json();
      currentDevices = data;
      return data;
    }
  } catch {
    // Backend offline / development mode: use high-fidelity simulation
  }
  return [...currentDevices];
}

function mapSupabaseRowToAlert(row: Record<string, unknown>): ThreatAlert {
  return {
    id: String(row.id),
    timestamp: String(row.timestamp ?? ''),
    deviceId: String(row.device_id ?? 'dev-esp-03'),
    deviceName: String(row.device_name ?? 'ESP8266 Core Node'),
    verdict: row.verdict === 'Malicious' ? 'Malicious' : 'Clean',
    severity: (['low', 'medium', 'high', 'critical'].includes(String(row.severity))
      ? String(row.severity)
      : 'low') as ThreatAlert['severity'],
    reason: String(row.reason ?? ''),
    payloadSnippet: String(row.payload_snippet ?? ''),
    hash: String(row.hash ?? ''),
    anomalyScore: typeof row.anomaly_score === 'number' ? row.anomaly_score : undefined,
  };
}

let supabaseRealtimeStarted = false;

function ensureSupabaseRealtime() {
  if (!isSupabaseConfigured || !supabase || supabaseRealtimeStarted) return;
  supabaseRealtimeStarted = true;

  // Hydrate initial persisted alerts from Supabase Postgres
  void getAlerts().then(() => notifyAlerts());

  supabase
    .channel('falcron-threat-alerts')
    .on(
      'postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'threat_alerts' },
      (payload) => {
        if (!payload.new) return;
        const incoming = mapSupabaseRowToAlert(payload.new as Record<string, unknown>);
        if (!currentAlerts.some((a) => a.id === incoming.id)) {
          currentAlerts = [incoming, ...currentAlerts.slice(0, 49)];
          notifyAlerts();
        }
      }
    )
    .subscribe();
}

/**
 * Fetch current alerts stream
 */
export async function getAlerts(): Promise<ThreatAlert[]> {
  if (isSupabaseConfigured && supabase) {
    try {
      const { data, error } = await supabase
        .from('threat_alerts')
        .select('*')
        .order('created_at', { ascending: false })
        .limit(50);
      if (!error && data && data.length > 0) {
        currentAlerts = data.map((r) => mapSupabaseRowToAlert(r as Record<string, unknown>));
        return [...currentAlerts];
      }
    } catch {
      // Fallback to FastAPI or local simulation
    }
  }
  try {
    const res = await fetch(`${API_URL}/api/alerts`, { credentials: 'omit' });
    if (res.ok) {
      const data = await res.json();
      currentAlerts = data;
      return data;
    }
  } catch {
    // Backend offline / fallback
  }
  return [...currentAlerts];
}

async function putFirebaseJson(path: string, data: unknown): Promise<void> {
  try {
    await fetch(`${FIREBASE_RTDB_URL}${path}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
  } catch {
    // Ignore network error when offline
  }
}

async function syncFirebaseThreatAlert(active: boolean): Promise<void> {
  await Promise.all([
    putFirebaseJson('/securityAlert.json', {
      alert: active,
      attackDetected: active,
      blink: active,
      redLed: active,
      led: active ? 1 : 0,
    }),
    putFirebaseJson('/redLed.json', active ? 1 : 0),
  ]);
}

function triggerThreatLightUI(targetDeviceId?: string, durationMs = 15000) {
  const nowStr = new Date().toTimeString().split(' ')[0];
  currentDevices = currentDevices.map((d) => {
    if (d.id === 'dev-threat-light') {
      return {
        ...d,
        status: 'alert',
        value: 1,
        lastSeen: `THREAT @ ${nowStr}`,
        history: [...d.history.slice(-19), { time: nowStr.slice(0, 5), value: 1 }],
      };
    }
    if (targetDeviceId && d.id === targetDeviceId) {
      return { ...d, status: 'alert' };
    }
    return d;
  });
  notifyDevices();

  if (threatResetTimer) {
    clearTimeout(threatResetTimer);
  }
  threatResetTimer = setTimeout(() => {
    currentDevices = currentDevices.map((d) => {
      if (d.id === 'dev-threat-light') {
        return {
          ...d,
          status: 'normal',
          value: 0,
          lastSeen: 'Armed',
          history: [...d.history.slice(-19), { time: new Date().toTimeString().slice(0, 5), value: 0 }],
        };
      }
      if (d.status === 'alert') {
        return { ...d, status: 'normal' };
      }
      return d;
    });
    notifyDevices();
    void syncFirebaseThreatAlert(false);
  }, durationMs);
}

/**
 * Toggle or set the interior light ON/OFF (updates UI, Python server, and Firebase RTDB)
 */
export async function toggleRoomLight(nextOn?: boolean): Promise<boolean> {
  const lightDev = currentDevices.find((d) => d.id === 'dev-light-01');
  const currentOn = Boolean(lightDev && lightDev.value === 1);
  const targetOn = typeof nextOn === 'boolean' ? nextOn : !currentOn;
  const nowStr = new Date().toTimeString().split(' ')[0];

  currentDevices = currentDevices.map((d) =>
    d.id === 'dev-light-01'
      ? {
          ...d,
          value: targetOn ? 1 : 0,
          lastSeen: `Manual @ ${nowStr}`,
          history: [...d.history.slice(-19), { time: nowStr.slice(0, 5), value: targetOn ? 1 : 0 }],
        }
      : d
  );
  notifyDevices();

  let syncedViaBackend = false;
  try {
    const res = await fetch(`${API_URL}/api/light`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ on: targetOn }),
    });
    syncedViaBackend = res.ok;
  } catch {
    // Backend offline
  }

  if (!syncedViaBackend) {
    await putFirebaseJson('/control/light.json', targetOn);
  }
  return targetOn;
}

/**
 * Reset IR people entered counter back to 0
 */
export async function resetPeopleCount(): Promise<void> {
  const nowStr = new Date().toTimeString().split(' ')[0];
  currentDevices = currentDevices.map((d) =>
    d.id === 'dev-ir-02'
      ? {
          ...d,
          value: 0,
          beamTripped: false,
          lastSeen: `Reset @ ${nowStr}`,
          history: [...d.history.slice(-19), { time: nowStr.slice(0, 5), value: 0 }],
        }
      : d
  );
  notifyDevices();

  let syncedViaBackend = false;
  try {
    const res = await fetch(`${API_URL}/api/ir/reset`, { method: 'POST' });
    syncedViaBackend = res.ok;
  } catch {
    // Backend offline
  }

  if (!syncedViaBackend) {
    await putFirebaseJson('/sensor/peopleCount.json', 0);
  }
}

/**
 * Manually stop blinking the outside threat light
 */
export async function clearThreatLight(): Promise<void> {
  if (threatResetTimer) {
    clearTimeout(threatResetTimer);
    threatResetTimer = null;
  }
  const nowStr = new Date().toTimeString().split(' ')[0];
  currentDevices = currentDevices.map((d) => {
    if (d.id === 'dev-threat-light') {
      return { ...d, status: 'normal', value: 0, lastSeen: `Cleared @ ${nowStr}` };
    }
    if (d.status === 'alert') {
      return { ...d, status: 'normal' };
    }
    return d;
  });
  notifyDevices();

  let syncedViaBackend = false;
  try {
    const res = await fetch(`${API_URL}/api/threat-light/clear`, { method: 'POST' });
    syncedViaBackend = res.ok;
  } catch {
    // Backend offline
  }

  if (!syncedViaBackend) {
    await syncFirebaseThreatAlert(false);
  }
}

/**
 * Inject a custom payload to test the Python AI detection pipeline
 */
export async function injectCustomPayload(
  deviceId: string,
  payloadText: string,
  isMalicious: boolean,
  customReason?: string
): Promise<ThreatAlert> {
  const device = currentDevices.find((d) => d.id === deviceId) || currentDevices[0];
  const now = new Date();
  const timeStr = now.toTimeString().split(' ')[0];

  // Try real Python backend first so full DPI + WebSocket + Firebase pipeline runs
  try {
    const res = await fetch(`${API_URL}/attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload: payloadText,
        target_device: device.id,
        force_malicious: isMalicious,
        custom_reason: customReason,
      }),
    });
    if (res.ok || res.status === 403) {
      const data = await res.json();
      const detectedMalicious = data.verdict === 'Malicious' || res.status === 403;
      const backendAlert: ThreatAlert = {
        id: `alert-${Date.now()}`,
        timestamp: timeStr,
        deviceId: device.id,
        deviceName: device.name,
        verdict: detectedMalicious ? 'Malicious' : 'Clean',
        severity: detectedMalicious ? 'critical' : 'low',
        reason: data.reason || customReason || 'Inspected by FALCRON AI',
        payloadSnippet: payloadText.slice(0, 120),
        hash: data.hash || '0x0000',
        anomalyScore: data.anomalyScore,
      };
      if (detectedMalicious) {
        triggerThreatLightUI(device.id, 15000);
      }
      // WebSocket normally delivers new_alert; add locally only if WS is closed
      if (!ws || ws.readyState !== WebSocket.OPEN) {
        currentAlerts = [backendAlert, ...currentAlerts.slice(0, 49)];
        notifyAlerts();
      }
      return backendAlert;
    }
  } catch {
    // Backend offline — run local fallback + direct Firebase alert sync
  }

  // Fallback when Python server is offline
  const hashChars = '0123456789abcdef';
  let generatedHash = '0x';
  for (let i = 0; i < 64; i++) {
    generatedHash += hashChars[Math.floor(Math.random() * hashChars.length)];
  }

  const newAlert: ThreatAlert = {
    id: `alert-${Date.now()}`,
    timestamp: timeStr,
    deviceId: device.id,
    deviceName: device.name,
    verdict: isMalicious ? 'Malicious' : 'Clean',
    severity: isMalicious ? 'critical' : 'low',
    reason:
      customReason ||
      (isMalicious
        ? 'Anomalous instruction payload: attempted heap overwrite via MQTT publish'
        : 'User verified packet: conforms to IEEE 802.15.4 spec'),
    payloadSnippet: payloadText,
    hash: generatedHash,
    anomalyScore: isMalicious ? 0.99 : 0.03,
  };

  if (isMalicious) {
    triggerThreatLightUI(device.id, 15000);
    void syncFirebaseThreatAlert(true);
  }

  // Prepend to alerts
  currentAlerts = [newAlert, ...currentAlerts.slice(0, 49)];

  notifyAlerts();

  // Persist alert to Supabase Postgres if configured
  if (isSupabaseConfigured && supabase) {
    void supabase.from('threat_alerts').insert({
      id: newAlert.id,
      timestamp: newAlert.timestamp,
      device_id: newAlert.deviceId,
      device_name: newAlert.deviceName,
      verdict: newAlert.verdict,
      severity: newAlert.severity,
      reason: newAlert.reason,
      payload_snippet: newAlert.payloadSnippet,
      hash: newAlert.hash,
      anomaly_score: newAlert.anomalyScore ?? 0,
    });
  }

  return newAlert;
}

/**
 * Subscribe to device telemetry updates
 */
export function subscribeDevices(callback: (devices: Device[]) => void): () => void {
  deviceSubscribers.add(callback);
  callback([...currentDevices]);
  ensureSimulationRunning();
  ensureDirectFirebasePoll();
  return () => {
    deviceSubscribers.delete(callback);
  };
}

/**
 * Subscribe to threat alert feed updates
 */
export function subscribeAlerts(callback: (alerts: ThreatAlert[]) => void): () => void {
  alertSubscribers.add(callback);
  callback([...currentAlerts]);
  ensureSimulationRunning();
  ensureSupabaseRealtime();
  return () => {
    alertSubscribers.delete(callback);
  };
}

function notifyDevices() {
  const snapshot = [...currentDevices];
  deviceSubscribers.forEach((cb) => cb(snapshot));
}

function notifyAlerts() {
  const snapshot = [...currentAlerts];
  alertSubscribers.forEach((cb) => cb(snapshot));
}

function ensureDirectFirebasePoll() {
  if (firebaseFallbackInterval) return;

  const pollOnce = async () => {
    // When WebSocket is connected, server.py already pushes firebase_update every 2s
    if (ws && ws.readyState === WebSocket.OPEN) return;

    try {
      const res = await fetch(`${FIREBASE_RTDB_URL}/.json`);
      if (!res.ok) return;
      const data = await res.json();
      if (!data || typeof data !== 'object') return;

      const sensor = (data.sensor || {}) as Record<string, unknown>;
      const control = (data.control || {}) as Record<string, unknown>;
      const sec = (data.securityAlert || {}) as Record<string, unknown>;
      const now = new Date();
      const timeShort = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}`;
      const fullTime = now.toTimeString().split(' ')[0];

      let updatedAny = false;
      currentDevices = currentDevices.map((d) => {
        if (d.id === 'dev-temp-01' && typeof sensor.temperature === 'number') {
          updatedAny = true;
          const val = Number(sensor.temperature.toFixed(1));
          return {
            ...d,
            value: val,
            status: 'normal',
            lastSeen: `Live @ ${fullTime}`,
            history: [...d.history.slice(-19), { time: timeShort, value: val }],
          };
        }
        if (d.id === 'dev-ir-02') {
          const rawCount =
            typeof sensor.peopleCount === 'number'
              ? sensor.peopleCount
              : typeof sensor.irCount === 'number'
              ? sensor.irCount
              : null;
          if (rawCount !== null || typeof sensor.irTripped === 'boolean') {
            updatedAny = true;
            const countVal = rawCount !== null ? Math.round(rawCount) : d.value;
            return {
              ...d,
              value: countVal,
              beamTripped: typeof sensor.irTripped === 'boolean' ? sensor.irTripped : d.beamTripped,
              lastSeen: `Live @ ${fullTime}`,
              history: [...d.history.slice(-19), { time: timeShort, value: countVal }],
            };
          }
        }
        if (d.id === 'dev-light-01' && typeof control.light === 'boolean') {
          updatedAny = true;
          return {
            ...d,
            value: control.light ? 1 : 0,
            lastSeen: `Synced @ ${fullTime}`,
          };
        }
        if (d.id === 'dev-threat-light' && (typeof sec.alert === 'boolean' || typeof sec.blink === 'boolean')) {
          const active = Boolean(sec.alert || sec.blink);
          return {
            ...d,
            value: active ? 1 : 0,
            status: active ? 'alert' : 'normal',
            lastSeen: active ? 'THREAT BLINKING' : `Armed @ ${fullTime}`,
          };
        }
        return d;
      });

      if (updatedAny) {
        lastHardwareSyncAt = Date.now();
        notifyDevices();
      }
    } catch {
      // Ignore direct Firebase poll failure
    }
  };

  void pollOnce();
  firebaseFallbackInterval = setInterval(() => {
    void pollOnce();
  }, 2500);
}

// ─────────────────────────────────────────────
// Real WebSocket connection to Python backend
// ─────────────────────────────────────────────
let ws: WebSocket | null = null;
let wsReconnectTimer: ReturnType<typeof setTimeout> | null = null;

function connectWebSocket() {
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
    return;
  }

  try {
    ws = new WebSocket(WS_URL);

    ws.onopen = () => {
      console.log('[FALCRON] WebSocket connected to Python backend');
    };

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);

        if (data.type === 'new_alert' && data.alert) {
          const alert: ThreatAlert = {
            id: data.alert.id,
            timestamp: data.alert.timestamp,
            deviceId: data.alert.deviceId,
            deviceName: data.alert.deviceName,
            verdict: data.alert.verdict,
            severity: data.alert.severity,
            reason: data.alert.reason,
            payloadSnippet: data.alert.payloadSnippet,
            hash: data.alert.hash,
            anomalyScore: data.alert.anomalyScore,
          };
          if (!currentAlerts.some((a) => a.id === alert.id)) {
            currentAlerts = [alert, ...currentAlerts.slice(0, 49)];
            notifyAlerts();
          }

          // If malicious, trigger the blinking outside threat light + device alert
          if (data.blocked) {
            triggerThreatLightUI(alert.deviceId, 15000);
          }
        }

        if (data.type === 'devices_update' && data.devices) {
          currentDevices = currentDevices.map((cd) => {
            const serverDev = data.devices.find((sd: Device) => sd.id === cd.id);
            if (!serverDev) return cd;
            return {
              ...cd,
              value: serverDev.value ?? cd.value,
              status: serverDev.status ?? cd.status,
              beamTripped: serverDev.beamTripped ?? cd.beamTripped,
              lastSeen: serverDev.lastSeen ?? cd.lastSeen,
              history:
                serverDev.history && serverDev.history.length > 0 ? serverDev.history : cd.history,
            };
          });
          notifyDevices();
        }

        if (data.type === 'firebase_update' && data.devices) {
          lastHardwareSyncAt = Date.now();
          currentDevices = currentDevices.map((cd) => {
            const serverDev = data.devices.find((sd: Device) => sd.id === cd.id);
            if (serverDev) {
              return {
                ...cd,
                value: serverDev.value ?? cd.value,
                status: serverDev.status ?? cd.status,
                beamTripped: serverDev.beamTripped ?? cd.beamTripped,
                lastSeen: serverDev.lastSeen || cd.lastSeen,
                history:
                  serverDev.history && serverDev.history.length > 0
                    ? serverDev.history
                    : cd.history,
              };
            }
            return cd;
          });
          notifyDevices();
        }

        if (data.type === 'init') {
          if (data.devices && data.devices.length > 0) {
            currentDevices = currentDevices.map((cd) => {
              const serverDev = data.devices.find((sd: Device) => sd.id === cd.id);
              if (serverDev) {
                return {
                  ...cd,
                  value: serverDev.value ?? cd.value,
                  status: serverDev.status ?? cd.status,
                  beamTripped: serverDev.beamTripped ?? cd.beamTripped,
                  lastSeen: serverDev.lastSeen ?? cd.lastSeen,
                  history:
                    serverDev.history && serverDev.history.length > 0
                      ? serverDev.history
                      : cd.history,
                  name: serverDev.name ?? cd.name,
                  location: serverDev.location ?? cd.location,
                };
              }
              return cd;
            });
            notifyDevices();
          }
          if (data.alerts && data.alerts.length > 0) {
            const serverAlerts: ThreatAlert[] = data.alerts.map((a: ThreatAlert) => ({
              id: a.id,
              timestamp: a.timestamp,
              deviceId: a.deviceId,
              deviceName: a.deviceName,
              verdict: a.verdict,
              severity: a.severity,
              reason: a.reason,
              payloadSnippet: a.payloadSnippet,
              hash: a.hash,
              anomalyScore: a.anomalyScore,
            }));
            const existingIds = new Set(currentAlerts.map((a) => a.id));
            const newFromServer = serverAlerts.filter((a) => !existingIds.has(a.id));
            currentAlerts = [...newFromServer, ...currentAlerts].slice(0, 50);
            notifyAlerts();
          }
        }
      } catch {
        // Ignore malformed messages
      }
    };

    ws.onclose = () => {
      console.log('[FALCRON] WebSocket disconnected. Reconnecting in 3s...');
      ws = null;
      wsReconnectTimer = setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = () => {
      ws?.close();
    };
  } catch {
    wsReconnectTimer = setTimeout(connectWebSocket, 5000);
  }
}

// Start WebSocket connection immediately
connectWebSocket();

/**
 * Toggles simulation engine state
 */
export function toggleSimulation(active: boolean) {
  isSimulationRunning = active;
  if (!active && simulationInterval) {
    clearInterval(simulationInterval);
    simulationInterval = null;
  } else if (active) {
    ensureSimulationRunning();
  }
}

export function isSimulationActive(): boolean {
  return isSimulationRunning;
}

/**
 * Gentle fallback simulation only when live hardware is not connected.
 * Never toggles light or blinks outside threat light on its own.
 */
function ensureSimulationRunning() {
  if (simulationInterval || !isSimulationRunning) return;

  simulationInterval = setInterval(() => {
    if (!isSimulationRunning || isHardwareLive()) return;

    const now = new Date();
    const timeStr = `${now.getHours().toString().padStart(2, '0')}:${now.getMinutes().toString().padStart(2, '0')}:${now.getSeconds().toString().padStart(2, '0')}`;

    currentDevices = currentDevices.map((device) => {
      if (device.type === 'light' || device.type === 'threat_light') {
        return device;
      }

      let nextValue = device.value;
      let nextBeamTripped = device.beamTripped;

      if (device.type === 'temperature') {
        const delta = (Math.random() - 0.48) * 0.25;
        nextValue = Number(Math.max(20, Math.min(32, device.value + delta)).toFixed(1));
      } else if (device.type === 'ir') {
        const trippedNow = Math.random() < 0.12;
        if (trippedNow && !device.beamTripped) {
          nextValue = device.value + 1;
        }
        nextBeamTripped = trippedNow;
      }

      const updatedHistory = [...device.history.slice(-19), { time: timeStr.slice(0, 5), value: nextValue }];

      return {
        ...device,
        value: nextValue,
        beamTripped: nextBeamTripped,
        history: updatedHistory,
        lastSeen: 'Simulated',
      };
    });

    notifyDevices();
  }, 3500);
}
