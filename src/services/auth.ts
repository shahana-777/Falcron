/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * FALCRON Hardened Authentication Service
 * Supports:
 *  1. Supabase Auth + Postgres Audit Logging (when VITE_SUPABASE_URL & VITE_SUPABASE_ANON_KEY are set)
 *  2. FastAPI Gateway Auth (/api/auth/*) with HttpOnly cookies + Bearer JWT
 *  3. Hardened Local Sandbox Fallback (when offline)
 */

import { API_URL, injectCustomPayload } from './api';
import { supabase, isSupabaseConfigured, supabaseUrl, supabaseAnonKey } from '../lib/supabase';

export interface AuthUser {
  username: string;
  role: 'admin' | 'operator';
}

export interface AuthSession {
  user: AuthUser;
  token: string;
  expiresAt: number;
  mode: 'supabase' | 'backend' | 'sandbox';
}

export interface LoginResult {
  ok: boolean;
  session?: AuthSession;
  error?: string;
  code?:
    | 'WAF_BLOCKED'
    | 'SCHEMA_VIOLATION'
    | 'TYPE_JUGGLING_BLOCKED'
    | 'RATE_LIMITED'
    | 'ACCOUNT_LOCKED'
    | 'PENDING_APPROVAL'
    | 'ACCOUNT_REVOKED'
    | 'INVALID_CREDENTIALS'
    | 'VALIDATION_ERROR';
  retryAfter?: number;
  remainingAttempts?: number;
  mode: 'supabase' | 'backend' | 'sandbox';
}

export interface RegisterResult {
  ok: boolean;
  message?: string;
  error?: string;
  code?: string;
  pendingApproval?: boolean;
}

export interface ManagedUser {
  id: string | number;
  username: string;
  role: 'admin' | 'operator' | 'pending' | 'revoked';
  created_at: string;
}

export interface AuthDefenseEvent {
  id: string;
  timestamp: string;
  type: 'SQLI_BLOCKED' | 'XSS_BLOCKED' | 'BYPASS_BLOCKED' | 'BRUTEFORCE_LOCKED' | 'LOGIN_FAILED' | 'LOGIN_SUCCESS';
  detail: string;
  inputPreview: string;
}

const SESSION_STORAGE_KEY = 'falcron_auth_session_v1';
const MAX_FAILED_ATTEMPTS = 3;
const LOCKOUT_DURATION_SECONDS = 120;
const USERNAME_REGEX = /^[A-Za-z0-9_.+-]{3,48}(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?$/;
const EMAIL_REGEX = /^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

const WAF_RULES: Array<{ regex: RegExp; type: AuthDefenseEvent['type']; reason: string }> = [
  {
    regex: /(\bOR\b|\bAND\b)\s+['"]?\w+['\"]?\s*=\s*['"]?\w+['"]?/i,
    type: 'SQLI_BLOCKED',
    reason: 'SQL Injection tautology bypass attempt detected',
  },
  {
    regex: /(['"`]\s*(OR|AND)\s+['"`0-9])/i,
    type: 'SQLI_BLOCKED',
    reason: 'SQL Injection quote-based boolean payload detected',
  },
  {
    regex: /(UNION\s+(ALL\s+)?SELECT|DROP\s+TABLE|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)/i,
    type: 'SQLI_BLOCKED',
    reason: 'SQL Injection DDL/DML statement blocked',
  },
  {
    regex: /(--|#|\/\*|\*\/|;\s*SELECT|;\s*DROP|WAITFOR\s+DELAY|BENCHMARK\s*\(|SLEEP\s*\()/i,
    type: 'SQLI_BLOCKED',
    reason: 'SQL Injection comment/time-delay probe blocked',
  },
  {
    regex: /(\$ne|\$gt|\$gte|\$lt|\$lte|\$where|\$regex|\$exists)/i,
    type: 'BYPASS_BLOCKED',
    reason: 'NoSQL / JSON operator injection login bypass blocked',
  },
  {
    regex: /(<\s*script|javascript:|onerror\s*=|onload\s*=|alert\s*\()/i,
    type: 'XSS_BLOCKED',
    reason: 'Cross-Site Scripting (XSS) payload blocked in login field',
  },
  {
    regex: /(\.\.\/|\.\.\\|\/etc\/passwd|;\s*(cat|ls|rm|whoami|curl|wget|bash|sh)\b)/i,
    type: 'BYPASS_BLOCKED',
    reason: 'Command / path traversal injection blocked',
  },
];

// Password rules allow valid special chars like # or ! while blocking multi-token injection payloads
const PASSWORD_WAF_RULES: Array<{ regex: RegExp; type: AuthDefenseEvent['type']; reason: string }> = [
  ...WAF_RULES.slice(0, 3),
  {
    regex: /(;\s*SELECT|;\s*DROP|WAITFOR\s+DELAY|BENCHMARK\s*\(|SLEEP\s*\()/i,
    type: 'SQLI_BLOCKED',
    reason: 'SQL Injection stacked/time-delay probe blocked',
  },
  ...WAF_RULES.slice(4),
];

let clientFailedCount = 0;
let clientLockedUntil = 0;
const defenseLog: AuthDefenseEvent[] = [];

function recordDefenseEvent(
  type: AuthDefenseEvent['type'],
  detail: string,
  inputPreview: string
) {
  const now = new Date();
  defenseLog.unshift({
    id: `def-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestamp: now.toTimeString().split(' ')[0],
    type,
    detail,
    inputPreview: inputPreview.slice(0, 64),
  });
  if (defenseLog.length > 20) {
    defenseLog.pop();
  }
}

export function getDefenseEvents(): AuthDefenseEvent[] {
  return [...defenseLog];
}

async function sha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function getStoredSession(): AuthSession | null {
  try {
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthSession;
    if (!parsed?.user?.username || !parsed?.token || !parsed?.expiresAt) {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
      return null;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (parsed.expiresAt <= nowSec) {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
      return null;
    }
    return parsed;
  } catch {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
    return null;
  }
}

function saveSession(session: AuthSession) {
  sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
}

export function clearStoredSession() {
  sessionStorage.removeItem(SESSION_STORAGE_KEY);
}

function resolveSupabaseEmail(identifier: string): string | null {
  if (EMAIL_REGEX.test(identifier)) {
    return identifier.toLowerCase();
  }
  const authDomain = (import.meta.env.VITE_AUTH_DOMAIN as string | undefined)?.trim();
  if (authDomain && /^[A-Za-z0-9_.+-]{3,32}$/.test(identifier)) {
    return `${identifier.toLowerCase()}@${authDomain}`;
  }
  return null;
}

async function logSupabaseAudit(username: string, eventType: string, reason: string) {
  if (!supabase) return;
  try {
    await supabase.rpc('log_auth_defense_event', {
      p_username: username.slice(0, 64),
      p_event_type: eventType,
      p_reason: reason.slice(0, 256),
    });
  } catch {
    // Non-blocking audit log
  }
}

async function fetchSupabaseProfile(
  userId: string,
  accessToken: string
): Promise<{ profile: { username: string; role: string } | null; error?: string }> {
  if (!supabase) return { profile: null, error: 'Supabase client not configured.' };

  const { data, error } = await supabase
    .from('profiles')
    .select('username, role')
    .eq('id', userId)
    .maybeSingle();

  if (data) {
    return { profile: data as { username: string; role: string } };
  }

  // Fallback direct REST query with explicit Bearer JWT (handles race conditions right after signInWithPassword)
  if (supabaseUrl && supabaseAnonKey) {
    try {
      const res = await fetch(
        `${supabaseUrl}/rest/v1/profiles?id=eq.${encodeURIComponent(userId)}&select=username,role`,
        {
          headers: {
            apikey: supabaseAnonKey,
            Authorization: `Bearer ${accessToken}`,
          },
        }
      );
      if (res.ok) {
        const rows = (await res.json()) as Array<{ username: string; role: string }>;
        if (rows && rows.length > 0) {
          return { profile: rows[0] };
        }
        return { profile: null };
      }
      const errText = await res.text().catch(() => '');
      return { profile: null, error: `Profile query HTTP ${res.status}: ${errText || error?.message || ''}` };
    } catch (e) {
      return { profile: null, error: error?.message || String(e) };
    }
  }

  return { profile: null, error: error?.message };
}

/**
 * Verify active session against Supabase or FastAPI backend on mount.
 */
export async function verifySession(): Promise<AuthSession | null> {
  if (isSupabaseConfigured && supabase) {
    try {
      const { data: sessionData } = await supabase.auth.getSession();
      const sbSession = sessionData?.session;
      if (!sbSession) {
        clearStoredSession();
        return null;
      }
      const { data: userData, error } = await supabase.auth.getUser();
      if (error || !userData?.user) {
        clearStoredSession();
        return null;
      }
      const { profile } = await fetchSupabaseProfile(userData.user.id, sbSession.access_token);

      // Never trust user_metadata.role — strictly verify role from protected profiles table
      if (profile?.role === 'revoked') {
        await supabase.auth.signOut();
        clearStoredSession();
        return null;
      }

      const username =
        profile?.username ||
        (userData.user.user_metadata?.full_name as string | undefined) ||
        userData.user.email?.split('@')[0] ||
        'operator';
      const role: 'admin' | 'operator' = profile?.role === 'admin' ? 'admin' : 'operator';

      const verified: AuthSession = {
        user: { username, role },
        token: sbSession.access_token,
        expiresAt: sbSession.expires_at ?? Math.floor(Date.now() / 1000) + 1800,
        mode: 'supabase',
      };
      saveSession(verified);
      return verified;
    } catch {
      clearStoredSession();
      return null;
    }
  }

  const local = getStoredSession();
  if (!local) return null;
  if (local.mode === 'sandbox') return local;

  try {
    const res = await fetch(`${API_URL}/api/auth/me`, {
      method: 'GET',
      credentials: 'include',
      headers: {
        Authorization: `Bearer ${local.token}`,
      },
    });
    if (res.ok) {
      const data = await res.json();
      const updated: AuthSession = {
        user: data.user,
        token: local.token,
        expiresAt: data.expires_at ?? local.expiresAt,
        mode: 'backend',
      };
      saveSession(updated);
      return updated;
    }
    if (res.status === 401 || res.status === 403) {
      clearStoredSession();
      return null;
    }
  } catch {
    // Backend temporarily unreachable — keep unexpired session if valid
  }
  return local;
}

/**
 * Authenticate user via Supabase Auth (when configured), FastAPI backend, or Hardened Sandbox.
 */
export async function loginWithCredentials(
  usernameInput: unknown,
  passwordInput: unknown
): Promise<LoginResult> {
  // 1. Strict Type-Juggling Check (prevents JSON object / boolean bypass)
  if (typeof usernameInput !== 'string' || typeof passwordInput !== 'string') {
    recordDefenseEvent(
      'BYPASS_BLOCKED',
      'Non-string credential payload rejected (type-juggling / NoSQL bypass)',
      JSON.stringify({ usernameInput, passwordInput })
    );
    return {
      ok: false,
      code: 'TYPE_JUGGLING_BLOCKED',
      error: 'Security policy violation: invalid credential types.',
      mode: isSupabaseConfigured ? 'supabase' : 'sandbox',
    };
  }

  const username = usernameInput.trim();
  const password = passwordInput;

  if (!username || !password) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      error: 'Username and password are required.',
      mode: isSupabaseConfigured ? 'supabase' : 'sandbox',
    };
  }

  if (username.length > 64 || password.length > 128) {
    recordDefenseEvent('BYPASS_BLOCKED', 'Oversized credential buffer blocked', username);
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      error: 'Credential length exceeds security bounds.',
      mode: isSupabaseConfigured ? 'supabase' : 'sandbox',
    };
  }

  // 2. Supabase Auth Mode (when VITE_SUPABASE_URL & VITE_SUPABASE_ANON_KEY are configured)
  if (isSupabaseConfigured && supabase) {
    const nowSec = Math.floor(Date.now() / 1000);
    if (clientLockedUntil > nowSec) {
      const retryAfter = clientLockedUntil - nowSec;
      return {
        ok: false,
        code: 'RATE_LIMITED',
        error: `Too many failed attempts. Login locked for ${retryAfter}s.`,
        retryAfter,
        mode: 'supabase',
      };
    }

    const matchedRule =
      WAF_RULES.find((r) => r.regex.test(username)) ||
      PASSWORD_WAF_RULES.find((r) => r.regex.test(password));
    if (matchedRule) {
      recordDefenseEvent(matchedRule.type, matchedRule.reason, username);
      void logSupabaseAudit(username, matchedRule.type, matchedRule.reason);
      clientFailedCount++;
      if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
        clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
        clientFailedCount = 0;
        return {
          ok: false,
          code: 'RATE_LIMITED',
          error: `${matchedRule.reason}. ${MAX_FAILED_ATTEMPTS}-attempt limit reached — locked for ${LOCKOUT_DURATION_SECONDS}s.`,
          retryAfter: LOCKOUT_DURATION_SECONDS,
          mode: 'supabase',
        };
      }
      return {
        ok: false,
        code: 'WAF_BLOCKED',
        error: `Security policy violation: ${matchedRule.reason}.`,
        remainingAttempts: MAX_FAILED_ATTEMPTS - clientFailedCount,
        mode: 'supabase',
      };
    }

    if (!USERNAME_REGEX.test(username) && !EMAIL_REGEX.test(username)) {
      const reason = 'Identifier failed strict allowlist (potential syntax/bypass probe)';
      recordDefenseEvent('BYPASS_BLOCKED', reason, username);
      void logSupabaseAudit(username, 'BYPASS_BLOCKED', reason);
      clientFailedCount++;
      if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
        clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
        clientFailedCount = 0;
        return {
          ok: false,
          code: 'RATE_LIMITED',
          error: `${reason}. ${MAX_FAILED_ATTEMPTS}-attempt limit reached — locked for ${LOCKOUT_DURATION_SECONDS}s.`,
          retryAfter: LOCKOUT_DURATION_SECONDS,
          mode: 'supabase',
        };
      }
      return {
        ok: false,
        code: 'WAF_BLOCKED',
        error: `Security policy violation: ${reason}.`,
        remainingAttempts: MAX_FAILED_ATTEMPTS - clientFailedCount,
        mode: 'supabase',
      };
    }

    const email = resolveSupabaseEmail(username);
    if (!email) {
      clientFailedCount++;
      if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
        clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
        clientFailedCount = 0;
        return {
          ok: false,
          code: 'RATE_LIMITED',
          error: `Too many failed attempts (${MAX_FAILED_ATTEMPTS} max). Locked for ${LOCKOUT_DURATION_SECONDS}s.`,
          retryAfter: LOCKOUT_DURATION_SECONDS,
          mode: 'supabase',
        };
      }
      recordDefenseEvent('LOGIN_FAILED', 'Invalid operator email format rejected', username);
      return {
        ok: false,
        code: 'INVALID_CREDENTIALS',
        error: 'Invalid credentials.',
        remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - clientFailedCount),
        mode: 'supabase',
      };
    }
    const { data, error } = await supabase.auth.signInWithPassword({ email, password });

    if (error || !data.user || !data.session) {
      if (error?.message?.toLowerCase().includes('email not confirmed')) {
        return {
          ok: false,
          code: 'PENDING_APPROVAL',
          error: 'Please check your inbox and confirm your email address before signing in.',
          mode: 'supabase',
        };
      }
      clientFailedCount++;
      if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
        clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
        clientFailedCount = 0;
        recordDefenseEvent('BRUTEFORCE_LOCKED', `${MAX_FAILED_ATTEMPTS} failed login attempts — ${LOCKOUT_DURATION_SECONDS}s lockout triggered`, username);
        void logSupabaseAudit(username, 'BRUTEFORCE_LOCKED', `${MAX_FAILED_ATTEMPTS} failed attempts triggered ${LOCKOUT_DURATION_SECONDS}s lockout`);
        return {
          ok: false,
          code: 'RATE_LIMITED',
          error: `Too many failed attempts (${MAX_FAILED_ATTEMPTS} max). Locked for ${LOCKOUT_DURATION_SECONDS}s.`,
          retryAfter: LOCKOUT_DURATION_SECONDS,
          mode: 'supabase',
        };
      }
      recordDefenseEvent('LOGIN_FAILED', 'Invalid credentials rejected by Supabase Auth', username);
      void logSupabaseAudit(username, 'LOGIN_FAILED', 'Invalid credentials');
      return {
        ok: false,
        code: 'INVALID_CREDENTIALS',
        error: 'Invalid email or password.',
        remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - clientFailedCount),
        mode: 'supabase',
      };
    }

    clientFailedCount = 0;
    clientLockedUntil = 0;

    const { profile, error: profileErr } = await fetchSupabaseProfile(
      data.user.id,
      data.session.access_token
    );

    if (profileErr) {
      await supabase.auth.signOut();
      clearStoredSession();
      return {
        ok: false,
        code: 'INVALID_CREDENTIALS',
        error: `Profile verification failed: ${profileErr}`,
        mode: 'supabase',
      };
    }

    if (profile?.role === 'revoked') {
      await supabase.auth.signOut();
      clearStoredSession();
      void logSupabaseAudit(username, 'REVOKED_LOGIN', 'Blocked login: account revoked');
      return {
        ok: false,
        code: 'ACCOUNT_REVOKED',
        error: 'Account access has been revoked.',
        mode: 'supabase',
      };
    }

    const resolvedName =
      profile?.username ||
      (data.user.user_metadata?.username as string | undefined) ||
      username.split('@')[0];
    const resolvedRole: 'admin' | 'operator' = profile?.role === 'admin' ? 'admin' : 'operator';

    const session: AuthSession = {
      user: { username: resolvedName, role: resolvedRole },
      token: data.session.access_token,
      expiresAt: data.session.expires_at ?? nowSec + 1800,
      mode: 'supabase',
    };
    saveSession(session);
    recordDefenseEvent('LOGIN_SUCCESS', `Verified by Supabase Auth (${resolvedRole})`, resolvedName);
    void logSupabaseAudit(resolvedName, 'LOGIN_SUCCESS', `Authenticated via Supabase Auth role=${resolvedRole}`);
    return { ok: true, session, mode: 'supabase' };
  }

  // 3. FastAPI Backend Mode (when running server.py locally without Supabase frontend keys)
  try {
    const res = await fetch(`${API_URL}/api/auth/login`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ username, password }),
    });

    const data = await res.json().catch(() => ({}));

    if (res.ok && data.user && data.access_token) {
      const session: AuthSession = {
        user: data.user,
        token: data.access_token,
        expiresAt: data.expires_at ?? Math.floor(Date.now() / 1000) + 1800,
        mode: 'backend',
      };
      saveSession(session);
      recordDefenseEvent('LOGIN_SUCCESS', `Verified by FastAPI PBKDF2 + HMAC JWT (${data.user.role})`, username);
      return { ok: true, session, mode: 'backend' };
    }

    if (res.status === 403) {
      const reason = data.detail || 'Malicious login payload blocked by backend WAF.';
      const evType: AuthDefenseEvent['type'] = reason.toLowerCase().includes('xss')
        ? 'XSS_BLOCKED'
        : reason.toLowerCase().includes('nosql') || reason.toLowerCase().includes('type') || reason.toLowerCase().includes('allowlist')
        ? 'BYPASS_BLOCKED'
        : 'SQLI_BLOCKED';
      recordDefenseEvent(evType, reason, username);
      return {
        ok: false,
        code: data.code || 'WAF_BLOCKED',
        error: reason,
        mode: 'backend',
      };
    }

    if (res.status === 429) {
      const retryAfter = Number(data.retryAfter || res.headers.get('Retry-After') || 120);
      recordDefenseEvent('BRUTEFORCE_LOCKED', data.detail || 'Rate-limit lockout enforced', username);
      return {
        ok: false,
        code: data.code || 'RATE_LIMITED',
        error: data.detail || `Too many failed attempts. Locked for ${retryAfter}s.`,
        retryAfter,
        mode: 'backend',
      };
    }

    recordDefenseEvent('LOGIN_FAILED', data.detail || 'Invalid credentials rejected (constant-time check)', username);
    return {
      ok: false,
      code: data.code || 'INVALID_CREDENTIALS',
      error: data.detail || 'Invalid username or password.',
      remainingAttempts: data.remainingAttempts,
      mode: 'backend',
    };
  } catch {
    // Backend offline — run Hardened Local Sandbox Mode
  }

  // 4. Offline WAF Protection (no hardcoded client credentials)
  const nowSec = Math.floor(Date.now() / 1000);
  if (clientLockedUntil > nowSec) {
    const retryAfter = clientLockedUntil - nowSec;
    return {
      ok: false,
      code: 'RATE_LIMITED',
      error: `Too many failed attempts. Login locked for ${retryAfter}s.`,
      retryAfter,
      mode: 'sandbox',
    };
  }

  const matchedRule =
    WAF_RULES.find((r) => r.regex.test(username)) ||
    PASSWORD_WAF_RULES.find((r) => r.regex.test(password));
  if (matchedRule) {
    recordDefenseEvent(matchedRule.type, matchedRule.reason, username);
    await injectCustomPayload('dev-esp-03', `AUTH_PROBE user=${username}`, true, matchedRule.reason);
    clientFailedCount++;
    if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
      clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
      clientFailedCount = 0;
      return {
        ok: false,
        code: 'RATE_LIMITED',
        error: `${matchedRule.reason}. ${MAX_FAILED_ATTEMPTS}-attempt limit reached — locked for ${LOCKOUT_DURATION_SECONDS}s.`,
        retryAfter: LOCKOUT_DURATION_SECONDS,
        mode: 'sandbox',
      };
    }
    return {
      ok: false,
      code: 'WAF_BLOCKED',
      error: `Security policy violation: ${matchedRule.reason}.`,
      remainingAttempts: MAX_FAILED_ATTEMPTS - clientFailedCount,
      mode: 'sandbox',
    };
  }

  if (!USERNAME_REGEX.test(username)) {
    const reason = 'Identifier failed strict allowlist (potential syntax/bypass probe)';
    recordDefenseEvent('BYPASS_BLOCKED', reason, username);
    await injectCustomPayload('dev-esp-03', `AUTH_PROBE user=${username}`, true, reason);
    return {
      ok: false,
      code: 'WAF_BLOCKED',
      error: `Security policy violation: ${reason}.`,
      mode: 'sandbox',
    };
  }

  await sha256Hex(`dummy-salt:${password}`);
  clientFailedCount++;
  if (clientFailedCount >= MAX_FAILED_ATTEMPTS) {
    clientLockedUntil = nowSec + LOCKOUT_DURATION_SECONDS;
    clientFailedCount = 0;
    recordDefenseEvent('BRUTEFORCE_LOCKED', `${MAX_FAILED_ATTEMPTS} failed login attempts — ${LOCKOUT_DURATION_SECONDS}s lockout triggered`, username);
    return {
      ok: false,
      code: 'RATE_LIMITED',
      error: `Too many failed attempts (${MAX_FAILED_ATTEMPTS} max). Locked for ${LOCKOUT_DURATION_SECONDS}s.`,
      retryAfter: LOCKOUT_DURATION_SECONDS,
      mode: 'sandbox',
    };
  }
  recordDefenseEvent('LOGIN_FAILED', 'Authentication gateway unreachable or invalid credentials', username);
  return {
    ok: false,
    code: 'INVALID_CREDENTIALS',
    error: 'Invalid credentials or authentication gateway unreachable.',
    remainingAttempts: Math.max(0, MAX_FAILED_ATTEMPTS - clientFailedCount),
    mode: 'sandbox',
  };
}

/**
 * Revoke session on Supabase / FastAPI backend and clear local sessionStorage.
 */
export async function logoutSession(): Promise<void> {
  const local = getStoredSession();
  clearStoredSession();
  if (isSupabaseConfigured && supabase) {
    try {
      await supabase.auth.signOut();
    } catch {
      // Ignore signOut network errors
    }
    return;
  }
  if (local && local.mode === 'backend') {
    try {
      await fetch(`${API_URL}/api/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          Authorization: `Bearer ${local.token}`,
        },
      });
    } catch {
      // Ignore network errors during logout
    }
  }
}

export function validateStrongPassword(password: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters long.';
  if (!/[A-Z]/.test(password)) return 'Password must include at least one uppercase letter.';
  if (!/[a-z]/.test(password)) return 'Password must include at least one lowercase letter.';
  if (!/\d/.test(password)) return 'Password must include at least one number.';
  if (!/[^A-Za-z0-9]/.test(password)) return 'Password must include at least one special character.';
  return null;
}

/**
 * Start Google OAuth sign-in via Supabase Auth.
 */
export async function signInWithGoogle(): Promise<{ ok: boolean; error?: string }> {
  if (!isSupabaseConfigured || !supabase) {
    return {
      ok: false,
      error: 'Google sign-in requires Supabase Auth (VITE_SUPABASE_URL & VITE_SUPABASE_ANON_KEY).',
    };
  }

  const { error } = await supabase.auth.signInWithOAuth({
    provider: 'google',
    options: {
      redirectTo: window.location.origin,
    },
  });

  if (error) {
    return {
      ok: false,
      error: error.message || 'Could not start Google sign-in.',
    };
  }

  return { ok: true };
}

/**
 * Hardened Self-Registration:
 *  - Runs WAF + email allowlist + strong password checks
 *  - Forces initial role = 'pending' (no privilege escalation possible)
 */
export async function registerAccount(
  emailInput: unknown,
  usernameInput: unknown,
  passwordInput: unknown
): Promise<RegisterResult> {
  if (
    typeof emailInput !== 'string' ||
    typeof usernameInput !== 'string' ||
    typeof passwordInput !== 'string'
  ) {
    return {
      ok: false,
      code: 'TYPE_JUGGLING_BLOCKED',
      error: 'Security policy violation: invalid registration payload types.',
    };
  }

  const email = emailInput.trim().toLowerCase();
  const handle = usernameInput.trim();
  const password = passwordInput;

  if (!email || !handle || !password) {
    return { ok: false, code: 'VALIDATION_ERROR', error: 'Operator handle, email, and password are required.' };
  }

  if (email.length > 64 || handle.length > 32 || password.length > 128) {
    return { ok: false, code: 'VALIDATION_ERROR', error: 'Input length exceeds security bounds.' };
  }

  const matchedRule =
    WAF_RULES.find((r) => r.regex.test(email) || r.regex.test(handle)) ||
    PASSWORD_WAF_RULES.find((r) => r.regex.test(password));
  if (matchedRule) {
    recordDefenseEvent(matchedRule.type, matchedRule.reason, email);
    void logSupabaseAudit(email, matchedRule.type, `Register WAF: ${matchedRule.reason}`);
    return {
      ok: false,
      code: 'WAF_BLOCKED',
      error: `Security policy violation: ${matchedRule.reason}.`,
    };
  }

  if (!EMAIL_REGEX.test(email)) {
    return { ok: false, code: 'VALIDATION_ERROR', error: 'Please enter a valid email address.' };
  }

  if (!/^[A-Za-z0-9_.-]{3,32}$/.test(handle)) {
    return {
      ok: false,
      code: 'WAF_BLOCKED',
      error: 'Operator handle must be 3-32 alphanumeric characters (._- allowed).',
    };
  }

  const pwErr = validateStrongPassword(password);
  if (pwErr) {
    return { ok: false, code: 'WEAK_PASSWORD', error: pwErr };
  }

  if (isSupabaseConfigured && supabase) {
    const { data, error } = await supabase.auth.signUp({
      email,
      password,
      options: {
        emailRedirectTo: window.location.origin,
        data: { username: handle },
      },
    });

    if (error) {
      return {
        ok: false,
        code: 'REGISTER_FAILED',
        error: error.message || 'Could not register account.',
      };
    }

    if (data.session) {
      await supabase.auth.signOut();
      clearStoredSession();
    }

    const existingUser = data.user?.identities?.length === 0;
    const needsEmailConfirm = Boolean(data.user && !data.user.email_confirmed_at && !existingUser);

    void logSupabaseAudit(handle, 'REGISTER_SUCCESS', `New operator registered (${email})`);
    return {
      ok: true,
      pendingApproval: needsEmailConfirm,
      message: existingUser
        ? 'An account with this email already exists.'
        : needsEmailConfirm
        ? 'Account created! Please check your email (Gmail) and click the confirmation link before signing in.'
        : 'Account created! You can now sign in.',
    };
  }

  try {
    const res = await fetch(`${API_URL}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: email, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      return {
        ok: true,
        pendingApproval: false,
        message: data.message || 'Account created! You can now sign in.',
      };
    }
    return {
      ok: false,
      code: data.code || 'REGISTER_FAILED',
      error: data.detail || 'Could not register account.',
    };
  } catch {
    return {
      ok: false,
      code: 'BACKEND_UNAVAILABLE',
      error: 'Authentication gateway unreachable.',
    };
  }
}
