/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';
import {
  Lock,
  User,
  Mail,
  Eye,
  EyeOff,
  KeyRound,
  AlertTriangle,
  ShieldAlert,
  Clock,
  CheckCircle2,
  UserPlus,
} from 'lucide-react';
import { FalcronBadge } from './FalcronBadge';
import { AuthSession, loginWithCredentials, registerAccount } from '../services/auth';

interface LoginPageProps {
  onLoginSuccess: (session: AuthSession) => void;
}

export const LoginPage: React.FC<LoginPageProps> = ({ onLoginSuccess }) => {
  const [mode, setMode] = useState<'signin' | 'signup'>('signin');
  const [handle, setHandle] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const [remainingAttempts, setRemainingAttempts] = useState<number | undefined>(undefined);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [lockSeconds, setLockSeconds] = useState<number>(0);

  useEffect(() => {
    if (lockSeconds <= 0) return;
    const timer = setInterval(() => {
      setLockSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(timer);
  }, [lockSeconds]);

  const switchMode = (nextMode: 'signin' | 'signup') => {
    setMode(nextMode);
    setErrorMsg(null);
    setErrorCode(null);
    setRemainingAttempts(undefined);
    setSuccessMsg(null);
    setPassword('');
    setConfirmPassword('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockSeconds > 0) return;

    setIsSubmitting(true);
    setErrorMsg(null);
    setErrorCode(null);
    setRemainingAttempts(undefined);
    setSuccessMsg(null);

    try {
      if (mode === 'signin') {
        const result = await loginWithCredentials(email, password);
        if (result.ok && result.session) {
          onLoginSuccess(result.session);
          return;
        }

        setErrorMsg(result.error || 'Invalid credentials.');
        setErrorCode(result.code || 'ERROR');
        setRemainingAttempts(result.remainingAttempts);
        if (result.retryAfter && result.retryAfter > 0) {
          setLockSeconds(result.retryAfter);
        }
      } else {
        if (password !== confirmPassword) {
          setErrorMsg('Passwords do not match.');
          setErrorCode('VALIDATION_ERROR');
          return;
        }

        const reg = await registerAccount(email, handle, password);
        if (reg.ok) {
          setSuccessMsg(reg.message || 'Account created! You can now sign in.');
          setMode('signin');
          setPassword('');
          setConfirmPassword('');
          return;
        }

        setErrorMsg(reg.error || 'Could not create account.');
        setErrorCode(reg.code || 'ERROR');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const isWafOrBypassError =
    errorCode === 'WAF_BLOCKED' ||
    errorCode === 'SCHEMA_VIOLATION' ||
    errorCode === 'TYPE_JUGGLING_BLOCKED' ||
    errorCode === 'WAF_AND_RATE_LOCKED';

  return (
    <div className="min-h-screen bg-circuit-grid text-[#18181B] flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-white border border-[#E5DFD5] rounded-2xl shadow-xl overflow-hidden">
        {/* Header */}
        <div className="px-6 pt-7 pb-5 bg-[#F5F2EB]/70 border-b border-[#E5DFD5] flex flex-col items-center text-center">
          <FalcronBadge size="md" showInteractiveEffects={false} className="mb-3" />
          <h1 className="font-orbitron font-extrabold text-2xl tracking-wider text-[#18181B]">
            FALCR<span className="text-[#E31B23]">O</span>N
          </h1>
          <p className="text-xs text-[#57534E] font-space mt-1">
            {mode === 'signin' ? 'Sign in to continue' : 'Create an operator account'}
          </p>

          {/* Clean Sign In / Sign Up Toggle */}
          <div className="mt-4 inline-flex p-1 rounded-xl bg-white border border-[#E5DFD5] w-full">
            <button
              type="button"
              onClick={() => switchMode('signin')}
              className={`flex-1 py-1.5 text-xs font-semibold rounded-lg transition-all cursor-pointer ${
                mode === 'signin'
                  ? 'bg-[#E31B23] text-white shadow-xs'
                  : 'text-[#57534E] hover:text-[#18181B]'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => switchMode('signup')}
              className={`flex-1 py-1.5 text-xs font-semibold rounded-lg transition-all cursor-pointer ${
                mode === 'signup'
                  ? 'bg-[#E31B23] text-white shadow-xs'
                  : 'text-[#57534E] hover:text-[#18181B]'
              }`}
            >
              Sign Up
            </button>
          </div>
        </div>

        {/* Standard Form */}
        <form onSubmit={handleSubmit} className="p-6 sm:p-7 space-y-4" noValidate>
          {lockSeconds > 0 && (
            <div
              role="alert"
              className="flex items-start gap-2.5 p-3 rounded-xl bg-amber-50 border border-amber-300 text-amber-900 text-xs"
            >
              <Clock className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              <span>Too many failed attempts. Try again in {lockSeconds}s.</span>
            </div>
          )}

          {successMsg && (
            <div
              role="status"
              className="flex items-start gap-2.5 p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-emerald-900 text-xs"
            >
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
              <span>{successMsg}</span>
            </div>
          )}

          {errorMsg && lockSeconds === 0 && (
            <div
              role="alert"
              className={`flex items-start gap-2.5 p-3 rounded-xl border text-xs ${
                isWafOrBypassError
                  ? 'bg-[#E31B23]/10 border-[#E31B23]/40 text-[#991B1B]'
                  : 'bg-rose-50 border-rose-200 text-rose-900'
              }`}
            >
              {isWafOrBypassError ? (
                <ShieldAlert className="w-4 h-4 text-[#E31B23] shrink-0 mt-0.5" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-600 shrink-0 mt-0.5" />
              )}
              <div>
                <span>{errorMsg}</span>
                {typeof remainingAttempts === 'number' && (
                  <div className="mt-1 font-mono text-[11px] font-semibold">
                    {remainingAttempts} {remainingAttempts === 1 ? 'attempt' : 'attempts'} remaining before 120s lockout
                  </div>
                )}
              </div>
            </div>
          )}

          {mode === 'signup' && (
            <div>
              <label
                htmlFor="falcron-handle"
                className="block text-xs font-semibold text-[#18181B] uppercase tracking-wider mb-1.5"
              >
                Operator Handle
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-[#78716C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="falcron-handle"
                  type="text"
                  value={handle}
                  onChange={(e) => setHandle(e.target.value)}
                  placeholder="Choose unique handle (e.g. sentinel_94)"
                  autoComplete="username"
                  maxLength={32}
                  disabled={isSubmitting || lockSeconds > 0}
                  className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#F5F2EB]/40 border border-[#E5DFD5] rounded-xl text-[#18181B] placeholder:text-[#78716C] focus:outline-none focus:ring-2 focus:ring-[#E31B23] focus:border-transparent transition-all disabled:opacity-60"
                  required
                />
              </div>
            </div>
          )}

          <div>
            <label
              htmlFor="falcron-email"
              className="block text-xs font-semibold text-[#18181B] uppercase tracking-wider mb-1.5"
            >
              Operator Email
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-[#78716C] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                id="falcron-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Enter operator email"
                autoComplete="email"
                maxLength={64}
                disabled={isSubmitting || lockSeconds > 0}
                className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#F5F2EB]/40 border border-[#E5DFD5] rounded-xl text-[#18181B] placeholder:text-[#78716C] focus:outline-none focus:ring-2 focus:ring-[#E31B23] focus:border-transparent transition-all disabled:opacity-60"
                required
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="falcron-password"
              className="block text-xs font-semibold text-[#18181B] uppercase tracking-wider mb-1.5"
            >
              Password
            </label>
            <div className="relative">
              <KeyRound className="w-4 h-4 text-[#78716C] absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                id="falcron-password"
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  mode === 'signup'
                    ? 'Min 12 chars (A-Z, a-z, 0-9, symbol)'
                    : 'Enter password'
                }
                autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                maxLength={128}
                disabled={isSubmitting || lockSeconds > 0}
                className="w-full pl-10 pr-11 py-2.5 text-sm bg-[#F5F2EB]/40 border border-[#E5DFD5] rounded-xl text-[#18181B] placeholder:text-[#78716C] focus:outline-none focus:ring-2 focus:ring-[#E31B23] focus:border-transparent transition-all disabled:opacity-60"
                required
              />
              <button
                type="button"
                onClick={() => setShowPassword((s) => !s)}
                className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-[#78716C] hover:text-[#18181B] cursor-pointer"
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {mode === 'signup' && (
            <div>
              <label
                htmlFor="falcron-confirm-password"
                className="block text-xs font-semibold text-[#18181B] uppercase tracking-wider mb-1.5"
              >
                Confirm Password
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-[#78716C] absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  id="falcron-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
                  autoComplete="new-password"
                  maxLength={128}
                  disabled={isSubmitting || lockSeconds > 0}
                  className="w-full pl-10 pr-4 py-2.5 text-sm bg-[#F5F2EB]/40 border border-[#E5DFD5] rounded-xl text-[#18181B] placeholder:text-[#78716C] focus:outline-none focus:ring-2 focus:ring-[#E31B23] focus:border-transparent transition-all disabled:opacity-60"
                  required
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={isSubmitting || lockSeconds > 0}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-xl text-sm font-semibold text-white bg-[#E31B23] hover:bg-[#c9151c] active:scale-[0.99] transition-all shadow-md shadow-[#E31B23]/25 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {mode === 'signin' ? <Lock className="w-4 h-4" /> : <UserPlus className="w-4 h-4" />}
            <span>
              {lockSeconds > 0
                ? `Locked (${lockSeconds}s)`
                : isSubmitting
                ? mode === 'signin'
                  ? 'Signing In...'
                  : 'Creating Account...'
                : mode === 'signin'
                ? 'Sign In'
                : 'Create Account'}
            </span>
          </button>
        </form>
      </div>
    </div>
  );
};
