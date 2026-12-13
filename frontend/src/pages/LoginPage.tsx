import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, BadgeCheck, Eye, EyeOff, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { CyberTwinLogo } from '../components/CyberTwinLogo';
import { useAuth } from '../hooks/useAuth';

export function LoginPage() {
  const { login, register, verifyEmail } = useAuth();
  const navigate = useNavigate();

  const [mode, setMode] = useState<'login' | 'register' | 'verify'>('login');
  const [email, setEmail] = useState('');
  const [operatorId, setOperatorId] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [devCodeHint, setDevCodeHint] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email.trim(), password, operatorId.trim());
        navigate('/app/dashboard');
      } else if (mode === 'register') {
        const res = await register(email.trim(), fullName.trim(), operatorId.trim(), password);
        setInfo(res.message);
        if (res.dev_verification_code) {
          setDevCodeHint(res.dev_verification_code);
        }
        setMode('verify');
      } else {
        await verifyEmail(email.trim(), otpCode.trim());
        navigate('/app/dashboard');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemoAccount = () => {
    setMode('login');
    setOperatorId('CT-ADMIN-0001');
    setEmail('admin@cybertwin.dev');
    setPassword('CyberTwin!Demo2026');
    setError(null);
    setInfo(null);
  };

  return (
    <div className="min-h-screen bg-[#0F1115] text-[#F4F4F6] flex flex-col justify-center items-center px-4 py-12 relative overflow-hidden">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-10 left-1/2 -translate-x-1/2 w-[560px] h-[340px] rounded-full blur-3xl"
        style={{ background: 'radial-gradient(circle, rgba(0,240,255,0.12) 0%, rgba(18,18,18,0) 70%)' }}
      />

      <div className="w-full max-w-md relative space-y-6">
        <div className="flex justify-center">
          <Link to="/">
            <CyberTwinLogo size={38} />
          </Link>
        </div>

        <div className="rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-7 space-y-5">
          <div className="flex rounded-lg bg-[#0F1115] p-1 border border-[#2E3440]">
            <button
              type="button"
              onClick={() => { setMode('login'); setError(null); setInfo(null); }}
              className={`flex-1 py-2 text-xs font-semibold rounded-md transition ${
                mode === 'login' ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA] hover:text-[#F4F4F6]'
              }`}
            >
              Verified Sign In
            </button>
            <button
              type="button"
              onClick={() => { setMode('register'); setError(null); setInfo(null); }}
              className={`flex-1 py-2 text-xs font-semibold rounded-md transition ${
                mode === 'register' || mode === 'verify' ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA] hover:text-[#F4F4F6]'
              }`}
            >
              Authorized Register
            </button>
          </div>

          <div className="flex items-center gap-2 px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[11px] text-[#A1A1AA]">
            <Lock className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" />
            <span>Valid Operator ID + verified non-disposable email required · 5-attempt lockout active.</span>
          </div>

          {error && (
            <div className="flex items-start gap-2.5 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
              <AlertCircle className="w-4 h-4 shrink-0 text-[#EF4444] mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {info && (
            <div className="flex items-start gap-2.5 p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF]">
              <BadgeCheck className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <div>{info}</div>
                {devCodeHint && (
                  <div className="font-mono mt-1 text-[#F4F4F6]">Dev Verification Code: {devCodeHint}</div>
                )}
              </div>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode !== 'verify' && (
              <>
                <div>
                  <label className="block text-xs font-medium text-[#A1A1AA] mb-1.5">
                    Authorized Operator ID
                  </label>
                  <input
                    type="text"
                    required
                    minLength={6}
                    value={operatorId}
                    onChange={(e) => setOperatorId(e.target.value)}
                    placeholder="CT-ADMIN-0001"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm font-mono text-[#F4F4F6] placeholder-[#A1A1AA]/50 focus:outline-none focus:border-[#00F0FF]"
                  />
                </div>

                {mode === 'register' && (
                  <div>
                    <label className="block text-xs font-medium text-[#A1A1AA] mb-1.5">Full Name</label>
                    <input
                      type="text"
                      required
                      minLength={2}
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Security Engineer"
                      className="w-full px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6] placeholder-[#A1A1AA]/50 focus:outline-none focus:border-[#00F0FF]"
                    />
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-[#A1A1AA] mb-1.5">
                    Verified Email Address (No Disposable / Fake Domains)
                  </label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="name@your-organization.com"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6] placeholder-[#A1A1AA]/50 focus:outline-none focus:border-[#00F0FF]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#A1A1AA] mb-1.5">
                    Password {mode === 'register' && '(10+ chars, upper, lower, digit, symbol)'}
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      required
                      minLength={mode === 'register' ? 10 : 6}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••••••"
                      className="w-full px-3.5 py-2.5 pr-10 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6] placeholder-[#A1A1AA]/50 focus:outline-none focus:border-[#00F0FF]"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-[#A1A1AA] hover:text-[#F4F4F6]"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
              </>
            )}

            {mode === 'verify' && (
              <div>
                <label className="block text-xs font-medium text-[#A1A1AA] mb-1.5">
                  6-Digit Email Verification Code for {email}
                </label>
                <input
                  type="text"
                  required
                  minLength={6}
                  maxLength={6}
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="123456"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-center tracking-[0.35em] text-lg font-mono text-[#00F0FF] focus:outline-none focus:border-[#00F0FF]"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold text-sm hover:opacity-90 disabled:opacity-50 transition"
            >
              {submitting
                ? 'Validating Security...'
                : mode === 'login'
                ? 'Sign In to Command Center'
                : mode === 'register'
                ? 'Verify ID & Send Security Code'
                : 'Verify Email & Activate Account'}
            </button>
          </form>

          {/* Local Demo Account Banner */}
          <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440] space-y-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#00F0FF]">
                <KeyRound className="w-3.5 h-3.5" />
                Authorized Demo Operator
              </span>
              <button
                type="button"
                onClick={fillDemoAccount}
                className="text-[11px] font-semibold text-[#0F1115] bg-[#00F0FF] px-2.5 py-1 rounded hover:opacity-90 transition"
              >
                Use Demo Credentials
              </button>
            </div>
            <div className="text-[11px] font-mono text-[#A1A1AA] space-y-0.5">
              <div>Operator ID: <span className="text-[#00F0FF]">CT-ADMIN-0001</span></div>
              <div>Email: <span className="text-[#F4F4F6]">admin@cybertwin.dev</span></div>
              <div>Pass: <span className="text-[#F4F4F6]">CyberTwin!Demo2026</span></div>
            </div>
          </div>
        </div>

        <div className="flex items-center justify-center gap-2 text-xs text-[#A1A1AA]">
          <ShieldCheck className="w-4 h-4 text-[#00F0FF]" />
          <span>Strict ID allowlist · DNS MX email validation · 5-attempt brute-force lockout</span>
        </div>
      </div>
    </div>
  );
}
