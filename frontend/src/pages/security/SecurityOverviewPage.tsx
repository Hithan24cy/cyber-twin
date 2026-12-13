import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  BadgeCheck,
  Info,
  LockKeyhole,
  Radio,
  ScanSearch,
  Wrench,
} from 'lucide-react';
import { SecurityScoreGauge, SecurityStatusBadge } from '../../components/SecurityScoreGauge';
import { api } from '../../services/api';
import type { SecurityBadgeType, SecurityPolicyItem, SecurityScoreData } from '../../types/security';

export function SecurityOverviewPage() {
  const [score, setScore] = useState<SecurityScoreData | null>(null);
  const [policy, setPolicy] = useState<SecurityPolicyItem | null>(null);
  const [scanning, setScanning] = useState(false);
  const [creatingLab, setCreatingLab] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const loadOverview = async () => {
    const [sc, pol] = await Promise.all([
      api.get<SecurityScoreData>('/api/security/score'),
      api.get<SecurityPolicyItem>('/api/security/policy'),
    ]);
    setScore(sc);
    setPolicy(pol);
  };

  useEffect(() => {
    void loadOverview();
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        if (data.type === 'security_scan_completed' || data.type === 'continuous_security_update' || data.type === 'live_security_event') {
          void loadOverview();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, []);

  const handleFullScan = async () => {
    setScanning(true);
    setMsg(null);
    try {
      const res = await api.post<{ scan: { scan_uid: string; vulnerabilities_found: number }; score: { overall_score: number } }>(
        '/api/security/scan',
        { scan_type: 'full' }
      );
      setMsg(`Full Scan ${res.scan.scan_uid} completed: ${res.scan.vulnerabilities_found} open issue(s), Score ${res.score.overall_score}/100.`);
      await loadOverview();
    } finally {
      setScanning(false);
    }
  };

  const handleCreateVulnerableLab = async () => {
    setCreatingLab(true);
    setMsg(null);
    try {
      const res = await api.post<{ network_name: string; vulnerabilities_found: number; security_score: number }>(
        '/api/security/vulnerable-preset',
        { name: `Vulnerable Enterprise Lab (${new Date().toLocaleTimeString()})`, include_unsupported_check: false }
      );
      setMsg(`Activated "${res.network_name}" with ${res.vulnerabilities_found} detected vulnerabilities (Score ${res.security_score}/100).`);
      await loadOverview();
    } finally {
      setCreatingLab(false);
    }
  };

  const toggleContinuous = async () => {
    if (!policy) return;
    await api.put('/api/security/policy', {
      continuous_monitoring_enabled: !policy.continuous_monitoring_enabled,
    });
    await loadOverview();
  };

  const badge: SecurityBadgeType = scanning
    ? 'SCANNING'
    : score?.all_checks_passed
    ? 'VERIFIED'
    : (score?.unresolved_critical ?? 0) > 0
    ? 'VULNERABLE'
    : (score?.remaining_vulnerabilities ?? 0) > 0
    ? 'ACTION REQUIRED'
    : 'SECURE';

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Autonomous Security Engine</h1>
            <SecurityStatusBadge status={badge} />
          </div>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Scan · Detect · Fix · Protect · Verify — Active Network: <span className="text-[#F4F4F6] font-medium">{score?.network_name}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={() => void handleCreateVulnerableLab()}
            disabled={creatingLab}
            className="px-3.5 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60 disabled:opacity-50"
          >
            {creatingLab ? 'Provisioning Lab...' : 'Load Vulnerable Lab'}
          </button>

          <button
            onClick={() => void handleFullScan()}
            disabled={scanning}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            <span>{scanning ? 'Scanning Twin...' : 'FULL SECURITY SCAN'}</span>
          </button>
        </div>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF]">
          {msg}
        </div>
      )}

      {/* Score Hero + Category Breakdown */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-5 rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 flex flex-col items-center justify-center text-center space-y-4">
          <div className="text-xs font-mono uppercase tracking-widest text-[#00F0FF]">
            OVERALL SECURITY SCORE
          </div>
          <SecurityScoreGauge score={score?.overall_score ?? 0} size={184} />

          <div className="grid grid-cols-3 gap-3 w-full pt-2 text-xs">
            <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Previous</div>
              <div className="font-mono font-bold text-[#F4F4F6]">
                {score?.previous_score !== null && score?.previous_score !== undefined ? `${score.previous_score}` : '—'}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Delta</div>
              <div className={`font-mono font-bold ${(score?.improvement_pct ?? 0) >= 0 ? 'text-[#00F0FF]' : 'text-[#EF4444]'}`}>
                {(score?.improvement_pct ?? 0) >= 0 ? `+${score?.improvement_pct ?? 0}` : score?.improvement_pct}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Open Vulns</div>
              <div className="font-mono font-bold text-[#EF4444]">{score?.remaining_vulnerabilities ?? 0}</div>
            </div>
          </div>

          <div className="flex items-start gap-2 text-left p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[11px] text-[#A1A1AA]">
            <Info className="w-4 h-4 text-[#00F0FF] shrink-0 mt-0.5" />
            <span>{score?.disclaimer}</span>
          </div>
        </div>

        <div className="lg:col-span-7 rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-5">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Weighted Security Posture Breakdown</h2>
            <span className="text-xs font-mono text-[#A1A1AA]">
              Failed Checks: {score?.failed_checks ?? 0} · Unverified: {score?.unverified_checks ?? 0}
            </span>
          </div>

          <div className="space-y-3.5">
            {Object.entries(score?.category_breakdown || {}).map(([key, cat]) => {
              const pct = cat.max > 0 ? Math.min(100, Math.round((cat.score / cat.max) * 100)) : 0;
              return (
                <div key={key} className="space-y-1.5">
                  <div className="flex justify-between text-xs">
                    <span className="text-[#F4F4F6] capitalize">{key.replace(/_/g, ' ')}</span>
                    <span className="font-mono text-[#00F0FF]">{cat.score} / {cat.max} pts</span>
                  </div>
                  <div className="h-2 rounded-full bg-[#0F1115] border border-[#2E3440] overflow-hidden">
                    <div
                      className="h-full bg-[#00F0FF] transition-all duration-500"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          <div className="pt-2 border-t border-[#2E3440] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs">
              <Radio className={`w-4 h-4 ${policy?.continuous_monitoring_enabled ? 'text-[#00F0FF]' : 'text-[#A1A1AA]'}`} />
              <span className="text-[#A1A1AA]">Continuous Protection Mode:</span>
              <span className="font-mono text-[#F4F4F6]">
                {policy?.continuous_monitoring_enabled ? `ACTIVE (${policy.scan_interval_seconds}s)` : 'MANUAL'}
              </span>
            </div>
            <button
              onClick={() => void toggleContinuous()}
              className="px-3 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#00F0FF] hover:border-[#00F0FF]"
            >
              {policy?.continuous_monitoring_enabled ? 'Disable Continuous Scan' : 'Enable Continuous Scan'}
            </button>
          </div>
        </div>
      </div>

      {/* Quick Actions & Recommendations */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#F4F4F6]">Prioritized Security Recommendations</h3>
          <div className="space-y-2.5">
            {(score?.recommendations || []).map((rec, i) => (
              <div key={i} className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-start gap-2.5 text-xs">
                <AlertCircle className="w-4 h-4 text-[#00F0FF] shrink-0 mt-0.5" />
                <span className="text-[#F4F4F6]">{rec}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
          <h3 className="text-sm font-semibold text-[#F4F4F6]">Autonomous Workflow Shortcuts</h3>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <Link to="/app/security/vulnerabilities" className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] hover:border-[#00F0FF] flex items-center gap-2">
              <ScanSearch className="w-4 h-4 text-[#00F0FF]" />
              <span>Vulnerability Scanner</span>
            </Link>
            <Link to="/app/security/auto-fix" className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] hover:border-[#00F0FF] flex items-center gap-2">
              <Wrench className="w-4 h-4 text-[#00F0FF]" />
              <span>Auto Fix Center</span>
            </Link>
            <Link to="/app/security/hardening" className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] hover:border-[#00F0FF] flex items-center gap-2">
              <LockKeyhole className="w-4 h-4 text-[#00F0FF]" />
              <span>One-Click Hardening</span>
            </Link>
            <Link to="/app/security/verification" className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] hover:border-[#00F0FF] flex items-center gap-2">
              <BadgeCheck className="w-4 h-4 text-[#00F0FF]" />
              <span>Verify Security</span>
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
