import { useEffect, useState } from 'react';
import { BadgeCheck, CheckCircle2, RefreshCw } from 'lucide-react';
import { api } from '../../services/api';
import type { VerificationItem } from '../../types/security';

export function SecurityVerificationPage() {
  const [verifications, setVerifications] = useState<VerificationItem[]>([]);
  const [running, setRunning] = useState(false);

  const loadVerifications = async () => {
    const list = await api.get<VerificationItem[]>('/api/security/verifications');
    setVerifications(list);
  };

  useEffect(() => {
    void loadVerifications();
  }, []);

  const handleVerify = async () => {
    setRunning(true);
    try {
      await api.post('/api/security/verify', {});
      await loadVerifications();
    } finally {
      setRunning(false);
    }
  };

  const latest = verifications[0];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Security Verification Center</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Re-scan the virtual twin, confirm applied fixes eliminated vulnerabilities, and verify services remain operational.
          </p>
        </div>

        <button
          onClick={() => void handleVerify()}
          disabled={running}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
          <span>{running ? 'Verifying Twin...' : 'VERIFY SECURITY'}</span>
        </button>
      </div>

      {latest && (
        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#2E3440]">
            <div>
              <div className="text-xs font-mono text-[#00F0FF]">{latest.verify_uid} · LATEST VERIFICATION</div>
              <h2 className="text-lg font-bold text-[#F4F4F6] mt-0.5">{latest.summary}</h2>
            </div>
            <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[#10B981]/15 text-[#10B981] border border-[#10B981]/40">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>{latest.service_operational ? 'Services Operational' : 'Service Degradation'}</span>
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Before Score</div>
              <div className="text-xl font-bold font-mono text-[#F4F4F6]">{latest.before_score}/100</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">After Score</div>
              <div className="text-xl font-bold font-mono text-[#00F0FF]">{latest.after_score}/100</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Checks Passed</div>
              <div className="text-xl font-bold font-mono text-[#10B981]">{latest.checks_passed}/{latest.checks_total}</div>
            </div>
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Remaining Failed</div>
              <div className="text-xl font-bold font-mono text-[#EF4444]">{latest.checks_failed}</div>
            </div>
          </div>
        </div>
      )}

      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
        <h2 className="text-base font-semibold text-[#F4F4F6]">Verification Run History</h2>
        {verifications.length === 0 ? (
          <div className="py-12 text-center text-xs text-[#A1A1AA]">
            No verification scans recorded yet. Click <b>VERIFY SECURITY</b> above.
          </div>
        ) : (
          <div className="space-y-2.5">
            {verifications.map((v) => (
              <div key={v.id} className="p-3.5 rounded-xl bg-[#0F1115] border border-[#2E3440] flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <BadgeCheck className="w-4 h-4 text-[#00F0FF]" />
                    <span className="font-mono text-[#00F0FF]">{v.verify_uid}</span>
                    <span className="text-[#F4F4F6] font-semibold">
                      {v.before_score} → {v.after_score}/100
                    </span>
                  </div>
                  <p className="text-[#A1A1AA]">{v.summary}</p>
                </div>
                <span className="font-mono text-[11px] text-[#A1A1AA] shrink-0">
                  {v.verified_at ? new Date(v.verified_at).toLocaleString() : ''}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
