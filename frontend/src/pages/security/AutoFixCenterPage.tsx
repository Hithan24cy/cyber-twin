import { useEffect, useState } from 'react';
import { CheckSquare, RotateCcw, ShieldCheck, Wrench } from 'lucide-react';
import { SecurityStatusBadge } from '../../components/SecurityScoreGauge';
import { api } from '../../services/api';
import type { RemediationItem, VulnerabilityItem } from '../../types/security';

export function AutoFixCenterPage() {
  const [vulns, setVulns] = useState<VulnerabilityItem[]>([]);
  const [actions, setActions] = useState<RemediationItem[]>([]);
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [applying, setApplying] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    const [vList, aList] = await Promise.all([
      api.get<VulnerabilityItem[]>('/api/security/vulnerabilities'),
      api.get<RemediationItem[]>('/api/security/remediations'),
    ]);
    setVulns(vList);
    setActions(aList);
    const fixableOpen = vList.filter((v) => v.auto_fix_supported && v.remediation_status === 'open').map((v) => v.id);
    setSelectedIds(fixableOpen);
  };

  useEffect(() => {
    void loadData();
  }, []);

  const toggleSelect = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleApplyApproved = async () => {
    if (selectedIds.length === 0) return;
    setApplying(true);
    setMessage(null);
    setError(null);
    try {
      const res = await api.post<{
        actions: RemediationItem[];
        verification: { verify_uid: string; before_score: number; after_score: number; summary: string } | null;
      }>('/api/security/remediate', {
        vulnerability_ids: selectedIds,
        approved_by_admin: true,
        auto_verify: true,
      });
      setMessage(
        res.verification
          ? `${res.actions.length} fix(es) applied & verified (${res.verification.verify_uid}): Score ${res.verification.before_score} → ${res.verification.after_score}/100.`
          : `Processed ${res.actions.length} remediation action(s).`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Remediation failed.');
    } finally {
      setApplying(false);
    }
  };

  const handleRollback = async (remediationId: number) => {
    setError(null);
    setMessage(null);
    try {
      const res = await api.post<{ action_uid: string; after_score: number; summary: string }>(
        '/api/security/remediate/rollback',
        { remediation_id: remediationId }
      );
      setMessage(`Rolled back ${res.action_uid}. Updated score: ${res.after_score}/100.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rollback failed.');
    }
  };

  const openVulns = vulns.filter((v) => v.remediation_status !== 'resolved');
  const autoFixable = openVulns.filter((v) => v.auto_fix_supported);
  const manualOnly = openVulns.filter((v) => !v.auto_fix_supported);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Auto Fix Center</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Review proposed changes, approve automated fixes with restore-point backups, and verify resolution.
          </p>
        </div>

        <button
          onClick={() => void handleApplyApproved()}
          disabled={applying || selectedIds.length === 0}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-40"
        >
          <Wrench className="w-3.5 h-3.5" />
          <span>{applying ? 'Applying & Verifying...' : `Approve & Apply (${selectedIds.length})`}</span>
        </button>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF] flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 shrink-0" />
          <span>{message}</span>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        {/* Eligible Fixes */}
        <div className="lg:col-span-7 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Eligible Auto-Fixes ({autoFixable.length})</h2>
            {autoFixable.length > 0 && (
              <button
                onClick={() => setSelectedIds(autoFixable.map((v) => v.id))}
                className="inline-flex items-center gap-1 text-xs text-[#00F0FF] hover:underline"
              >
                <CheckSquare className="w-3.5 h-3.5" />
                <span>Select All</span>
              </button>
            )}
          </div>

          {autoFixable.length === 0 ? (
            <div className="py-10 text-center text-xs text-[#A1A1AA]">
              No open auto-fixable vulnerabilities. All supported findings are resolved!
            </div>
          ) : (
            <div className="space-y-3 max-h-[460px] overflow-y-auto pr-1">
              {autoFixable.map((v) => {
                const checked = selectedIds.includes(v.id);
                return (
                  <label
                    key={v.id}
                    className={`block p-4 rounded-xl bg-[#0F1115] border cursor-pointer space-y-2 text-xs ${
                      checked ? 'border-[#00F0FF]' : 'border-[#2E3440]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-start gap-2.5">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleSelect(v.id)}
                          className="mt-0.5 accent-[#00F0FF]"
                        />
                        <div>
                          <div className="font-semibold text-[#F4F4F6]">{v.title}</div>
                          <div className="text-[11px] font-mono text-[#A1A1AA]">
                            {v.vuln_uid} · {v.device_name} ({v.device_ip})
                          </div>
                        </div>
                      </div>
                      <SecurityStatusBadge status={v.status_badge} />
                    </div>
                    <div className="pl-6 text-[11px] text-[#00F0FF]">
                      Expected Changes: {v.expected_changes.join('; ')}
                    </div>
                  </label>
                );
              })}
            </div>
          )}

          {manualOnly.length > 0 && (
            <div className="pt-3 border-t border-[#2E3440] space-y-2">
              <div className="text-xs font-semibold text-[#F97316]">
                Manual Remediation Required ({manualOnly.length}) — Not Auto-Fixed
              </div>
              {manualOnly.map((m) => (
                <div key={m.id} className="p-3 rounded-lg bg-[#0F1115] border border-[#F97316]/40 text-xs space-y-1">
                  <div className="font-semibold text-[#F4F4F6]">{m.title} ({m.device_name})</div>
                  <div className="text-[#A1A1AA]">{m.recommended_fix}</div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Action & Rollback Ledger */}
        <div className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Remediation & Backup Ledger</h2>
          {actions.length === 0 ? (
            <div className="py-10 text-center text-xs text-[#A1A1AA]">
              No remediation actions executed yet.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[520px] overflow-y-auto pr-1">
              {actions.map((a) => (
                <div key={a.id} className="p-3.5 rounded-xl bg-[#0F1115] border border-[#2E3440] text-xs space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#00F0FF]">{a.action_uid}</span>
                    <span className="uppercase font-mono text-[10px] text-[#F4F4F6]">{a.status}</span>
                  </div>
                  <div className="font-medium text-[#F4F4F6]">{a.title}</div>
                  {a.error_message && <div className="text-[#FCA5A5]">{a.error_message}</div>}
                  {a.has_backup && (a.status === 'verified' || a.status === 'applied') && (
                    <button
                      onClick={() => void handleRollback(a.id)}
                      className="inline-flex items-center gap-1 text-[11px] text-[#F59E0B] hover:underline pt-1"
                    >
                      <RotateCcw className="w-3 h-3" />
                      <span>Restore Backup Snapshot</span>
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
