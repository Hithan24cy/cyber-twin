import { useEffect, useState } from 'react';
import { CheckCircle2, LockKeyhole, RotateCcw } from 'lucide-react';
import { api } from '../../services/api';

interface HardeningProfileInfo {
  name: string;
  description: string;
  controls: string[];
}

interface HardeningState {
  active_profile: string;
  can_undo: boolean;
  profiles: Record<string, HardeningProfileInfo>;
}

export function SecurityHardeningPage() {
  const [state, setState] = useState<HardeningState | null>(null);
  const [selectedProfile, setSelectedProfile] = useState<string>('maximum');
  const [previewData, setPreviewData] = useState<{ proposed_changes: string[]; affected_devices: Array<{ name: string; ip: string }> } | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadProfiles = async () => {
    const res = await api.get<HardeningState>('/api/security/hardening-profiles');
    setState(res);
  };

  useEffect(() => {
    void loadProfiles();
  }, []);

  const handlePreview = async (profileKey: string) => {
    setSelectedProfile(profileKey);
    const res = await api.post<{ proposed_changes: string[]; affected_devices: Array<{ name: string; ip: string }> }>(
      '/api/security/harden',
      { profile: profileKey, preview_only: true, approved_by_admin: true }
    );
    setPreviewData(res);
  };

  const handleApply = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.post<{
        profile_name: string;
        verification: { before_score: number; after_score: number; summary: string };
      }>('/api/security/harden', {
        profile: selectedProfile,
        preview_only: false,
        approved_by_admin: true,
      });
      setFeedback(`Applied ${res.profile_name} & Verified: Score ${res.verification.before_score} → ${res.verification.after_score}/100.`);
      setPreviewData(null);
      await loadProfiles();
    } finally {
      setBusy(false);
    }
  };

  const handleUndo = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.post<{ active_profile: string; after_score: number }>('/api/security/harden/undo');
      setFeedback(`Rolled back hardening profile (Active: ${res.active_profile}). Score: ${res.after_score}/100.`);
      await loadProfiles();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">One-Click Security Hardening</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Apply standardized protection profiles across the virtual twin with preview, verification, and rollback.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <span className="px-3 py-1.5 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-mono text-[#00F0FF]">
            Active Profile: {state?.active_profile?.toUpperCase() || 'NONE'}
          </span>
          {state?.can_undo && (
            <button
              onClick={() => void handleUndo()}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#1A1D24] border border-[#F59E0B]/40 text-xs text-[#F59E0B] hover:bg-[#F59E0B]/10"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Undo Hardening</span>
            </button>
          )}
        </div>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF]">
          {feedback}
        </div>
      )}

      <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-4">
        {Object.entries(state?.profiles || {}).map(([key, prof]) => {
          const isSelected = selectedProfile === key;
          const isActive = state?.active_profile === key;
          return (
            <div
              key={key}
              onClick={() => void handlePreview(key)}
              className={`rounded-xl bg-[#1A1D24] border p-5 cursor-pointer space-y-3 transition ${
                isSelected ? 'border-[#00F0FF]' : 'border-[#2E3440] hover:border-[#00F0FF]/50'
              }`}
            >
              <div className="flex items-center justify-between">
                <LockKeyhole className="w-4 h-4 text-[#00F0FF]" />
                {isActive && (
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#00F0FF]/15 text-[#00F0FF]">ACTIVE</span>
                )}
              </div>
              <h3 className="text-base font-bold text-[#F4F4F6]">{prof.name}</h3>
              <p className="text-xs text-[#A1A1AA] leading-relaxed">{prof.description}</p>
              <ul className="space-y-1 pt-2 border-t border-[#2E3440] text-[11px] text-[#A1A1AA]">
                {prof.controls.map((c) => (
                  <li key={c} className="flex items-start gap-1.5">
                    <CheckCircle2 className="w-3 h-3 text-[#00F0FF] shrink-0 mt-0.5" />
                    <span>{c}</span>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>

      {/* Preview & Apply Panel */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-[#F4F4F6]">
              Proposed Hardening Plan: {state?.profiles[selectedProfile]?.name}
            </h2>
            <p className="text-xs text-[#A1A1AA]">
              Review controls before applying. A rollback snapshot is saved automatically.
            </p>
          </div>
          <div className="flex items-center gap-2.5">
            <button
              onClick={() => void handlePreview(selectedProfile)}
              className="px-3.5 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6] hover:border-[#00F0FF]"
            >
              Preview Changes
            </button>
            <button
              onClick={() => void handleApply()}
              disabled={busy}
              className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
            >
              {busy ? 'Hardening & Verifying...' : 'Apply Hardening Profile'}
            </button>
          </div>
        </div>

        {previewData && (
          <div className="grid sm:grid-cols-2 gap-4 pt-3 border-t border-[#2E3440] text-xs">
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] space-y-1.5">
              <div className="font-semibold text-[#00F0FF]">Controls to Apply</div>
              {previewData.proposed_changes.map((c) => (
                <div key={c} className="text-[#F4F4F6]">• {c}</div>
              ))}
            </div>
            <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] space-y-1.5">
              <div className="font-semibold text-[#00F0FF]">Target Virtual Devices ({previewData.affected_devices.length})</div>
              {previewData.affected_devices.map((d) => (
                <div key={d.ip} className="font-mono text-[#A1A1AA]">{d.name} ({d.ip})</div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
