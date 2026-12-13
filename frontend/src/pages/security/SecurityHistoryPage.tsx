import { useEffect, useState } from 'react';
import { History, Radio } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../../services/api';
import type { SecurityPolicyItem } from '../../types/security';

interface HistoryResponse {
  score_timeline: Array<{ score: number; remaining_vulnerabilities: number; label: string }>;
  audit_logs: Array<{ id: number; action: string; target_resource: string; status: string; details?: string; created_at?: string }>;
}

export function SecurityHistoryPage() {
  const [history, setHistory] = useState<HistoryResponse | null>(null);
  const [policy, setPolicy] = useState<SecurityPolicyItem | null>(null);
  const [intervalSec, setIntervalSec] = useState(60);
  const [saving, setSaving] = useState(false);

  const loadData = async () => {
    const [hist, pol] = await Promise.all([
      api.get<HistoryResponse>('/api/security/history'),
      api.get<SecurityPolicyItem>('/api/security/policy'),
    ]);
    setHistory(hist);
    setPolicy(pol);
    setIntervalSec(pol.scan_interval_seconds);
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleSaveContinuous = async (enabled: boolean) => {
    setSaving(true);
    try {
      await api.put('/api/security/policy', {
        continuous_monitoring_enabled: enabled,
        scan_interval_seconds: intervalSec,
      });
      await loadData();
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Security History & Continuous Protection</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Track security score evolution over time, configure periodic scanning intervals, and inspect security audit logs.
        </p>
      </div>

      {/* Continuous Monitoring Config */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Radio className={`w-5 h-5 ${policy?.continuous_monitoring_enabled ? 'text-[#00F0FF]' : 'text-[#A1A1AA]'}`} />
          <div>
            <div className="text-sm font-semibold text-[#F4F4F6]">Continuous Security Monitoring</div>
            <div className="text-xs text-[#A1A1AA]">
              Non-destructive periodic vulnerability scanning and automatic risk reassessment.
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 text-xs">
          <label className="text-[#A1A1AA]">Interval (sec):</label>
          <input
            type="number"
            min={15}
            max={3600}
            value={intervalSec}
            onChange={(e) => setIntervalSec(Number(e.target.value))}
            className="w-20 px-2.5 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]"
          />
          <button
            disabled={saving}
            onClick={() => void handleSaveContinuous(!(policy?.continuous_monitoring_enabled ?? false))}
            className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold hover:opacity-90"
          >
            {policy?.continuous_monitoring_enabled ? 'Disable Monitoring' : 'Enable Monitoring'}
          </button>
        </div>
      </div>

      {/* Score Timeline Chart */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
        <h2 className="text-base font-semibold text-[#F4F4F6] mb-4">Security Score History</h2>
        <div className="h-64">
          {(history?.score_timeline.length ?? 0) === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">No score history recorded yet.</div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={history?.score_timeline}>
                <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                <XAxis dataKey="label" stroke="#A1A1AA" fontSize={10} />
                <YAxis stroke="#A1A1AA" fontSize={11} domain={[0, 100]} />
                <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', fontSize: 12 }} />
                <Line type="monotone" dataKey="score" name="Security Score" stroke="#00F0FF" strokeWidth={2.2} dot={{ r: 3 }} />
                <Line type="monotone" dataKey="remaining_vulnerabilities" name="Open Vulns" stroke="#EF4444" strokeWidth={1.8} />
              </LineChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Audit Logs */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
        <div className="flex items-center gap-2">
          <History className="w-4 h-4 text-[#00F0FF]" />
          <h2 className="text-base font-semibold text-[#F4F4F6]">Autonomous Security Audit Log</h2>
        </div>
        <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
          {(history?.audit_logs.length ?? 0) === 0 ? (
            <div className="text-xs text-[#A1A1AA]">No security audit events yet.</div>
          ) : (
            history?.audit_logs.map((l) => (
              <div key={l.id} className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-start justify-between gap-3 text-xs">
                <div>
                  <span className="font-mono text-[#00F0FF]">{l.action}</span>
                  <span className="text-[#F4F4F6] ml-2">[{l.target_resource}]</span>
                  {l.details && <p className="text-[#A1A1AA] mt-0.5">{l.details}</p>}
                </div>
                <span className="font-mono text-[10px] text-[#A1A1AA] shrink-0">
                  {l.created_at ? new Date(l.created_at).toLocaleTimeString() : ''}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
